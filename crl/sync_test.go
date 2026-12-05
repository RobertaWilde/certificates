package crl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeFetcher is an in-memory Fetcher used to drive the sync logic without an
// HTTP server. failShard forces a transient fetch failure for the given shard
// index the first time it is requested.
type fakeFetcher struct {
	envelope   *DeltaEnvelope
	failShard  uint64
	failOnce   bool
	failCount  int
	fetchCalls int
	dropShards map[uint64]bool
}

func (f *fakeFetcher) FetchManifest(context.Context) (Manifest, error) {
	return f.envelope.Manifest, nil
}

func (f *fakeFetcher) FetchDelta(_ context.Context, baseSequence uint64) (*DeltaEnvelope, error) {
	f.fetchCalls++
	delta, err := Delta(f.envelope, baseSequence)
	if err != nil {
		return nil, err
	}
	if len(f.dropShards) > 0 {
		shards := make([]Shard, 0, len(delta.Shards))
		for _, shard := range delta.Shards {
			if !f.dropShards[shard.Index] {
				shards = append(shards, shard)
			}
		}
		delta.Shards = shards
	}
	return delta, nil
}

func (f *fakeFetcher) FetchShard(_ context.Context, index uint64) (Shard, error) {
	f.fetchCalls++
	if f.failOnce && f.failCount == 0 && index == f.failShard {
		f.failCount++
		return Shard{}, ErrChecksumMismatch
	}
	shard, ok := ShardAt(f.envelope, index)
	if !ok {
		return Shard{}, ErrUnknownShard
	}
	return shard, nil
}

func TestSync_BootstrapAndIncremental(t *testing.T) {
	envelope := buildTestEnvelope(t, 2500, 1000)
	fetcher := &fakeFetcher{envelope: envelope}

	// Bootstrap from scratch.
	merger, err := Sync(context.Background(), fetcher, nil)
	require.NoError(t, err)
	require.NoError(t, merger.VerifyComplete())
	assert.Equal(t, uint64(2500), merger.Watermark())

	// A second sync with no new data only performs the delta call and finds
	// no missing shards.
	before := fetcher.fetchCalls
	merger, err = Sync(context.Background(), fetcher, merger)
	require.NoError(t, err)
	assert.Equal(t, before+1, fetcher.fetchCalls)
}

func TestSync_FillsHolesWithSingleShardFetches(t *testing.T) {
	envelope := buildTestEnvelope(t, 2500, 1000)

	// Simulate a truncated delta response by dropping the middle shard.
	truncated, err := Delta(envelope, 0)
	require.NoError(t, err)
	truncated.Shards = append([]Shard{envelope.Shards[0]}, envelope.Shards[2])

	fetcher := &fakeFetcher{envelope: envelope}

	// First merge everything available, then let Sync repair the hole.
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)
	for _, shard := range truncated.Shards {
		require.NoError(t, merger.ApplyShard(shard))
	}
	require.ErrorIs(t, merger.VerifyComplete(), ErrIncomplete)

	merger, err = Sync(context.Background(), fetcher, merger)
	require.NoError(t, err)
	require.NoError(t, merger.VerifyComplete())
	assert.Empty(t, merger.MissingShards())
}

func TestSync_GenerationRolloverRebuildsState(t *testing.T) {
	first := buildTestEnvelope(t, 500, 100)
	fetcher := &fakeFetcher{envelope: first}

	merger, err := Sync(context.Background(), fetcher, nil)
	require.NoError(t, err)
	assert.Equal(t, int64(5), merger.CRLNumber())

	next, err := Build(testRevocations(700), BuildConfig{CRLNumber: 6, ShardSize: 100})
	require.NoError(t, err)
	fetcher.envelope = next

	merger, err = Sync(context.Background(), fetcher, merger)
	require.NoError(t, err)
	assert.Equal(t, int64(6), merger.CRLNumber())
	require.NoError(t, merger.VerifyComplete())
	assert.Equal(t, uint64(700), merger.Watermark())
}

func TestSync_RetryAfterTransientFailure(t *testing.T) {
	envelope := buildTestEnvelope(t, 300, 100)
	fetcher := &fakeFetcher{
		envelope:   envelope,
		failShard:  1,
		failOnce:   true,
		dropShards: map[uint64]bool{1: true},
	}

	// Reproduce a partially merged local state (shards 0 and 2 present) so
	// that the repair path must fetch the failing middle shard individually.
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)
	require.NoError(t, merger.ApplyShard(envelope.Shards[0]))
	require.NoError(t, merger.ApplyShard(envelope.Shards[2]))

	// The first repair attempt fails while fetching the missing shard.
	_, err = Sync(context.Background(), fetcher, merger)
	require.ErrorIs(t, err, ErrChecksumMismatch)

	// Retrying is safe: already merged shards are idempotent and the run now
	// completes.
	merger, err = Sync(context.Background(), fetcher, merger)
	require.NoError(t, err)
	require.NoError(t, merger.VerifyComplete())
}
