package crl

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestEnvelope(t *testing.T, entries, shardSize int) *DeltaEnvelope {
	t.Helper()
	envelope, err := Build(testRevocations(entries), BuildConfig{
		CRLNumber: 5,
		ShardSize: shardSize,
	})
	require.NoError(t, err)
	return envelope
}

func TestMerger_OutOfOrderArrival(t *testing.T) {
	envelope := buildTestEnvelope(t, 2500, 1000)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	// Shard 2 arrives first: it must be retained while the watermark stays 0.
	require.NoError(t, merger.ApplyShard(envelope.Shards[2]))
	assert.Equal(t, uint64(0), merger.Watermark())
	assert.False(t, merger.IsComplete())

	index := merger.Index()
	require.Len(t, index, 3)
	assert.True(t, index[2].Complete())
	assert.Empty(t, index[0].MergedRanges)

	// Then shard 0: watermark jumps to 1000, shard 1 still missing.
	require.NoError(t, merger.ApplyShard(envelope.Shards[0]))
	assert.Equal(t, uint64(1000), merger.Watermark())
	assert.Equal(t, []uint64{1}, merger.MissingShards())

	// Final shard fills the hole and completes the CRL.
	require.NoError(t, merger.ApplyShard(envelope.Shards[1]))
	assert.Equal(t, uint64(2500), merger.Watermark())
	require.NoError(t, merger.VerifyComplete())
	assert.True(t, merger.IsComplete())
	assert.Empty(t, merger.MissingShards())

	entries := merger.Entries()
	require.Len(t, entries, 2500)
	assert.Equal(t, uint64(1), entries[0].Sequence)
	assert.Equal(t, uint64(2500), entries[2499].Sequence)
}

func TestMerger_DuplicateShardIsIdempotent(t *testing.T) {
	envelope := buildTestEnvelope(t, 2500, 1000)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	for range 5 {
		require.NoError(t, merger.ApplyShard(envelope.Shards[0]))
	}

	index := merger.Index()
	require.Len(t, index[0].MergedRanges, 1)
	assert.Equal(t, Range{Start: 1, End: 1000}, index[0].MergedRanges[0])
	assert.Len(t, merger.Entries(), 1000)
	assert.Equal(t, uint64(1000), merger.Watermark())

	// Re-applying every shard any number of times keeps the result identical.
	for range 3 {
		for _, shard := range envelope.Shards {
			require.NoError(t, merger.ApplyShard(shard))
		}
	}
	require.NoError(t, merger.VerifyComplete())
	assert.Len(t, merger.Entries(), 2500)

	snapshot := merger.Snapshot()
	restored, err := NewMergerFromSnapshot(envelope.Manifest, snapshot)
	require.NoError(t, err)
	assert.Equal(t, merger.Watermark(), restored.Watermark())
	require.NoError(t, restored.VerifyComplete())
	assert.Equal(t, merger.Index(), restored.Index())
}

func TestMerger_MiddleShardMissing(t *testing.T) {
	envelope := buildTestEnvelope(t, 2500, 1000)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	require.NoError(t, merger.ApplyShard(envelope.Shards[0]))
	require.NoError(t, merger.ApplyShard(envelope.Shards[2]))

	// The watermark cannot cross the missing middle shard.
	assert.Equal(t, uint64(1000), merger.Watermark())
	assert.Equal(t, []uint64{1}, merger.MissingShards())

	err = merger.VerifyComplete()
	require.ErrorIs(t, err, ErrIncomplete)

	// The index still records the out-of-order tail as a merged range.
	index := merger.Index()
	assert.Equal(t, []Range{{Start: 2001, End: 2500}}, index[2].MergedRanges)

	// Filling the hole completes the merge.
	require.NoError(t, merger.ApplyShard(envelope.Shards[1]))
	require.NoError(t, merger.VerifyComplete())
	assert.Equal(t, uint64(2500), merger.Watermark())
}

func TestMerger_TruncatedShardRejected(t *testing.T) {
	envelope := buildTestEnvelope(t, 1000, 1000)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	truncated := envelope.Shards[0]
	truncated.Entries = truncated.Entries[:733]

	err = merger.ApplyShard(truncated)
	require.ErrorIs(t, err, ErrChecksumMismatch)

	// A rejected shard must not modify any state.
	assert.Equal(t, uint64(0), merger.Watermark())
	assert.Empty(t, merger.Entries())
	assert.Empty(t, merger.Index()[0].MergedRanges)

	// The intact shard is still accepted afterwards.
	require.NoError(t, merger.ApplyShard(envelope.Shards[0]))
	require.NoError(t, merger.VerifyComplete())
}

func TestMerger_CorruptedShardRejected(t *testing.T) {
	envelope := buildTestEnvelope(t, 100, 25)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	corrupted := envelope.Shards[1]
	corrupted.Entries[0].Serial = "tampered"

	err = merger.ApplyShard(corrupted)
	require.ErrorIs(t, err, ErrChecksumMismatch)
	assert.Equal(t, uint64(0), merger.Watermark())

	// Recomputed checksum with a stale declared checksum is rejected too.
	wrongChecksum := envelope.Shards[1]
	wrongChecksum.Checksum = envelope.Shards[0].Checksum
	err = merger.ApplyShard(wrongChecksum)
	require.ErrorIs(t, err, ErrChecksumMismatch)
}

func TestMerger_RejectsForeignAndMalformedShards(t *testing.T) {
	envelope := buildTestEnvelope(t, 100, 25)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	otherGeneration := envelope.Shards[0]
	otherGeneration.CRLNumber = 42
	err = merger.ApplyShard(otherGeneration)
	require.ErrorIs(t, err, ErrManifestMismatch)

	unknownIndex := envelope.Shards[0]
	unknownIndex.Index = 99
	err = merger.ApplyShard(unknownIndex)
	require.ErrorIs(t, err, ErrUnknownShard)

	badRange := envelope.Shards[0]
	badRange.EndSequence = badRange.StartSequence
	err = merger.ApplyShard(badRange)
	require.Error(t, err)

	gap := envelope.Shards[0]
	gap.Entries = append(gap.Entries[:1], gap.Entries[2:]...)
	gap.Count = len(gap.Entries)
	err = merger.ApplyShard(gap)
	require.ErrorIs(t, err, ErrShardRange)
}

func TestMerger_SnapshotRoundTrip(t *testing.T) {
	envelope := buildTestEnvelope(t, 500, 100)
	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	require.NoError(t, merger.ApplyShard(envelope.Shards[0]))
	require.NoError(t, merger.ApplyShard(envelope.Shards[2]))

	snapshot := merger.Snapshot()
	data, err := json.Marshal(snapshot)
	require.NoError(t, err)

	var decoded Snapshot
	require.NoError(t, json.Unmarshal(data, &decoded))

	restored, err := NewMergerFromSnapshot(envelope.Manifest, decoded)
	require.NoError(t, err)
	assert.Equal(t, uint64(100), restored.Watermark())
	assert.Equal(t, merger.MissingShards(), restored.MissingShards())
	assert.Equal(t, merger.Entries(), restored.Entries())
	// Shard 0 (sequences 1-100) and shard 2 (sequences 201-300) are present;
	// the missing middle shard keeps the watermark at sequence 100.
	require.Len(t, restored.Entries(), 200)
	assert.Equal(t, uint64(1), restored.Entries()[0].Sequence)
	assert.Equal(t, uint64(300), restored.Entries()[199].Sequence)

	// A snapshot from another generation is rejected.
	otherManifest := envelope.Manifest
	otherManifest.CRLNumber = 6
	_, err = NewMergerFromSnapshot(otherManifest, decoded)
	require.ErrorIs(t, err, ErrManifestMismatch)
}

func TestNewMerger_RejectsCorruptManifest(t *testing.T) {
	envelope := buildTestEnvelope(t, 100, 25)
	manifest := envelope.Manifest
	manifest.RootHash = "0000000000000000000000000000000000000000000000000000000000000000"

	_, err := NewMerger(manifest)
	require.ErrorIs(t, err, ErrRootHashMismatch)
}

func TestMerger_EmptyCRL(t *testing.T) {
	envelope, err := Build(nil, BuildConfig{CRLNumber: 1, ShardSize: 100})
	require.NoError(t, err)

	merger, err := NewMerger(envelope.Manifest)
	require.NoError(t, err)

	require.NoError(t, merger.VerifyComplete())
	assert.Equal(t, uint64(0), merger.Watermark())
	assert.Empty(t, merger.Entries())
	assert.Empty(t, merger.MissingShards())

	// Syncing an empty CRL completes without any shard fetches.
	synced, err := Sync(context.Background(), &fakeFetcher{envelope: envelope}, nil)
	require.NoError(t, err)
	require.NoError(t, synced.VerifyComplete())
}

func TestMergeRanges(t *testing.T) {
	ranges := []Range{{Start: 10, End: 20}}

	ranges = mergeRanges(ranges, Range{Start: 1, End: 5})
	assert.Equal(t, []Range{{Start: 1, End: 5}, {Start: 10, End: 20}}, ranges)

	// Adjacent ranges coalesce.
	ranges = mergeRanges(ranges, Range{Start: 6, End: 9})
	assert.Equal(t, []Range{{Start: 1, End: 20}}, ranges)

	// Overlapping, identical and contained ranges do not grow the list.
	ranges = mergeRanges(ranges, Range{Start: 5, End: 25})
	assert.Equal(t, []Range{{Start: 1, End: 25}}, ranges)
	ranges = mergeRanges(ranges, Range{Start: 1, End: 25})
	assert.Equal(t, []Range{{Start: 1, End: 25}}, ranges)

	assert.Equal(t, []Range{{Start: 1, End: 25}}, mergeRanges(ranges, Range{Start: 30, End: 28}))
}
