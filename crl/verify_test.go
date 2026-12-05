package crl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyEnvelope_Truncation(t *testing.T) {
	envelope := buildTestEnvelope(t, 2500, 1000)

	t.Run("full envelope missing a shard", func(t *testing.T) {
		truncated := *envelope
		truncated.Shards = []Shard{envelope.Shards[0], envelope.Shards[2]}
		err := VerifyEnvelope(&truncated)
		require.ErrorIs(t, err, ErrTruncated)
	})

	t.Run("delta envelope missing an intersecting shard", func(t *testing.T) {
		delta, err := Delta(envelope, 1500)
		require.NoError(t, err)
		require.Len(t, delta.Shards, 2)

		delta.Shards = delta.Shards[:1]
		err = VerifyEnvelope(delta)
		require.ErrorIs(t, err, ErrTruncated)
	})

	t.Run("intact full and delta envelopes pass", func(t *testing.T) {
		require.NoError(t, VerifyEnvelope(envelope))

		delta, err := Delta(envelope, 1000)
		require.NoError(t, err)
		require.NoError(t, VerifyEnvelope(delta))

		// An up-to-date client legitimately receives an empty shard list.
		empty, err := Delta(envelope, 2500)
		require.NoError(t, err)
		require.NoError(t, VerifyEnvelope(empty))
	})

	t.Run("duplicate shard is rejected", func(t *testing.T) {
		duplicated := *envelope
		duplicated.Shards = append(append([]Shard{}, envelope.Shards...), envelope.Shards[0])
		err := VerifyEnvelope(&duplicated)
		require.ErrorIs(t, err, ErrUnknownShard)
	})
}

func TestVerifyManifest_GapDetection(t *testing.T) {
	envelope := buildTestEnvelope(t, 100, 25)

	// Drop the middle shard and re-root the remaining checksums: the layout
	// itself must still be rejected because the ranges no longer partition
	// 1..TotalEntries.
	manifest := envelope.Manifest
	manifest.Shards = append([]ShardMeta{manifest.Shards[0]}, manifest.Shards[2:]...)
	manifest.Shards[0].Index = 0
	manifest.Shards[1].Index = 1

	err := VerifyManifest(manifest)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrShardRange)
}

func TestVerifyShard_RejectsForeignGeneration(t *testing.T) {
	envelope := buildTestEnvelope(t, 50, 25)

	foreign := envelope.Shards[0]
	foreign.CRLNumber = envelope.Manifest.CRLNumber + 1
	assert.ErrorIs(t, VerifyShard(envelope.Manifest, foreign), ErrManifestMismatch)

	assert.NoError(t, VerifyShard(envelope.Manifest, envelope.Shards[0]))
}
