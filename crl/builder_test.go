package crl

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testRevocations(n int) []Revocation {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	revocations := make([]Revocation, n)
	for i := 0; i < n; i++ {
		revocations[i] = Revocation{
			Serial:     decimalSerial(i + 1),
			ReasonCode: 1,
			Reason:     "key compromise",
			RevokedAt:  now.Add(time.Duration(i) * time.Second),
			ExpiresAt:  now.Add(24 * time.Hour),
		}
	}
	return revocations
}

func decimalSerial(n int) string {
	// Serial numbers are decimal strings; produce deterministic values that
	// sort naturally for small n and stay valid for large n via big.Int.
	return uintToString(uint64(n))
}

func uintToString(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestBuild_LayoutAndChecksums(t *testing.T) {
	envelope, err := Build(testRevocations(2505), BuildConfig{
		CRLNumber:  7,
		ShardSize:  1000,
		ThisUpdate: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
		NextUpdate: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		FullCRLDER: []byte{0x30, 0x82},
	})
	require.NoError(t, err)

	assert.Equal(t, int64(7), envelope.Manifest.CRLNumber)
	assert.Equal(t, uint64(2505), envelope.Manifest.TotalEntries)
	require.Len(t, envelope.Manifest.Shards, 3)
	require.Len(t, envelope.Shards, 3)

	// Ranges partition 1..2505 without gaps or overlaps.
	assert.Equal(t, ShardMeta{
		Index:         0,
		StartSequence: 1,
		EndSequence:   1000,
		Count:         1000,
		Checksum:      envelope.Manifest.Shards[0].Checksum,
	}, envelope.Manifest.Shards[0])
	assert.Equal(t, uint64(1001), envelope.Manifest.Shards[1].StartSequence)
	assert.Equal(t, uint64(2000), envelope.Manifest.Shards[1].EndSequence)
	assert.Equal(t, uint64(2001), envelope.Manifest.Shards[2].StartSequence)
	assert.Equal(t, uint64(2505), envelope.Manifest.Shards[2].EndSequence)
	assert.Equal(t, 505, envelope.Manifest.Shards[2].Count)

	// Every entry is sequentially numbered and the envelope is verifiable.
	require.NoError(t, VerifyEnvelope(envelope))
	require.NoError(t, VerifyManifest(envelope.Manifest))

	// The full CRL hash is published.
	assert.NotEmpty(t, envelope.Manifest.FullCRLHash)
	require.NoError(t, VerifyFullCRL(envelope.Manifest, []byte{0x30, 0x82}))
}

func TestBuild_Deterministic(t *testing.T) {
	cfg := BuildConfig{
		CRLNumber:  1,
		ShardSize:  100,
		ThisUpdate: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
		NextUpdate: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
	}
	first, err := Build(testRevocations(350), cfg)
	require.NoError(t, err)

	// Shuffle the input order; the output must remain identical.
	revocations := testRevocations(350)
	revocations[0], revocations[349] = revocations[349], revocations[0]
	revocations[10], revocations[200] = revocations[200], revocations[10]
	second, err := Build(revocations, cfg)
	require.NoError(t, err)

	assert.Equal(t, first.Manifest.RootHash, second.Manifest.RootHash)
	assert.Equal(t, first.Manifest.Shards, second.Manifest.Shards)
}

func TestBuild_DeduplicatesSerial(t *testing.T) {
	revocations := []Revocation{
		{Serial: "10", ReasonCode: 1, RevokedAt: time.Now()},
		{Serial: "10", ReasonCode: 2, RevokedAt: time.Now()},
		{Serial: "20", ReasonCode: 1, RevokedAt: time.Now()},
	}
	envelope, err := Build(revocations, BuildConfig{CRLNumber: 1, ShardSize: 10})
	require.NoError(t, err)

	assert.Equal(t, uint64(2), envelope.Manifest.TotalEntries)
	require.Len(t, envelope.Shards[0].Entries, 2)
	assert.Equal(t, "10", envelope.Shards[0].Entries[0].Serial)
	assert.Equal(t, "20", envelope.Shards[0].Entries[1].Serial)
}

func TestBuild_EmptyAndDefaults(t *testing.T) {
	envelope, err := Build(nil, BuildConfig{CRLNumber: 3})
	require.NoError(t, err)

	assert.Equal(t, DefaultShardSize, envelope.Manifest.ShardSize)
	assert.Equal(t, uint64(0), envelope.Manifest.TotalEntries)
	assert.Empty(t, envelope.Manifest.Shards)
	require.NoError(t, VerifyEnvelope(envelope))
}

func TestBuild_RejectsEmptySerial(t *testing.T) {
	_, err := Build([]Revocation{{Serial: ""}}, BuildConfig{CRLNumber: 1})
	assert.ErrorIs(t, err, ErrEmptyEntry)
}

func TestDelta_SelectsIntersectingShards(t *testing.T) {
	envelope, err := Build(testRevocations(2500), BuildConfig{
		CRLNumber: 9,
		ShardSize: 1000,
	})
	require.NoError(t, err)

	// Client already has sequence 1..1500: only shards 1 and 2 intersect.
	delta, err := Delta(envelope, 1500)
	require.NoError(t, err)
	assert.Equal(t, uint64(1500), delta.BaseSequence)
	require.Len(t, delta.Shards, 2)
	assert.Equal(t, uint64(1), delta.Shards[0].Index)
	assert.Equal(t, uint64(2), delta.Shards[1].Index)

	// A boundary exactly on a shard end excludes the finished shard.
	delta, err = Delta(envelope, 2000)
	require.NoError(t, err)
	require.Len(t, delta.Shards, 1)
	assert.Equal(t, uint64(2), delta.Shards[0].Index)

	// Up to date: no shards.
	delta, err = Delta(envelope, 2500)
	require.NoError(t, err)
	assert.Empty(t, delta.Shards)

	// Full request.
	delta, err = Delta(envelope, 0)
	require.NoError(t, err)
	assert.Len(t, delta.Shards, 3)
	assert.True(t, delta.Complete())

	_, err = Delta(nil, 0)
	assert.ErrorIs(t, err, ErrUnknownShard)
}

func TestShardAt(t *testing.T) {
	envelope, err := Build(testRevocations(10), BuildConfig{CRLNumber: 1, ShardSize: 4})
	require.NoError(t, err)

	shard, ok := ShardAt(envelope, 2)
	require.True(t, ok)
	assert.Equal(t, uint64(2), shard.Index)

	_, ok = ShardAt(envelope, 99)
	assert.False(t, ok)

	_, ok = ShardAt(nil, 0)
	assert.False(t, ok)
}
