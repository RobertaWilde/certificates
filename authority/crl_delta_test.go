package authority

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smallstep/certificates/authority/config"
	"github.com/smallstep/certificates/crl"
	"github.com/smallstep/certificates/db"
)

func deltaTestAuthority(t *testing.T, revoked []db.RevokedCertificateInfo, crlInfo db.CertificateRevocationListInfo) *Authority {
	t.Helper()

	var stored db.CertificateRevocationListInfo = crlInfo
	a := testAuthority(t, WithDatabase(&db.MockAuthDB{
		MGetCRL: func() (*db.CertificateRevocationListInfo, error) {
			return &stored, nil
		},
		MGetRevokedCertificates: func() (*[]db.RevokedCertificateInfo, error) {
			return &revoked, nil
		},
	}))
	a.config.CRL = &config.CRLConfig{Enabled: true}
	return a
}

func deltaRevoked(n int) []db.RevokedCertificateInfo {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	revoked := make([]db.RevokedCertificateInfo, n)
	for i := 0; i < n; i++ {
		revoked[i] = db.RevokedCertificateInfo{
			Serial:     strconv.FormatUint(uint64(i+1), 10),
			ReasonCode: 1,
			Reason:     "key compromise",
			RevokedAt:  now.Add(time.Duration(i) * time.Second),
			ExpiresAt:  now.Add(24 * time.Hour),
		}
	}
	return revoked
}

func TestAuthority_CRLDelta_BuildCacheAndDelta(t *testing.T) {
	revoked := deltaRevoked(2500)
	crlInfo := db.CertificateRevocationListInfo{
		Number:    42,
		ExpiresAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Duration:  24 * time.Hour,
		DER:       []byte{0x30, 0x82, 0x01, 0x02},
	}
	a := deltaTestAuthority(t, revoked, crlInfo)

	manifest, err := a.GetCRLDeltaManifest()
	require.NoError(t, err)
	assert.Equal(t, int64(42), manifest.CRLNumber)
	assert.Equal(t, uint64(2500), manifest.TotalEntries)
	assert.Equal(t, crl.DefaultShardSize, manifest.ShardSize)
	require.Len(t, manifest.Shards, 3)
	require.NoError(t, crl.VerifyManifest(*manifest))

	// The DER hash is propagated so clients can cross check the signed CRL.
	assert.NotEmpty(t, manifest.FullCRLHash)

	// Full delta.
	full, err := a.GetCRLDelta(0)
	require.NoError(t, err)
	assert.Len(t, full.Shards, 3)
	require.NoError(t, crl.VerifyEnvelope(full))

	// Incremental delta after sequence 1500 only carries the tail shards.
	delta, err := a.GetCRLDelta(1500)
	require.NoError(t, err)
	assert.Equal(t, uint64(1500), delta.BaseSequence)
	require.Len(t, delta.Shards, 2)
	assert.Equal(t, uint64(1), delta.Shards[0].Index)

	// Up to date client gets an empty shard list.
	upToDate, err := a.GetCRLDelta(2500)
	require.NoError(t, err)
	assert.Empty(t, upToDate.Shards)

	// Individual shard lookup.
	shard, err := a.GetCRLShard(2)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), shard.Index)
	require.NoError(t, crl.VerifyShard(*manifest, *shard))

	_, err = a.GetCRLShard(99)
	require.Error(t, err)

	// Cache hit: a second manifest call returns the same pointer.
	again, err := a.GetCRLDeltaManifest()
	require.NoError(t, err)
	assert.Equal(t, manifest, again)
}

func TestAuthority_CRLDelta_CacheInvalidatesOnNewGeneration(t *testing.T) {
	revoked := deltaRevoked(100)
	crlInfo := db.CertificateRevocationListInfo{Number: 1, DER: []byte{1}}

	var stored db.CertificateRevocationListInfo = crlInfo
	a := testAuthority(t, WithDatabase(&db.MockAuthDB{
		MGetCRL: func() (*db.CertificateRevocationListInfo, error) {
			return &stored, nil
		},
		MGetRevokedCertificates: func() (*[]db.RevokedCertificateInfo, error) {
			return &revoked, nil
		},
	}))
	a.config.CRL = &config.CRLConfig{Enabled: true}

	first, err := a.GetCRLDeltaManifest()
	require.NoError(t, err)
	assert.Equal(t, int64(1), first.CRLNumber)

	// A new CRL generation invalidates the cache entry.
	stored = db.CertificateRevocationListInfo{Number: 2, DER: []byte{2}}
	second, err := a.GetCRLDeltaManifest()
	require.NoError(t, err)
	assert.Equal(t, int64(2), second.CRLNumber)
	assert.NotEqual(t, first.RootHash, second.RootHash)
}

func TestAuthority_CRLDelta_DisabledAndUnsupported(t *testing.T) {
	a := testAuthority(t)

	// CRL disabled.
	_, err := a.GetCRLDeltaManifest()
	require.Error(t, err)

	// Enabled but a database without CRL support.
	a.config.CRL = &config.CRLConfig{Enabled: true}
	_, err = a.GetCRLDelta(0)
	require.Error(t, err)

	_, err = a.GetCRLShard(0)
	require.Error(t, err)
}
