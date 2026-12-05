package authority

import (
	"net/http"
	"sync"

	"github.com/pkg/errors"

	"github.com/smallstep/certificates/crl"
	"github.com/smallstep/certificates/db"
	"github.com/smallstep/certificates/errs"
)

// crlDeltaCache caches the sharded representation of the current CRL
// generation. The cache key is the CRL number, which is monotonic: a new CRL
// generation invalidates the previous entry automatically.
type crlDeltaCache struct {
	mu       sync.RWMutex
	number   int64
	envelope *crl.DeltaEnvelope
}

// GetCRLDeltaManifest returns the manifest of the current CRL generation.
func (a *Authority) GetCRLDeltaManifest() (*crl.Manifest, error) {
	envelope, err := a.getCRLDeltaEnvelope()
	if err != nil {
		return nil, err
	}
	manifest := envelope.Manifest
	return &manifest, nil
}

// GetCRLDelta returns the shards of the current CRL generation that intersect
// the sequence range strictly greater than baseSequence. A baseSequence of
// zero returns the full, sharded CRL.
func (a *Authority) GetCRLDelta(baseSequence uint64) (*crl.DeltaEnvelope, error) {
	envelope, err := a.getCRLDeltaEnvelope()
	if err != nil {
		return nil, err
	}
	return crl.Delta(envelope, baseSequence)
}

// GetCRLShard returns a single, independently verifiable CRL shard by index.
func (a *Authority) GetCRLShard(index uint64) (*crl.Shard, error) {
	envelope, err := a.getCRLDeltaEnvelope()
	if err != nil {
		return nil, err
	}

	shard, ok := crl.ShardAt(envelope, index)
	if !ok {
		return nil, errs.NotFound("crl shard %d does not exist", index)
	}
	return &shard, nil
}

// getCRLDeltaEnvelope returns the cached sharded CRL, rebuilding it when the
// underlying CRL generation has changed.
func (a *Authority) getCRLDeltaEnvelope() (*crl.DeltaEnvelope, error) {
	if !a.config.CRL.IsEnabled() {
		return nil, errs.Wrap(http.StatusNotFound,
			errors.Errorf("Certificate Revocation Lists are not enabled"),
			"authority.getCRLDeltaEnvelope")
	}

	crlDB, ok := a.db.(db.CertificateRevocationListDB)
	if !ok {
		return nil, errs.Wrap(http.StatusNotImplemented,
			errors.Errorf("Database does not support Certificate Revocation Lists"),
			"authority.getCRLDeltaEnvelope")
	}

	crlInfo, err := crlDB.GetCRL()
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err,
			"authority.getCRLDeltaEnvelope")
	}
	if crlInfo == nil {
		return nil, errs.New(http.StatusNotFound, "no CRL available")
	}

	a.crlDeltaCache.mu.RLock()
	if a.crlDeltaCache.envelope != nil && a.crlDeltaCache.number == crlInfo.Number {
		envelope := a.crlDeltaCache.envelope
		a.crlDeltaCache.mu.RUnlock()
		return envelope, nil
	}
	a.crlDeltaCache.mu.RUnlock()

	return a.buildCRLDeltaEnvelope(crlDB, crlInfo)
}

// buildCRLDeltaEnvelope rebuilds the sharded CRL and updates the cache. The
// crlMutex is shared with full CRL generation so that sharding cannot race a
// regeneration of the underlying data.
func (a *Authority) buildCRLDeltaEnvelope(
	crlDB db.CertificateRevocationListDB,
	crlInfo *db.CertificateRevocationListInfo,
) (*crl.DeltaEnvelope, error) {
	a.crlMutex.Lock()
	defer a.crlMutex.Unlock()

	// Re-check under the write lock: another request may have rebuilt the
	// envelope while we waited.
	a.crlDeltaCache.mu.RLock()
	if a.crlDeltaCache.envelope != nil && a.crlDeltaCache.number == crlInfo.Number {
		envelope := a.crlDeltaCache.envelope
		a.crlDeltaCache.mu.RUnlock()
		return envelope, nil
	}
	a.crlDeltaCache.mu.RUnlock()

	revokedList, err := crlDB.GetRevokedCertificates()
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err,
			"authority.buildCRLDeltaEnvelope; could not retrieve revoked certificates")
	}

	revocations := make([]crl.Revocation, 0, len(*revokedList))
	for _, revoked := range *revokedList {
		revocations = append(revocations, crl.Revocation{
			Serial:     revoked.Serial,
			ReasonCode: revoked.ReasonCode,
			Reason:     revoked.Reason,
			RevokedAt:  revoked.RevokedAt,
			ExpiresAt:  revoked.ExpiresAt,
		})
	}

	envelope, err := crl.Build(revocations, crl.BuildConfig{
		CRLNumber:  crlInfo.Number,
		ShardSize:  crl.DefaultShardSize,
		ThisUpdate: crlInfo.ExpiresAt.Add(-crlInfo.Duration),
		NextUpdate: crlInfo.ExpiresAt,
		FullCRLDER: crlInfo.DER,
	})
	if err != nil {
		return nil, errs.Wrap(http.StatusInternalServerError, err,
			"authority.buildCRLDeltaEnvelope; could not build sharded CRL")
	}

	a.crlDeltaCache.mu.Lock()
	a.crlDeltaCache.number = crlInfo.Number
	a.crlDeltaCache.envelope = envelope
	a.crlDeltaCache.mu.Unlock()

	return envelope, nil
}
