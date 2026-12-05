package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/smallstep/certificates/api/render"
	"github.com/smallstep/certificates/crl"
	"github.com/smallstep/certificates/errs"
)

// CRLDeltaAuthority is the subset of the Authority interface required by the
// incremental CRL endpoints.
type CRLDeltaAuthority interface {
	GetCRLDeltaManifest() (*crl.Manifest, error)
	GetCRLDelta(baseSequence uint64) (*crl.DeltaEnvelope, error)
	GetCRLShard(index uint64) (*crl.Shard, error)
}

// CRLManifest is an HTTP handler that returns the manifest of the current CRL
// generation. The manifest describes the shard layout and carries the root
// hash that binds every shard together.
func CRLManifest(w http.ResponseWriter, r *http.Request) {
	auth, err := crlDeltaAuthority(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	manifest, err := auth.GetCRLDeltaManifest()
	if err != nil {
		render.Error(w, r, err)
		return
	}
	w.Header().Set("ETag", crlETag(manifest.CRLNumber))
	render.JSON(w, r, manifest)
}

// CRLDelta is an HTTP handler that returns the shards intersecting the
// requested sequence range. The baseSequence query parameter selects the
// sequence number the client already has up to; only entries with a strictly
// greater sequence number are returned. When the parameter is missing or zero
// the full sharded CRL is returned.
func CRLDelta(w http.ResponseWriter, r *http.Request) {
	auth, err := crlDeltaAuthority(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	baseSequence, err := parseBaseSequence(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	envelope, err := auth.GetCRLDelta(baseSequence)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	w.Header().Set("ETag", crlETag(envelope.Manifest.CRLNumber))
	w.Header().Set("X-CRL-Number", itoaInt64(envelope.Manifest.CRLNumber))
	w.Header().Set("X-CRL-Watermark", itoaUint64(envelope.Manifest.TotalEntries))
	render.JSON(w, r, envelope)
}

// CRLShard is an HTTP handler that returns a single shard identified by its
// zero-based shard index. Individual shard requests let clients fill holes
// after a truncated delta transfer without re-fetching the whole CRL.
func CRLShard(w http.ResponseWriter, r *http.Request) {
	auth, err := crlDeltaAuthority(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	index, err := parseShardIndex(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	shard, err := auth.GetCRLShard(index)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	render.JSON(w, r, shard)
}

// crlDeltaAuthority resolves the request Authority to the incremental CRL
// interface. A CA without a database that supports CRLs gets a 501 instead of
// panicking on a failed type assertion.
func crlDeltaAuthority(r *http.Request) (CRLDeltaAuthority, error) {
	auth, ok := mustAuthority(r.Context()).(CRLDeltaAuthority)
	if !ok {
		return nil, errs.NotImplemented("authority does not support incremental Certificate Revocation Lists")
	}
	return auth, nil
}

func parseBaseSequence(r *http.Request) (uint64, error) {
	raw := r.URL.Query().Get("baseSequence")
	if raw == "" {
		return 0, nil
	}
	baseSequence, err := parseUint64(raw)
	if err != nil {
		return 0, errs.BadRequest("query parameter 'baseSequence' must be a non-negative integer")
	}
	return baseSequence, nil
}

func parseShardIndex(r *http.Request) (uint64, error) {
	raw := chi.URLParam(r, "index")
	index, err := parseUint64(raw)
	if err != nil {
		return 0, errs.BadRequest("shard index must be a non-negative integer")
	}
	return index, nil
}

func crlETag(number int64) string {
	return `"crl-` + itoaInt64(number) + `"`
}
