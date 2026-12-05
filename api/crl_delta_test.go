package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smallstep/certificates/crl"
)

type mockCRLDeltaAuthority struct {
	Authority
	manifest *crl.Manifest
	envelope *crl.DeltaEnvelope
	shard    *crl.Shard
	err      error

	lastBase  uint64
	lastIndex uint64
}

func (m *mockCRLDeltaAuthority) GetCRLDeltaManifest() (*crl.Manifest, error) {
	return m.manifest, m.err
}

func (m *mockCRLDeltaAuthority) GetCRLDelta(baseSequence uint64) (*crl.DeltaEnvelope, error) {
	m.lastBase = baseSequence
	return m.envelope, m.err
}

func (m *mockCRLDeltaAuthority) GetCRLShard(index uint64) (*crl.Shard, error) {
	m.lastIndex = index
	return m.shard, m.err
}

func deltaTestEnvelope(t *testing.T) *crl.DeltaEnvelope {
	t.Helper()
	envelope, err := crl.Build([]crl.Revocation{
		{Serial: "1", ReasonCode: 1},
		{Serial: "2", ReasonCode: 1},
		{Serial: "3", ReasonCode: 1},
		{Serial: "4", ReasonCode: 1},
		{Serial: "5", ReasonCode: 1},
	}, crl.BuildConfig{CRLNumber: 11, ShardSize: 2})
	require.NoError(t, err)
	return envelope
}

func newDeltaRequest(t *testing.T, target string, urlParams map[string]string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	chiCtx := chi.NewRouteContext()
	for key, value := range urlParams {
		chiCtx.URLParams.Add(key, value)
	}
	return req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, chiCtx))
}

func TestCRLManifest(t *testing.T) {
	envelope := deltaTestEnvelope(t)
	mockAuth := &mockCRLDeltaAuthority{manifest: &envelope.Manifest}
	mockMustAuthority(t, mockAuth)

	req := newDeltaRequest(t, "http://example.com/1.0/crl/manifest", nil)
	w := httptest.NewRecorder()
	CRLManifest(w, req)

	res := w.Result()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, `"crl-11"`, res.Header.Get("ETag"))

	var manifest crl.Manifest
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(body, &manifest))
	assert.Equal(t, int64(11), manifest.CRLNumber)
	assert.Equal(t, uint64(5), manifest.TotalEntries)
	require.Len(t, manifest.Shards, 3)
}

func TestCRLDelta(t *testing.T) {
	envelope := deltaTestEnvelope(t)
	mockAuth := &mockCRLDeltaAuthority{envelope: envelope}
	mockMustAuthority(t, mockAuth)

	t.Run("default base sequence", func(t *testing.T) {
		req := newDeltaRequest(t, "http://example.com/1.0/crl/delta", nil)
		w := httptest.NewRecorder()
		CRLDelta(w, req)

		res := w.Result()
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.Equal(t, "11", res.Header.Get("X-CRL-Number"))
		assert.Equal(t, "5", res.Header.Get("X-CRL-Watermark"))

		var decoded crl.DeltaEnvelope
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(body, &decoded))
		assert.Len(t, decoded.Shards, 3)
		assert.Equal(t, uint64(0), mockAuth.lastBase)
	})

	t.Run("explicit base sequence", func(t *testing.T) {
		req := newDeltaRequest(t, "http://example.com/1.0/crl/delta?baseSequence=4", nil)
		w := httptest.NewRecorder()
		CRLDelta(w, req)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Equal(t, uint64(4), mockAuth.lastBase)
	})

	t.Run("invalid base sequence", func(t *testing.T) {
		req := newDeltaRequest(t, "http://example.com/1.0/crl/delta?baseSequence=-2", nil)
		w := httptest.NewRecorder()
		CRLDelta(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
	})
}

func TestCRLShard(t *testing.T) {
	envelope := deltaTestEnvelope(t)
	mockAuth := &mockCRLDeltaAuthority{shard: &envelope.Shards[2]}
	mockMustAuthority(t, mockAuth)

	t.Run("ok", func(t *testing.T) {
		req := newDeltaRequest(t, "http://example.com/1.0/crl/shards/2", map[string]string{"index": "2"})
		w := httptest.NewRecorder()
		CRLShard(w, req)

		res := w.Result()
		assert.Equal(t, http.StatusOK, res.StatusCode)

		var shard crl.Shard
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(body, &shard))
		assert.Equal(t, uint64(2), shard.Index)
		assert.Equal(t, uint64(2), mockAuth.lastIndex)
	})

	t.Run("invalid index", func(t *testing.T) {
		req := newDeltaRequest(t, "http://example.com/1.0/crl/shards/nope", map[string]string{"index": "nope"})
		w := httptest.NewRecorder()
		CRLShard(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
	})
}

// TestCRLDelta_UnsupportedAuthority makes sure an authority that does not
// implement CRLDeltaAuthority gets a 501 instead of a panic.
func TestCRLDelta_UnsupportedAuthority(t *testing.T) {
	mockMustAuthority(t, &mockAuthority{})

	req := newDeltaRequest(t, "http://example.com/1.0/crl/delta", nil)
	w := httptest.NewRecorder()
	CRLDelta(w, req)
	assert.Equal(t, http.StatusNotImplemented, w.Result().StatusCode)
}
