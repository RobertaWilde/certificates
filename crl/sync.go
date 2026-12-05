package crl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Fetcher abstracts the transport used to retrieve manifests, deltas and
// individual shards. It is an interface so that the sync logic can be tested
// without a running HTTP server.
type Fetcher interface {
	// FetchManifest returns the manifest of the current CRL generation.
	FetchManifest(ctx context.Context) (Manifest, error)

	// FetchDelta returns every shard intersecting the sequence range strictly
	// greater than baseSequence.
	FetchDelta(ctx context.Context, baseSequence uint64) (*DeltaEnvelope, error)

	// FetchShard returns a single shard by its index.
	FetchShard(ctx context.Context, index uint64) (Shard, error)
}

// HTTPFetcher is the default Fetcher implementation. It speaks the JSON
// endpoints exposed by the CA and is fully compatible with the existing
// GET /crl endpoint, which remains untouched.
type HTTPFetcher struct {
	// BaseURL is the CA base URL, for example https://ca.internal:443.
	BaseURL string

	// HTTPClient is used for all requests. When nil, http.DefaultClient is
	// used.
	HTTPClient *http.Client
}

func (f *HTTPFetcher) client() *http.Client {
	if f.HTTPClient != nil {
		return f.HTTPClient
	}
	return http.DefaultClient
}

func (f *HTTPFetcher) getJSON(ctx context.Context, path string, target any) error {
	endpoint, err := url.JoinPath(f.BaseURL, path)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := f.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("crl: unexpected status %d fetching %s: %s",
			resp.StatusCode, endpoint, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, target); err != nil {
		return err
	}
	return nil
}

// FetchManifest implements Fetcher.
func (f *HTTPFetcher) FetchManifest(ctx context.Context) (Manifest, error) {
	var manifest Manifest
	if err := f.getJSON(ctx, "/1.0/crl/manifest", &manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// FetchDelta implements Fetcher.
func (f *HTTPFetcher) FetchDelta(ctx context.Context, baseSequence uint64) (*DeltaEnvelope, error) {
	path := "/1.0/crl/delta?baseSequence=" + strconv.FormatUint(baseSequence, 10)
	var envelope DeltaEnvelope
	if err := f.getJSON(ctx, path, &envelope); err != nil {
		return nil, err
	}
	return &envelope, nil
}

// FetchShard implements Fetcher.
func (f *HTTPFetcher) FetchShard(ctx context.Context, index uint64) (Shard, error) {
	path := "/1.0/crl/shards/" + strconv.FormatUint(index, 10)
	var shard Shard
	if err := f.getJSON(ctx, path, &shard); err != nil {
		return Shard{}, err
	}
	return shard, nil
}

// Sync incrementally synchronizes a local Merger with the CA.
//
// When merger is nil, a brand new Merger is bootstrapped from the current
// manifest. When an existing merger is passed and the CA has moved to a new
// CRL generation, the local state is replaced (the new generation always
// contains the full revocation set). Within a generation, only the missing
// shards are fetched: the watermark drives a single delta request and any
// remaining holes are filled one shard at a time. Every shard is verified on
// arrival and merging is idempotent, so Sync is safe to retry.
func Sync(ctx context.Context, fetcher Fetcher, merger *Merger) (*Merger, error) {
	manifest, err := fetcher.FetchManifest(ctx)
	if err != nil {
		return nil, err
	}
	if err := VerifyManifest(manifest); err != nil {
		return nil, err
	}

	// Bootstrap or detect a CRL generation rollover.
	if merger == nil || merger.CRLNumber() != manifest.CRLNumber {
		merger, err = NewMerger(manifest)
		if err != nil {
			return nil, err
		}
	}

	// One delta request covering everything after the local watermark. This
	// is the common path: a client that polls regularly only receives the new
	// tail shards.
	envelope, err := fetcher.FetchDelta(ctx, merger.Watermark())
	if err != nil {
		return nil, err
	}
	for _, shard := range envelope.Shards {
		if err := merger.ApplyShard(shard); err != nil {
			return nil, err
		}
	}

	// Fill any remaining holes (for example shards lost to a truncated
	// response) with targeted single-shard requests.
	for _, index := range merger.MissingShards() {
		shard, err := fetcher.FetchShard(ctx, index)
		if err != nil {
			return nil, err
		}
		if err := merger.ApplyShard(shard); err != nil {
			return nil, err
		}
	}

	if err := merger.VerifyComplete(); err != nil {
		return nil, err
	}
	return merger, nil
}
