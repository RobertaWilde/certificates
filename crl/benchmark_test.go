package crl

import (
	"testing"
)

// BenchmarkMerger_Apply100k measures the end-to-end incremental merge of a
// 100,000-entry CRL, including shard checksum verification and maintenance of
// the shard/sequence/merged-range index. The required budget is 500ms.
func BenchmarkMerger_Apply100k(b *testing.B) {
	envelope, err := Build(testRevocations(100000), BuildConfig{
		CRLNumber: 1,
		ShardSize: DefaultShardSize,
	})
	if err != nil {
		b.Fatal(err)
	}

	// Touch the shards once outside the timing loop so allocations inside the
	// loop reflect only merge work.
	if len(envelope.Shards) != 100 {
		b.Fatalf("expected 100 shards, got %d", len(envelope.Shards))
	}

	b.ReportAllocs()
	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		merger, err := NewMerger(envelope.Manifest)
		if err != nil {
			b.Fatal(err)
		}
		// Apply the shards in the received order, shuffled on purpose to
		// exercise out-of-order bookkeeping on every iteration.
		for i := range envelope.Shards {
			index := (i * 37) % len(envelope.Shards)
			if err := merger.ApplyShard(envelope.Shards[index]); err != nil {
				b.Fatal(err)
			}
		}
		if err := merger.VerifyComplete(); err != nil {
			b.Fatal(err)
		}
		if merger.Watermark() != 100000 {
			b.Fatalf("expected watermark 100000, got %d", merger.Watermark())
		}
	}
}

// BenchmarkBuild_100k measures the server-side sharding of a 100,000-entry
// CRL including all checksum and root hash computation.
func BenchmarkBuild_100k(b *testing.B) {
	revocations := testRevocations(100000)
	cfg := BuildConfig{CRLNumber: 1, ShardSize: DefaultShardSize}

	b.ReportAllocs()
	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		envelope, err := Build(revocations, cfg)
		if err != nil {
			b.Fatal(err)
		}
		if envelope.Manifest.TotalEntries != 100000 {
			b.Fatalf("expected 100000 entries, got %d", envelope.Manifest.TotalEntries)
		}
	}
}
