# Incremental, sharded CRL distribution

Package `crl` replaces the "download the whole CRL every time" model with an
incremental, sharded protocol while keeping the existing `GET /crl` DER/PEM
endpoint untouched.

## Model

A CRL generation is identified by the existing, monotonically increasing CRL
number. Within a generation the revocation entries are sorted by serial
number and assigned contiguous 1-based **sequence numbers** `1..N`. The
entries are partitioned into fixed-size **shards**:

- shard 0 covers sequences `1..shardSize`,
- shard 1 covers `shardSize+1..2*shardSize`,
- and so on; only the final shard may be shorter.

Each shard carries a SHA-256 checksum over a canonical JSON encoding of its
entries. The **manifest** lists every shard (`index`, `startSequence`,
`endSequence`, `count`, `checksum`) and a `rootHash` computed over the ordered
shard checksums, plus an optional hash of the full signed DER CRL. Shards are
immutable inside a CRL generation, so they can be cached aggressively.

## HTTP surface

All new endpoints return JSON and are mounted under both `/crl/...` and
`/1.0/crl/...`:

- `GET /crl/manifest` — current shard layout and root hash.
- `GET /crl/delta?baseSequence=<n>` — every shard intersecting the sequence
  range strictly greater than `n`; `n=0` (or omitted) returns the full set.
- `GET /crl/shards/{index}` — a single shard, used to fill individual holes.

The legacy `GET /crl` (DER/PEM) is unchanged, so existing clients keep working.

## Local merge and the shard/sequence/merged-range index

`Merger` maintains a **shard → sequence → merged-ranges** index
(`ShardIndexEntry`): for every shard it records the declared range and the
disjoint, coalesced sequence sub-ranges that have been merged. A `watermark`
tracks the highest sequence for which `1..watermark` is contiguous.

The merge is **idempotent**: applying the same shard any number of times
produces identical state, because each shard is verified before touching
state, duplicate entries are skipped, and ranges are coalesced.

## Integrity checks

1. Per shard: canonical checksum, declared count, contiguous sequences and
   range bounds (`ErrChecksumMismatch` / `ErrShardRange`).
2. Manifest: gap-free shard layout and recomputed `rootHash`
   (`VerifyManifest`, `ErrRootHashMismatch`).
3. Whole merged set: `VerifyComplete` re-derives the root hash only once every
   shard is present (`ErrIncomplete` while holes remain).
4. Optional cross check against the signed DER CRL via `VerifyFullCRL`.

## Edge cases

- **Out-of-order arrival** — shards are accepted in any order; the index
  retains them while the watermark only advances over the contiguous prefix.
- **Duplicate shards** — verified and skipped; no duplicate entries or ranges.
- **Missing middle shard** — watermark stops at the hole and
  `MissingShards` reports exactly what to refetch.
- **Truncated list** — a shard with missing entries fails its count/checksum
  check and is rejected before any state changes; `Sync` then refetches the
  missing shards individually.
- **CRL generation rollover** — `Sync` detects a new CRL number and rebuilds
  local state from the new manifest; the new generation always contains the
  full revocation set.

## Performance

Merging a 100,000-entry CRL (100 shards), including checksum verification and
index maintenance, runs in roughly 35-40ms on a modern x86 core — well inside
the 500ms budget. See `BenchmarkMerger_Apply100k`.
