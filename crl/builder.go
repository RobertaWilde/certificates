package crl

import (
	"math/big"
	"slices"
	"time"
)

// Revocation is the builder input for a single revoked certificate.
type Revocation struct {
	Serial     string
	ReasonCode int
	Reason     string
	RevokedAt  time.Time
	ExpiresAt  time.Time
}

// BuildConfig carries the parameters of a CRL generation.
type BuildConfig struct {
	// CRLNumber is the monotonically increasing CRL generation number.
	CRLNumber int64

	// ShardSize is the maximum number of entries per shard. When it is not
	// positive DefaultShardSize is used.
	ShardSize int

	// ThisUpdate is the issuance time of the CRL generation.
	ThisUpdate time.Time

	// NextUpdate is the expiration time of the CRL generation.
	NextUpdate time.Time

	// FullCRLDER is the optional DER encoding of the signed full CRL. When
	// present, its hash is published in the manifest so that clients can cross
	// check the merged delta set against the signed object.
	FullCRLDER []byte
}

// normalizeShardSize validates the requested shard size and falls back to the
// defaults when needed.
func normalizeShardSize(shardSize int) int {
	switch {
	case shardSize <= 0:
		return DefaultShardSize
	case shardSize > MaxShardSize:
		return MaxShardSize
	default:
		return shardSize
	}
}

// compareSerial compares two decimal certificate serial numbers numerically.
// Serial numbers that cannot be parsed are compared as strings so that the
// ordering stays total and deterministic.
func compareSerial(a, b string) int {
	an, aErr := new(big.Int).SetString(a, 10)
	bn, bErr := new(big.Int).SetString(b, 10)
	if aErr && bErr {
		return an.Cmp(bn)
	}
	// Unparseable serials fall back to a lexicographic order so that the
	// ordering remains total and deterministic.
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// buildEntries converts revocations into ordered, sequentially numbered
// entries. Entries are sorted by serial number for a stable layout across CRL
// generations and duplicates on the serial number are removed.
func buildEntries(revocations []Revocation) ([]RevokedEntry, error) {
	filtered := make([]Revocation, 0, len(revocations))
	seen := make(map[string]struct{}, len(revocations))
	for _, revocation := range revocations {
		if revocation.Serial == "" {
			return nil, ErrEmptyEntry
		}
		if _, ok := seen[revocation.Serial]; ok {
			continue
		}
		seen[revocation.Serial] = struct{}{}
		filtered = append(filtered, revocation)
	}

	slices.SortFunc(filtered, func(a, b Revocation) int {
		return compareSerial(a.Serial, b.Serial)
	})

	entries := make([]RevokedEntry, len(filtered))
	for i, revocation := range filtered {
		entries[i] = RevokedEntry{
			Sequence:   uint64(i + 1),
			Serial:     revocation.Serial,
			ReasonCode: revocation.ReasonCode,
			Reason:     revocation.Reason,
			RevokedAt:  revocation.RevokedAt,
			ExpiresAt:  revocation.ExpiresAt,
		}
	}
	return entries, nil
}

// Build partitions the revocations into verified shards and produces the
// manifest of the CRL generation. The result is deterministic: building the
// same inputs twice yields byte-identical checksums and root hashes.
func Build(revocations []Revocation, cfg BuildConfig) (*DeltaEnvelope, error) {
	entries, err := buildEntries(revocations)
	if err != nil {
		return nil, err
	}

	shardSize := normalizeShardSize(cfg.ShardSize)
	metas := make([]ShardMeta, 0, (len(entries)+shardSize-1)/shardSize)
	shards := make([]Shard, 0, cap(metas))

	for start := 0; start < len(entries); start += shardSize {
		end := start + shardSize
		if end > len(entries) {
			end = len(entries)
		}
		shardEntries := entries[start:end]
		shard := Shard{
			CRLNumber: cfg.CRLNumber,
			ShardMeta: ShardMeta{
				Index:         uint64(len(metas)),
				StartSequence: shardEntries[0].Sequence,
				EndSequence:   shardEntries[len(shardEntries)-1].Sequence,
				Count:         len(shardEntries),
			},
			Entries: shardEntries,
		}

		checksum, err := shardChecksum(shard)
		if err != nil {
			return nil, err
		}
		shard.Checksum = checksum
		metas = append(metas, shard.ShardMeta)
		shards = append(shards, shard)
	}

	// An empty CRL still has a valid, empty layout.
	if len(entries) == 0 {
		metas = []ShardMeta{}
		shards = []Shard{}
	}

	root, err := rootHash(metas)
	if err != nil {
		return nil, err
	}

	manifest := Manifest{
		CRLNumber:    cfg.CRLNumber,
		TotalEntries: uint64(len(entries)),
		ShardSize:    shardSize,
		Shards:       metas,
		RootHash:     root,
		ThisUpdate:   cfg.ThisUpdate,
		NextUpdate:   cfg.NextUpdate,
	}
	if len(cfg.FullCRLDER) > 0 {
		manifest.FullCRLHash = hashBytes(cfg.FullCRLDER)
	}

	return &DeltaEnvelope{
		BaseSequence: 0,
		Manifest:     manifest,
		Shards:       shards,
	}, nil
}

// Delta returns a copy of the envelope restricted to the shards that
// intersect the sequence range strictly greater than baseSequence. Shards are
// fixed-size and immutable within a CRL generation, so a client only receives
// the shards it is missing.
func Delta(envelope *DeltaEnvelope, baseSequence uint64) (*DeltaEnvelope, error) {
	if envelope == nil {
		return nil, ErrUnknownShard
	}
	if baseSequence >= envelope.Manifest.TotalEntries {
		return &DeltaEnvelope{
			BaseSequence: baseSequence,
			Manifest:     envelope.Manifest,
			Shards:       []Shard{},
		}, nil
	}

	shards := make([]Shard, 0, len(envelope.Shards))
	for _, shard := range envelope.Shards {
		if shard.EndSequence > baseSequence {
			shards = append(shards, shard)
		}
	}

	return &DeltaEnvelope{
		BaseSequence: baseSequence,
		Manifest:     envelope.Manifest,
		Shards:       shards,
	}, nil
}

// ShardAt returns the shard with the given index from the envelope and
// reports whether it exists.
func ShardAt(envelope *DeltaEnvelope, index uint64) (Shard, bool) {
	if envelope == nil || index >= uint64(len(envelope.Shards)) {
		return Shard{}, false
	}
	return envelope.Shards[index], true
}
