// Package crl implements incremental, sharded distribution and local merging
// of certificate revocation lists (CRLs).
//
// The full CRL served at GET /crl is partitioned into fixed-size shards.
// Every revocation entry carries a 1-based, gap-free sequence number within a
// CRL generation (identified by the monotonically increasing CRL number). A
// manifest describes the shard layout and binds every shard together through a
// root hash, which allows clients to verify the integrity of a merged set even
// when the shards arrive out of order, more than once, or with holes in
// between.
package crl

import "time"

// DefaultShardSize is the number of revocation entries contained in a shard
// when no explicit shard size is configured.
const DefaultShardSize = 1000

// MaxShardSize caps the shard size accepted from a client request so that a
// single shard cannot be grown into an unbounded response.
const MaxShardSize = 100000

// RevokedEntry is a single revocation entry as distributed in a delta shard.
// It mirrors the information carried by an X.509 CRL entry.
type RevokedEntry struct {
	// Sequence is the 1-based position of the entry inside the CRL generation.
	// Sequence numbers are contiguous: for a CRL holding N entries the
	// sequences are 1..N.
	Sequence uint64 `json:"sequence"`

	// Serial is the certificate serial number in its decimal representation.
	Serial string `json:"serial"`

	// ReasonCode is the X.509 CRL reason code.
	ReasonCode int `json:"reasonCode"`

	// Reason is the human readable revocation reason.
	Reason string `json:"reason,omitempty"`

	// RevokedAt is the time at which the certificate was revoked.
	RevokedAt time.Time `json:"revokedAt"`

	// ExpiresAt is the expiration time of the revoked certificate. The zero
	// value means the expiration time is unknown.
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
}

// ShardMeta describes the range and integrity information of a single shard.
type ShardMeta struct {
	// Index is the zero-based shard index.
	Index uint64 `json:"index"`

	// StartSequence is the sequence number of the first entry of the shard
	// (inclusive).
	StartSequence uint64 `json:"startSequence"`

	// EndSequence is the sequence number of the last entry of the shard
	// (inclusive).
	EndSequence uint64 `json:"endSequence"`

	// Count is the number of entries carried by the shard.
	Count int `json:"count"`

	// Checksum is the lowercase hex encoded SHA-256 digest of the canonical
	// encoding of the entries carried by the shard.
	Checksum string `json:"checksum"`
}

// Contains reports whether the shard metadata covers the given sequence
// number.
func (m ShardMeta) Contains(sequence uint64) bool {
	return sequence >= m.StartSequence && sequence <= m.EndSequence
}

// Shard is a self-describing, independently verifiable partition of a CRL.
type Shard struct {
	// CRLNumber is the CRL generation the shard belongs to.
	CRLNumber int64 `json:"crlNumber"`

	ShardMeta

	// Entries are the revocation entries of the shard, ordered by sequence
	// number.
	Entries []RevokedEntry `json:"entries"`
}

// Manifest describes the full shard layout of a CRL generation and binds the
// shards together through a root hash.
type Manifest struct {
	// CRLNumber is the monotonically increasing CRL generation number.
	CRLNumber int64 `json:"crlNumber"`

	// TotalEntries is the total number of revocation entries in the CRL.
	TotalEntries uint64 `json:"totalEntries"`

	// ShardSize is the maximum number of entries per shard. Only the final
	// shard may contain fewer entries.
	ShardSize int `json:"shardSize"`

	// Shards holds the metadata of every shard, ordered by shard index.
	Shards []ShardMeta `json:"shards"`

	// RootHash is the lowercase hex encoded SHA-256 digest over the ordered
	// shard checksums. It changes whenever any shard of the CRL generation
	// changes.
	RootHash string `json:"rootHash"`

	// ThisUpdate is the issuance time of the CRL generation.
	ThisUpdate time.Time `json:"thisUpdate"`

	// NextUpdate is the expiration time of the CRL generation.
	NextUpdate time.Time `json:"nextUpdate"`

	// FullCRLHash is the lowercase hex encoded SHA-256 digest of the DER
	// encoded full CRL. It lets a client that also fetches the full CRL
	// confirm that the merged delta set represents exactly the signed CRL.
	FullCRLHash string `json:"fullCRLHash,omitempty"`
}

// ShardByIndex returns the metadata of the shard with the given index and
// reports whether the index exists.
func (m *Manifest) ShardByIndex(index uint64) (ShardMeta, bool) {
	if index >= uint64(len(m.Shards)) {
		return ShardMeta{}, false
	}
	return m.Shards[index], true
}

// ShardForSequence returns the metadata of the shard that covers the given
// sequence number and reports whether the sequence is part of the CRL.
func (m *Manifest) ShardForSequence(sequence uint64) (ShardMeta, bool) {
	if sequence == 0 || sequence > m.TotalEntries || m.ShardSize <= 0 {
		return ShardMeta{}, false
	}
	index := (sequence - 1) / uint64(m.ShardSize)
	return m.ShardByIndex(index)
}

// DeltaEnvelope is the response of an incremental CRL request. It contains the
// manifest of the current CRL generation together with every shard that
// intersects the requested sequence range.
type DeltaEnvelope struct {
	// BaseSequence is the sequence number the client already had up to. Only
	// entries with a sequence number strictly greater than BaseSequence are
	// included in Shards.
	BaseSequence uint64 `json:"baseSequence"`

	// Manifest is the manifest of the current CRL generation.
	Manifest Manifest `json:"manifest"`

	// Shards holds the shards intersecting the requested range. The shards may
	// be returned in any order and are individually checksummed.
	Shards []Shard `json:"shards"`
}

// Complete reports whether the envelope carries every shard of the manifest,
// i.e. whether it represents the full CRL generation rather than a delta.
func (e *DeltaEnvelope) Complete() bool {
	return e.BaseSequence == 0 && len(e.Shards) == len(e.Manifest.Shards)
}
