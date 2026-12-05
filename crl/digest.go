package crl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

// canonicalEntry is the deterministic, JSON-based on-the-wire representation
// used for checksum computation. All fields are emitted, including zero
// values, so the digest is independent of omitempty rules on RevokedEntry.
type canonicalEntry struct {
	Sequence   uint64 `json:"sequence"`
	Serial     string `json:"serial"`
	ReasonCode int    `json:"reasonCode"`
	Reason     string `json:"reason"`
	RevokedAt  string `json:"revokedAt"`
	ExpiresAt  string `json:"expiresAt"`
}

// canonicalShard binds a shard's identity to its entries for digesting.
type canonicalShard struct {
	CRLNumber     int64            `json:"crlNumber"`
	Index         uint64           `json:"index"`
	StartSequence uint64           `json:"startSequence"`
	EndSequence   uint64           `json:"endSequence"`
	Entries       []canonicalEntry `json:"entries"`
}

// marshalCanonical renders a shard into a stable byte representation. Time
// values are normalized to RFC3339Nano in UTC so that equal entries always
// produce equal bytes regardless of their original location.
func marshalCanonical(s Shard) ([]byte, error) {
	entries := make([]canonicalEntry, len(s.Entries))
	for i, entry := range s.Entries {
		entries[i] = canonicalEntry{
			Sequence:   entry.Sequence,
			Serial:     entry.Serial,
			ReasonCode: entry.ReasonCode,
			Reason:     entry.Reason,
			RevokedAt:  entry.RevokedAt.UTC().Format(rfc3339Nano),
			ExpiresAt:  formatCanonicalTime(entry.ExpiresAt),
		}
	}

	return json.Marshal(canonicalShard{
		CRLNumber:     s.CRLNumber,
		Index:         s.Index,
		StartSequence: s.StartSequence,
		EndSequence:   s.EndSequence,
		Entries:       entries,
	})
}

func formatCanonicalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(rfc3339Nano)
}

const rfc3339Nano = "2006-01-02T15:04:05.999999999Z07:00"

// shardChecksum returns the lowercase hex encoded SHA-256 digest of the
// canonical encoding of the shard.
func shardChecksum(s Shard) (string, error) {
	b, err := marshalCanonical(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// rootHash returns the lowercase hex encoded SHA-256 digest over the ordered
// shard checksums declared in the manifest. Each checksum is decoded from hex
// into its raw bytes before hashing so that casing differences cannot change
// the result.
func rootHash(metas []ShardMeta) (string, error) {
	h := sha256.New()
	for _, meta := range metas {
		raw, err := hex.DecodeString(meta.Checksum)
		if err != nil {
			return "", err
		}
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashBytes returns the lowercase hex encoded SHA-256 digest of the given
// bytes. It is used for the optional full CRL DER hash.
func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// parseChecksum decodes a lowercase hex encoded SHA-256 checksum and reports
// whether it is well formed and has the expected length.
func parseChecksum(checksum string) error {
	raw, err := hex.DecodeString(checksum)
	if err != nil {
		return err
	}
	if len(raw) != sha256.Size {
		return strconv.ErrSyntax
	}
	return nil
}
