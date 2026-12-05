package crl

import (
	"crypto/sha256"
	"encoding/hex"
)

// VerifyManifest checks that the manifest is internally consistent: shard
// indexes are contiguous, sequence ranges partition 1..TotalEntries without
// gaps or overlaps, every checksum is a well formed SHA-256 digest and the
// declared root hash matches the checksums.
func VerifyManifest(manifest Manifest) error {
	if manifest.ShardSize <= 0 {
		return ErrShardRange
	}

	var expectedStart uint64 = 1
	for i, meta := range manifest.Shards {
		if meta.Index != uint64(i) {
			return ErrUnknownShard
		}
		if meta.StartSequence != expectedStart {
			return ErrShardRange
		}
		if meta.EndSequence < meta.StartSequence {
			return ErrShardRange
		}
		if meta.Count <= 0 || uint64(meta.Count) != meta.EndSequence-meta.StartSequence+1 {
			return ErrShardRange
		}
		// Only the final shard is allowed to be shorter than ShardSize.
		if i < len(manifest.Shards)-1 && meta.Count != manifest.ShardSize {
			return ErrShardRange
		}
		if err := parseChecksum(meta.Checksum); err != nil {
			return ErrChecksumMismatch
		}
		expectedStart = meta.EndSequence + 1
	}

	if len(manifest.Shards) == 0 {
		if manifest.TotalEntries != 0 {
			return ErrShardRange
		}
	} else if expectedStart-1 != manifest.TotalEntries {
		return ErrShardRange
	}

	root, err := rootHash(manifest.Shards)
	if err != nil {
		return err
	}
	if root != manifest.RootHash {
		return ErrRootHashMismatch
	}
	return nil
}

// VerifyShard independently checks a shard against its manifest entry. It
// performs the same checks as Merger.ApplyShard without requiring a Merger,
// which is convenient for one-off validation on the fetch path.
func VerifyShard(manifest Manifest, shard Shard) error {
	if shard.CRLNumber != manifest.CRLNumber {
		return ErrManifestMismatch
	}

	meta, ok := manifest.ShardByIndex(shard.Index)
	if !ok {
		return ErrUnknownShard
	}
	if shard.StartSequence != meta.StartSequence || shard.EndSequence != meta.EndSequence {
		return ErrUnknownShard
	}
	if shard.Count != len(shard.Entries) {
		return ErrChecksumMismatch
	}

	expected := shard.StartSequence
	for _, entry := range shard.Entries {
		if entry.Sequence != expected || entry.Serial == "" {
			return ErrShardRange
		}
		expected++
	}
	if expected != shard.EndSequence+1 {
		return ErrChecksumMismatch
	}

	checksum, err := shardChecksum(shard)
	if err != nil {
		return err
	}
	if checksum != shard.Checksum || shard.Checksum != meta.Checksum {
		return ErrChecksumMismatch
	}
	return nil
}

// VerifyEnvelope validates every shard carried by an envelope against the
// manifest, confirms that each shard is present at most once and that every
// shard intersecting the declared BaseSequence is included. A truncated
// response, where the connection dropped before the transfer finished, is
// therefore reported as ErrTruncated rather than silently accepted.
func VerifyEnvelope(envelope *DeltaEnvelope) error {
	if envelope == nil {
		return ErrUnknownShard
	}
	if err := VerifyManifest(envelope.Manifest); err != nil {
		return err
	}

	seen := make(map[uint64]struct{}, len(envelope.Shards))
	for _, shard := range envelope.Shards {
		if err := VerifyShard(envelope.Manifest, shard); err != nil {
			return err
		}
		if _, dup := seen[shard.Index]; dup {
			return ErrUnknownShard
		}
		seen[shard.Index] = struct{}{}
	}

	// Every shard whose range extends past BaseSequence must be present. This
	// covers both full envelopes (BaseSequence == 0) and delta envelopes.
	for _, meta := range envelope.Manifest.Shards {
		if meta.EndSequence <= envelope.BaseSequence {
			continue
		}
		if _, ok := seen[meta.Index]; !ok {
			return ErrTruncated
		}
	}
	return nil
}

// VerifyFullCRL compares the SHA-256 digest of the DER encoded full CRL with
// the FullCRLHash recorded in the manifest. It is the final cross check that
// the merged, verified delta set represents exactly the signed CRL served at
// GET /crl.
func VerifyFullCRL(manifest Manifest, der []byte) error {
	if manifest.FullCRLHash == "" {
		return ErrRootHashMismatch
	}
	sum := sha256.Sum256(der)
	if hex.EncodeToString(sum[:]) != manifest.FullCRLHash {
		return ErrChecksumMismatch
	}
	return nil
}
