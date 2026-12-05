package crl

import "errors"

var (
	// ErrChecksumMismatch is returned when the checksum of a received shard
	// does not match the checksum declared in its metadata. It covers
	// corrupted payloads as well as truncated responses, where entries are
	// missing from the shard.
	ErrChecksumMismatch = errors.New("crl: shard checksum mismatch")

	// ErrRootHashMismatch is returned when the root hash computed from the
	// merged shard checksums does not match the root hash of the manifest.
	ErrRootHashMismatch = errors.New("crl: manifest root hash mismatch")

	// ErrUnknownShard is returned when a shard cannot be located in the
	// manifest, either because its index is out of range or because its
	// sequence range does not match the manifest layout.
	ErrUnknownShard = errors.New("crl: shard is not part of the manifest")

	// ErrShardRange is returned when a shard declares an inconsistent
	// sequence range, for example an end sequence lower than its start.
	ErrShardRange = errors.New("crl: invalid shard sequence range")

	// ErrManifestMismatch is returned when a shard belongs to a different CRL
	// generation than the manifest it is merged against.
	ErrManifestMismatch = errors.New("crl: shard does not belong to the manifest CRL number")

	// ErrIncomplete is returned when an operation requires the complete CRL
	// generation but one or more shards are still missing.
	ErrIncomplete = errors.New("crl: merged CRL is incomplete: one or more shards are missing")

	// ErrTruncated is returned when an envelope does not carry every shard
	// that it claims to cover, for example because the connection dropped
	// while a full or delta response was being transferred.
	ErrTruncated = errors.New("crl: response is truncated: one or more expected shards are missing")

	// ErrEmptyEntry is returned by the builder when a revocation entry without
	// a serial number is encountered.
	ErrEmptyEntry = errors.New("crl: revocation entry is missing a serial number")
)
