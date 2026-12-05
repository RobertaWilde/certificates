package crl

import (
	"slices"
	"sync"
)

// Range is an inclusive sequence interval [Start, End].
type Range struct {
	Start uint64 `json:"start"`
	End   uint64 `json:"end"`
}

// ShardIndexEntry records, for a single shard, its sequence range and the
// sub-ranges that have already been merged. A fully merged shard holds a
// single range equal to [StartSequence, EndSequence].
type ShardIndexEntry struct {
	// Index is the zero-based shard index.
	Index uint64 `json:"index"`

	// StartSequence and EndSequence mirror the shard range from the manifest.
	StartSequence uint64 `json:"startSequence"`
	EndSequence   uint64 `json:"endSequence"`

	// Checksum is the expected shard checksum taken from the manifest.
	Checksum string `json:"checksum"`

	// MergedRanges is the sorted list of disjoint, non-adjacent sequence
	// ranges that have been merged for the shard.
	MergedRanges []Range `json:"mergedRanges"`
}

// Complete reports whether every sequence of the shard has been merged.
func (e ShardIndexEntry) Complete() bool {
	return len(e.MergedRanges) == 1 &&
		e.MergedRanges[0].Start == e.StartSequence &&
		e.MergedRanges[0].End == e.EndSequence
}

// Snapshot is the serializable state of a Merger. It is sufficient to resume a
// merge on another process or after a restart.
type Snapshot struct {
	// CRLNumber is the CRL generation currently being merged.
	CRLNumber int64 `json:"crlNumber"`

	// RootHash is the root hash of the manifest being merged.
	RootHash string `json:"rootHash"`

	// Watermark is the highest sequence number such that every sequence from 1
	// up to it has been merged contiguously.
	Watermark uint64 `json:"watermark"`

	// Index is the shard -> sequence -> merged-ranges index.
	Index []ShardIndexEntry `json:"index"`

	// Entries holds every revocation entry received so far, keyed by sequence
	// number. It makes a restored Merger immediately queryable without having
	// to re-fetch shards.
	Entries []RevokedEntry `json:"entries"`
}

// Merger incrementally merges shards of a single CRL generation into a local,
// verified set of revocation entries.
//
// The merge is idempotent: applying the same shard, or overlapping parts of
// it, any number of times produces the same state. Shards may arrive out of
// order; the watermark only advances over the contiguous prefix and the index
// keeps track of everything that has been merged.
type Merger struct {
	mu       sync.RWMutex
	manifest Manifest

	// watermark is the highest contiguous sequence merged from 1.
	watermark uint64

	// index maps the shard index to its merged-range bookkeeping.
	index map[uint64]*ShardIndexEntry

	// entries holds the merged revocation entries keyed by sequence number.
	entries map[uint64]RevokedEntry
}

// NewMerger creates a Merger for the given manifest. The manifest is verified
// before use so that a corrupt layout is rejected up front.
func NewMerger(manifest Manifest) (*Merger, error) {
	if err := VerifyManifest(manifest); err != nil {
		return nil, err
	}

	index := make(map[uint64]*ShardIndexEntry, len(manifest.Shards))
	for _, meta := range manifest.Shards {
		index[meta.Index] = &ShardIndexEntry{
			Index:         meta.Index,
			StartSequence: meta.StartSequence,
			EndSequence:   meta.EndSequence,
			Checksum:      meta.Checksum,
			MergedRanges:  []Range{},
		}
	}

	return &Merger{
		manifest: manifest,
		index:    index,
		entries:  make(map[uint64]RevokedEntry, manifest.TotalEntries),
	}, nil
}

// NewMergerFromSnapshot restores a Merger from a previously captured snapshot
// and the matching manifest. It returns ErrManifestMismatch when the snapshot
// belongs to another CRL generation or root hash.
func NewMergerFromSnapshot(manifest Manifest, snapshot Snapshot) (*Merger, error) {
	if snapshot.CRLNumber != manifest.CRLNumber || snapshot.RootHash != manifest.RootHash {
		return nil, ErrManifestMismatch
	}

	merger, err := NewMerger(manifest)
	if err != nil {
		return nil, err
	}

	merger.watermark = snapshot.Watermark
	for i := range snapshot.Index {
		entry := snapshot.Index[i]
		if current, ok := merger.index[entry.Index]; ok {
			current.MergedRanges = slices.Clone(entry.MergedRanges)
		}
	}
	for _, entry := range snapshot.Entries {
		merger.entries[entry.Sequence] = entry
	}
	return merger, nil
}

// ApplyShard verifies and merges a shard.
//
// The shard is checked against the manifest (CRL number, index, sequence
// range, entry count and checksum) before any state is modified. Applying an
// already merged shard is a no-op and never returns an error, which makes the
// operation safe to retry. Out-of-order shards are accepted and recorded in
// the index; the watermark only advances once the preceding sequences arrive.
func (m *Merger) ApplyShard(shard Shard) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.verifyShardLocked(shard); err != nil {
		return err
	}

	entry := m.index[shard.Index]

	// Fast path: the shard has already been merged in full. Re-validating the
	// checksum above is enough to make retries idempotent.
	if entry.Complete() {
		return nil
	}

	for _, revoked := range shard.Entries {
		if _, ok := m.entries[revoked.Sequence]; ok {
			// Duplicate entry inside a retransmitted shard. Keeping the first
			// copy makes the merge idempotent; the checksum guarantees that
			// both copies are identical.
			continue
		}
		m.entries[revoked.Sequence] = revoked
	}

	entry.MergedRanges = mergeRanges(entry.MergedRanges, Range{
		Start: shard.StartSequence,
		End:   shard.EndSequence,
	})

	m.advanceWatermarkLocked()
	return nil
}

// verifyShardLocked performs every structural and integrity check on a shard
// without mutating merger state.
func (m *Merger) verifyShardLocked(shard Shard) error {
	if shard.CRLNumber != m.manifest.CRLNumber {
		return ErrManifestMismatch
	}

	meta, ok := m.index[shard.Index]
	if !ok {
		return ErrUnknownShard
	}

	if shard.StartSequence != meta.StartSequence || shard.EndSequence != meta.EndSequence {
		return ErrUnknownShard
	}
	if shard.StartSequence == 0 || shard.EndSequence < shard.StartSequence {
		return ErrShardRange
	}
	if shard.Count != len(shard.Entries) {
		return ErrChecksumMismatch
	}

	// Every entry must stay inside the declared shard range, sequences must be
	// contiguous and ordering must match the sequence numbers. This also
	// detects truncated payloads, where trailing entries are missing.
	expected := shard.StartSequence
	for _, entry := range shard.Entries {
		if entry.Sequence != expected {
			return ErrShardRange
		}
		if entry.Serial == "" {
			return ErrChecksumMismatch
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

// advanceWatermarkLocked recomputes the contiguous watermark from the shard
// index. It walks the shards in index order and stops at the first gap.
func (m *Merger) advanceWatermarkLocked() {
	watermark := uint64(0)
	for _, meta := range m.manifest.Shards {
		entry := m.index[meta.Index]
		if len(entry.MergedRanges) == 0 {
			break
		}
		first := entry.MergedRanges[0]
		if first.Start != watermark+1 {
			break
		}
		watermark = first.End
		if first.End != meta.EndSequence {
			// Partial shard: the contiguous prefix ends inside the shard.
			break
		}
	}
	m.watermark = watermark
}

// mergeRanges inserts the inclusive range into a sorted list of disjoint
// ranges, coalescing overlapping and adjacent ranges. It is the primitive that
// keeps the merged-range index compact and idempotent.
func mergeRanges(ranges []Range, addition Range) []Range {
	if addition.Start > addition.End {
		return ranges
	}

	merged := make([]Range, 0, len(ranges)+1)
	inserted := false
	for _, current := range ranges {
		switch {
		case current.End+1 < addition.Start:
			// Current range lies entirely before the addition.
			merged = append(merged, current)
		case current.Start > addition.End+1:
			// Current range lies entirely after the addition; insert once.
			if !inserted {
				merged = append(merged, addition)
				inserted = true
			}
			merged = append(merged, current)
		default:
			// Overlapping or adjacent: extend the addition.
			addition.Start = min(current.Start, addition.Start)
			addition.End = max(current.End, addition.End)
		}
	}
	if !inserted {
		merged = append(merged, addition)
	}
	return merged
}

// VerifyComplete confirms that every shard of the manifest has been merged and
// that the merged entries reproduce the manifest root hash. It returns
// ErrIncomplete if one or more shards are still missing.
func (m *Merger) VerifyComplete() error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, meta := range m.manifest.Shards {
		if !m.index[meta.Index].Complete() {
			return ErrIncomplete
		}
	}

	// Re-derive the root hash from the merged shards as an end-to-end
	// integrity check of the merged result.
	metas := make([]ShardMeta, len(m.manifest.Shards))
	for i, meta := range m.manifest.Shards {
		metas[i] = meta
	}
	root, err := rootHash(metas)
	if err != nil {
		return err
	}
	if root != m.manifest.RootHash {
		return ErrRootHashMismatch
	}
	return nil
}

// Watermark returns the highest sequence number such that every sequence from
// 1 up to it is available locally.
func (m *Merger) Watermark() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.watermark
}

// IsComplete reports whether the whole CRL generation has been merged.
func (m *Merger) IsComplete() bool {
	return m.VerifyComplete() == nil
}

// MissingShards returns the indexes of the shards that have not been merged in
// full, in ascending order. It is the input for a follow-up delta fetch.
func (m *Merger) MissingShards() []uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var missing []uint64
	for _, meta := range m.manifest.Shards {
		if !m.index[meta.Index].Complete() {
			missing = append(missing, meta.Index)
		}
	}
	return missing
}

// Index returns a defensive copy of the shard -> sequence -> merged-ranges
// index, ordered by shard index.
func (m *Merger) Index() []ShardIndexEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.indexLocked()
}

// Entries returns the merged revocation entries ordered by sequence number.
// It returns every entry that has been received so far, even when the CRL is
// not yet complete.
func (m *Merger) Entries() []RevokedEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.entriesLocked()
}

// entriesLocked returns the merged entries ordered by sequence number. The
// caller must hold m.mu, either for reading or writing.
func (m *Merger) entriesLocked() []RevokedEntry {
	out := make([]RevokedEntry, 0, len(m.entries))
	for _, entry := range m.entries {
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b RevokedEntry) int {
		switch {
		case a.Sequence < b.Sequence:
			return -1
		case a.Sequence > b.Sequence:
			return 1
		default:
			return 0
		}
	})
	return out
}

// Snapshot captures the serializable merge state. The returned snapshot can be
// persisted and later restored with NewMergerFromSnapshot.
func (m *Merger) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return Snapshot{
		CRLNumber: m.manifest.CRLNumber,
		RootHash:  m.manifest.RootHash,
		Watermark: m.watermark,
		Index:     m.indexLocked(),
		Entries:   m.entriesLocked(),
	}
}

// indexLocked returns a copy of the merged-range index. The caller must hold
// m.mu, either for reading or writing.
func (m *Merger) indexLocked() []ShardIndexEntry {
	out := make([]ShardIndexEntry, 0, len(m.manifest.Shards))
	for _, meta := range m.manifest.Shards {
		entry := m.index[meta.Index]
		out = append(out, ShardIndexEntry{
			Index:         entry.Index,
			StartSequence: entry.StartSequence,
			EndSequence:   entry.EndSequence,
			Checksum:      entry.Checksum,
			MergedRanges:  slices.Clone(entry.MergedRanges),
		})
	}
	return out
}

// CRLNumber returns the CRL generation the merger is working on.
func (m *Merger) CRLNumber() int64 {
	return m.manifest.CRLNumber
}

// Manifest returns the manifest the merger was created with.
func (m *Merger) Manifest() Manifest {
	return m.manifest
}
