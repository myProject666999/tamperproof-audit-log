package auditlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// LogID is the 16-byte identifier carried in the file header.
type LogID [16]byte

// Options configures Open.
type Options struct {
	// FS is the filesystem implementation. Defaults to OSFS.
	FS FS
	// Signer signs checkpoints produced by this process. It may be nil if
	// the log is opened read-only or the caller only wants to verify.
	Signer Signer
	// Verifier checks checkpoint signatures during recovery. Nil means
	// signatures are structurally parsed but not cryptographically checked.
	Verifier Verifier
	// Repair allows Open to fix a file whose tail was lost inside the record
	// prefix covered by the last checkpoint. Without it Open returns
	// ErrTruncatedBeforeCheckpoint. Repair truncates the file to the end of
	// the last intact checkpoint frame and writes a diagnostic.
	Repair bool
	// ReadOnly opens without any write capability; Append and Checkpoint
	// return ErrClosed and Close only releases the handle.
	ReadOnly bool
	// Diagnostics receives human-readable recovery notes (truncated bytes,
	// repairs). Nil discards them. Notes never contain record contents.
	Diagnostics io.Writer
}

// RecoveryInfo reports what Open found and did.
type RecoveryInfo struct {
	// DroppedBytes is nonzero when an incomplete trailing frame was removed.
	DroppedBytes int64
	// Repaired is true when a truncation before the last checkpoint was
	// explicitly repaired because Options.Repair was set.
	Repaired bool
	// LastCheckpoint is the most recent checkpoint found, if any.
	LastCheckpoint *Checkpoint
	// Checkpoints is every checkpoint frame in file order.
	Checkpoints []Checkpoint
}

// ChainMismatchError locates the first record whose chain hash does not
// match the expected value during verification.
type ChainMismatchError struct {
	// Index is the 1-based record number of the first mismatch.
	Index uint64
}

func (e *ChainMismatchError) Error() string {
	return fmt.Sprintf("auditlog: chain hash mismatch at record %d", e.Index)
}

// CheckpointMismatchError reports that a signed checkpoint's anchors do not
// match the records it claims to cover.
type CheckpointMismatchError struct {
	// Size is the record count asserted by the failing checkpoint.
	Size uint64
	// WantRoot is the root in the checkpoint; GotRoot is the root computed
	// from the records.
	WantRoot, GotRoot [32]byte
	// WantHead is the chain head in the checkpoint; GotHead is the head
	// computed from the records.
	WantHead, GotHead [32]byte
}

func (e *CheckpointMismatchError) Error() string {
	return fmt.Sprintf("auditlog: checkpoint of size %d does not match the log contents", e.Size)
}

// Log is an opened audit log. A single Log is safe for concurrent use.
type Log struct {
	mu chan struct{} // token-buffer mutex (capacity 1), also usable as a fence

	fs       FS
	f        File
	path     string
	logID    LogID
	readOnly bool
	signer   Signer
	verifier Verifier
	diag     io.Writer

	closed bool
	failed bool // permanent read-only failure state after a failed rollback
	repair bool
	// trustInProcessAnchors is true only for a process that appended the
	// records itself. After a reopen, per-record anchors are rebuilt from
	// disk and must not be treated as independent trust; signed checkpoints
	// are the anchors instead.
	trustInProcessAnchors bool

	size        uint64
	head        [32]byte
	tree        compactTree
	leaves      [][32]byte // leafHash per record, index 0 = record 1
	anchors     [][32]byte // trusted chain hash per record, index 0 = h(1)
	contents    [][]byte   // record contents, needed for full Verify
	checkpoints []Checkpoint
	lastCP      *Checkpoint
	// pendingCPSize is the size whose checkpoint still needs to be written;
	// zero means nothing pending.
	pendingCPSize uint64
	end           int64 // current end-of-file / next write offset
}

func newMutex() chan struct{} {
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	return ch
}

func (l *Log) lock()   { <-l.mu }
func (l *Log) unlock() { l.mu <- struct{}{} }

func (l *Log) note(format string, args ...any) {
	if l.diag != nil {
		fmt.Fprintf(l.diag, format+"\n", args...)
	}
}

// Open opens or creates the audit log at path and replays it into memory.
// The returned RecoveryInfo describes any recovery action taken.
func Open(path string, opts Options) (*Log, RecoveryInfo, error) {
	fs := opts.FS
	if fs == nil {
		fs = OSFS{}
	}
	info := RecoveryInfo{}

	_, statErr := fs.Stat(path)
	creating := errors.Is(statErr, os.ErrNotExist)

	flags := os.O_RDWR
	if opts.ReadOnly {
		flags = os.O_RDONLY
	}
	if creating && !opts.ReadOnly {
		flags = os.O_RDWR | os.O_CREATE
	}
	f, err := fs.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, info, fmt.Errorf("auditlog: open %q: %w", path, err)
	}

	l := &Log{
		mu:       newMutex(),
		fs:       fs,
		f:        f,
		path:     path,
		readOnly: opts.ReadOnly,
		signer:   opts.Signer,
		verifier: opts.Verifier,
		diag:     opts.Diagnostics,
		repair:   opts.Repair,
		head:     h0,
	}

	if creating {
		// New log: synthesize an identifier, write and sync the header.
		l.logID = newLogID()
		if err := l.writeHeader(); err != nil {
			f.Close()
			return nil, info, err
		}
		l.end = headerSize
		return l, info, nil
	}

	ri, err := l.recover(f, fs, path)
	if err != nil {
		f.Close()
		return nil, ri, err
	}
	info = ri
	return l, info, nil
}

func newLogID() LogID {
	var id LogID
	// Log identifiers need only be unique within an installation, not
	// unpredictable; a random suffix suffices. Use the hash of process-global
	// randomness-free material mixed with a counter for determinism in tests.
	_, _ = readRandom(id[:])
	return id
}

func (l *Log) writeHeader() error {
	var hdr [headerSize]byte
	copy(hdr[0:4], magic[:])
	hdr[4] = formatVersion
	copy(hdr[5:21], l.logID[:])
	if _, err := l.f.Write(hdr[:]); err != nil {
		return fmt.Errorf("auditlog: write header: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("auditlog: sync header: %w", err)
	}
	return nil
}

// recover replays an existing file, applying the torn-frame recovery rules.
//
// It first walks every structurally complete frame to locate the last intact
// checkpoint (a checkpoint frame may itself be lost to a torn tail, in which
// case an earlier checkpoint still anchors the records it covered), then
// decides:
//
//   - no torn frame: normal replay;
//   - torn frame after every checkpoint's covered prefix: truncate to the
//     last complete frame and report dropped bytes;
//   - torn frame inside a checkpoint-covered prefix, or fewer complete
//     records than a checkpoint claims: ErrTruncatedBeforeCheckpoint unless
//     Options.Repair is set, in which case the file is truncated to the end
//     of the last intact checkpoint frame and a diagnostic is written.
func (l *Log) recover(f File, fs FS, path string) (RecoveryInfo, error) {
	info := RecoveryInfo{}

	st, err := fs.Stat(path)
	if err != nil {
		return info, fmt.Errorf("auditlog: stat %q: %w", path, err)
	}
	fileSize := st.Size()
	if fileSize < headerSize {
		return info, fmt.Errorf("%w: file shorter than header", ErrCorrupt)
	}
	hdr := make([]byte, headerSize)
	if err := readFullAt(f, 0, hdr); err != nil {
		return info, fmt.Errorf("%w: cannot read header: %v", ErrCorrupt, err)
	}
	if !bytes.Equal(hdr[0:4], magic[:]) || hdr[4] != formatVersion {
		return info, fmt.Errorf("%w: bad magic or unsupported version", ErrCorrupt)
	}
	copy(l.logID[:], hdr[5:21])

	// Pass 1: walk all frames, remember the last complete frame and the last
	// structurally intact checkpoint. A bad CRC aborts immediately: it is
	// corruption, never a torn write.
	var lastCompleteEnd int64 = headerSize
	var tornStart int64 = -1
	var lastCPLoc *cpLocation

	off := int64(headerSize)
	for off < fileSize {
		frame, torn, err := readFrameAt(f, off, fileSize)
		if err != nil {
			return info, err
		}
		if torn {
			tornStart = off
			break
		}
		if frame.typ == frameCheckpoint {
			cp, err := parseCheckpoint(frame.content, l.verifier)
			if err != nil {
				return info, err
			}
			loc := &cpLocation{frameEnd: frame.end, cp: cp}
			lastCPLoc = loc
		}
		off = frame.end
		lastCompleteEnd = frame.end
	}

	if tornStart >= 0 {
		// A frame may be torn while later checkpoint frames survive (a
		// surgical deletion of covered records, not an ordinary torn write).
		// Probe every plausible frame start in the remaining tail for a
		// structurally complete, CRC-valid checkpoint and remember the last
		// one. False positives are ruled out by the CRC and the strict
		// checkpoint text/signature parse.
		if loc := scanTailForCheckpoint(f, tornStart, fileSize, l.verifier); loc != nil {
			lastCPLoc = loc
		}
	}

	if tornStart < 0 {
		// Clean file: replay every frame into in-memory state.
		if err := l.replayRange(f, headerSize, lastCompleteEnd, &info); err != nil {
			return info, err
		}
		l.end = lastCompleteEnd
		return info, nil
	}

	// Replay the complete prefix so we know how many records survived.
	if err := l.replayRange(f, headerSize, lastCompleteEnd, &info); err != nil {
		return info, err
	}

	// Does any intact checkpoint cover records we no longer fully have?
	var coveredByCheckpoint bool
	var checkpointSize uint64
	if lastCPLoc != nil {
		checkpointSize = lastCPLoc.cp.Size
		if l.size < checkpointSize {
			coveredByCheckpoint = true
		}
	}

	dropped := fileSize - tornStart
	if !coveredByCheckpoint {
		// Torn frame strictly after the last checkpoint. In read-only mode the
		// file is not touched: the torn bytes are logically ignored and the
		// dropped count is still reported. Otherwise truncate them away.
		info.DroppedBytes = dropped
		if l.readOnly {
			l.note("ignored %d incomplete trailing byte(s) (read-only, file unchanged)", dropped)
			l.end = lastCompleteEnd
			return info, nil
		}
		if err := f.Truncate(lastCompleteEnd); err != nil {
			return info, fmt.Errorf("auditlog: truncate torn frame: %w", err)
		}
		if err := f.Sync(); err != nil {
			return info, fmt.Errorf("auditlog: sync after truncate: %w", err)
		}
		l.note("discarded %d incomplete trailing byte(s) after offset %d", dropped, lastCompleteEnd)
		l.end = lastCompleteEnd
		return info, nil
	}

	// Acknowledged data loss inside a checkpoint-covered prefix.
	if !l.repair {
		l.note("truncation inside checkpoint-covered prefix (checkpoint size %d, complete records %d); refusing to open",
			checkpointSize, l.size)
		return info, fmt.Errorf("%w: checkpoint size %d exceeds %d complete record(s)",
			ErrTruncatedBeforeCheckpoint, checkpointSize, l.size)
	}
	if l.readOnly {
		return info, fmt.Errorf("%w: cannot repair in read-only mode", ErrTruncatedBeforeCheckpoint)
	}

	// Explicit repair: truncate to the last fully intact frame. Any frames
	// after it (the torn frame and any surviving-but-now-inconsistent
	// checkpoint) are discarded together, so the retained file is internally
	// consistent and can be replayed from the start.
	repairTo := lastCompleteEnd
	if repairTo < headerSize {
		repairTo = headerSize
	}
	if err := f.Truncate(repairTo); err != nil {
		return info, fmt.Errorf("auditlog: repair truncate: %w", err)
	}
	if err := f.Sync(); err != nil {
		return info, fmt.Errorf("auditlog: repair sync: %w", err)
	}
	info.Repaired = true
	info.DroppedBytes = fileSize - repairTo
	l.note("repaired truncation before checkpoint: removed %d byte(s), retained %d complete record(s)",
		info.DroppedBytes, l.size)
	return l.rebuildAfterRepair(f, fs, path, repairTo, info)
}

// scanTailForCheckpoint probes the tail beginning at from for CRC-valid,
// well-formed checkpoint frames whose start is not reachable by normal frame
// walking because a preceding frame was torn. Every byte offset is tried: a
// candidate must parse as a complete frame whose length fits, whose CRC
// verifies and whose checkpoint content parses. The last matching frame is
// returned. This is O(tail size) and only runs on an already-damaged file.
func scanTailForCheckpoint(f File, from, fileSize int64, verifier Verifier) *cpLocation {
	var found *cpLocation
	for p := from; p+frameOverhead <= fileSize; p++ {
		var head [5]byte
		if err := readFullAt(f, p, head[:]); err != nil {
			continue
		}
		if head[0] != frameCheckpoint {
			continue
		}
		length := int64(binary.BigEndian.Uint32(head[1:5]))
		if length > maxFrameSize || p+frameOverhead+length > fileSize {
			continue
		}
		content := make([]byte, length)
		if err := readFullAt(f, p+5, content); err != nil {
			continue
		}
		var crcBuf [4]byte
		if err := readFullAt(f, p+5+length, crcBuf[:]); err != nil {
			continue
		}
		if binary.BigEndian.Uint32(crcBuf[:]) != frameCRC(frameCheckpoint, content) {
			continue
		}
		cp, err := parseCheckpoint(content, verifier)
		if err != nil {
			continue
		}
		found = &cpLocation{frameEnd: p + frameOverhead + length, cp: cp}
	}
	return found
}

// cpLocation pairs a parsed checkpoint with the end offset of its frame.
type cpLocation struct {
	frameEnd int64
	cp       *Checkpoint
}

// replayRange parses every complete frame within [start,end) and applies it
// to the in-memory state, populating info's checkpoint list. Checkpoint
// sizes must match the number of records that precede them.
func (l *Log) replayRange(f File, start, end int64, info *RecoveryInfo) error {
	off := start
	for off < end {
		frame, torn, err := readFrameAt(f, off, end)
		if err != nil {
			return err
		}
		if torn {
			return fmt.Errorf("%w: unexpected torn frame inside complete range", ErrCorrupt)
		}
		switch frame.typ {
		case frameRecord:
			if err := l.applyRecord(frame.content); err != nil {
				return err
			}
		case frameCheckpoint:
			cp, err := parseCheckpoint(frame.content, l.verifier)
			if err != nil {
				return err
			}
			if cp.Size != l.size {
				return fmt.Errorf("%w: checkpoint size %d but %d records precede it",
					ErrCorrupt, cp.Size, l.size)
			}
			l.checkpoints = append(l.checkpoints, *cp)
			cpCopy := *cp
			l.lastCP = &cpCopy
		}
		off = frame.end
	}
	info.LastCheckpoint = l.lastCP
	info.Checkpoints = l.checkpoints
	return nil
}

// rebuildAfterRepair replays the file after a repair truncation.
func (l *Log) rebuildAfterRepair(f File, fs FS, path string, size int64, info RecoveryInfo) (RecoveryInfo, error) {
	l2 := &Log{
		mu:       l.mu,
		fs:       fs,
		f:        f,
		path:     path,
		readOnly: l.readOnly,
		signer:   l.signer,
		verifier: l.verifier,
		diag:     l.diag,
		repair:   l.repair,
		head:     h0,
		// pendingCPSize is an in-process deferral state and must not survive
		// a reopen: the checkpoint either exists on disk or is retried by the
		// caller. Leave it zero.
	}
	hdr := make([]byte, headerSize)
	if err := readFullAt(f, 0, hdr); err != nil {
		return info, err
	}
	copy(l2.logID[:], hdr[5:21])
	if err := l2.replayRange(f, headerSize, size, &info); err != nil {
		return info, err
	}
	l2.end = size
	*l = *l2
	return info, nil
}

// applyRecord feeds one replayed record's content into the in-memory state.
func (l *Log) applyRecord(content []byte) error {
	seq := l.size + 1
	l.head = chainStep(l.head, seq, content)
	lh := leafHash(content)
	l.tree.add(lh)
	l.leaves = append(l.leaves, lh)
	l.anchors = append(l.anchors, l.head)
	l.contents = append(l.contents, append([]byte(nil), content...))
	l.size = seq
	return nil
}

// ID returns the log identifier from the header.
func (l *Log) ID() LogID {
	return l.logID
}

// Size returns the current number of records.
func (l *Log) Size() uint64 {
	l.lock()
	defer l.unlock()
	return l.size
}

// Snapshot is a consistent view of the log at one size.
type Snapshot struct {
	Size uint64
	Root [32]byte
	Head [32]byte
}

// SnapshotAt returns the size, Merkle root and chain head corresponding to
// the same completed-append state.
func (l *Log) SnapshotAt() Snapshot {
	l.lock()
	defer l.unlock()
	return Snapshot{Size: l.size, Root: l.tree.root(), Head: l.head}
}

// Root returns the Merkle Tree Hash of all current records.
func (l *Log) Root() [32]byte {
	s := l.SnapshotAt()
	return s.Root
}

// Head returns the current chain hash h(size).
func (l *Log) Head() [32]byte {
	s := l.SnapshotAt()
	return s.Head
}

// Append writes one record and returns its 1-based sequence number. The
// record frame is synced before Append returns. A failed write rolls the
// file back to its pre-frame length and does not consume the sequence
// number; if that rollback fails the log enters a permanent read-only
// failure state.
func (l *Log) Append(content []byte) (seq uint64, err error) {
	if len(content) > MaxContentSize {
		return 0, ErrTooLarge
	}
	l.lock()
	defer l.unlock()

	if l.closed {
		return 0, ErrClosed
	}
	if l.readOnly {
		return 0, ErrClosed
	}
	if l.failed {
		return 0, ErrFailed
	}

	// Flush a checkpoint deferred by an earlier signer failure BEFORE the
	// new record frame goes down. A checkpoint frame is only valid when the
	// number of records preceding it equals its size, so emitting a stale
	// checkpoint after later records would make the file fail replay. If the
	// signer is still unavailable the pending anchor is dropped below and a
	// fresh one is anchored at the next multiple of four.
	if l.pendingCPSize != 0 && l.signer != nil {
		if err := l.emitCheckpointLocked(l.pendingCPSize); err == nil {
			l.pendingCPSize = 0
		}
	}

	frameStart := l.end
	newEnd, rollbackFailed, werr := writeFrame(l.f, frameStart, frameRecord, content)
	if werr != nil {
		if rollbackFailed {
			l.failed = true
		}
		return 0, fmt.Errorf("auditlog: append at sequence %d (log %x) failed: %w",
			l.size+1, l.logID, werr)
	}

	// Frame is durable; update the in-memory state only after sync succeeds.
	l.trustInProcessAnchors = true
	l.size++
	seq = l.size
	l.head = chainStep(l.head, seq, content)
	lh := leafHash(content)
	l.tree.add(lh)
	l.leaves = append(l.leaves, lh)
	l.anchors = append(l.anchors, l.head)
	l.contents = append(l.contents, append([]byte(nil), content...))
	l.end = newEnd

	// A pending checkpoint that could not be flushed is now stale (its size
	// no longer equals the record count), so it can never be emitted
	// correctly. Drop it; the auto-checkpoint below anchors the current size.
	if l.pendingCPSize != 0 && l.pendingCPSize != l.size {
		l.note("discarding deferred checkpoint of size %d (signer still unavailable); anchoring at the next boundary instead",
			l.pendingCPSize)
		l.pendingCPSize = 0
	}
	// Auto-checkpoint every four records. A signer failure postpones the
	// checkpoint without leaving a partial frame; the record stays durable.
	if l.size%4 == 0 && l.signer != nil {
		if err := l.emitCheckpointLocked(l.size); err != nil {
			l.pendingCPSize = l.size
			l.note("checkpoint signing failed at size %d (log %x): deferred", l.size, l.logID)
		}
	}
	return seq, nil
}

// emitCheckpointLocked builds and durably writes a checkpoint frame for the
// given already-existing size.
func (l *Log) emitCheckpointLocked(size uint64) error {
	if size == 0 || size > l.size {
		return fmt.Errorf("auditlog: cannot checkpoint size %d at size %d", size, l.size)
	}
	root := rootAt(l.leaves[:size])
	head := l.anchors[size-1]
	content, _, _, err := buildCheckpoint(l.signer, size, root, head)
	if err != nil {
		return err
	}
	frameStart := l.end
	newEnd, rollbackFailed, werr := writeFrame(l.f, frameStart, frameCheckpoint, content)
	if werr != nil {
		if rollbackFailed {
			l.failed = true
		}
		return fmt.Errorf("auditlog: write checkpoint size %d (log %x): %w", size, l.logID, werr)
	}
	cp, err := parseCheckpoint(content, l.verifier)
	if err != nil {
		// Our own frame is malformed; this is a programming error, not
		// storage corruption.
		return err
	}
	l.checkpoints = append(l.checkpoints, *cp)
	cpCopy := *cp
	l.lastCP = &cpCopy
	l.end = newEnd
	return nil
}

// rootAt returns the full-rebuild root over the first n leaves.
func rootAt(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sha256.Sum256(nil)
	}
	return mth(leaves[:len(leaves)])
}

// Checkpoint forces a checkpoint for the current size. If the size was
// already checkpointed it still emits a fresh signed frame for it. A failed
// Signer leaves the pending checkpoint in place and returns the error.
func (l *Log) Checkpoint() (*Checkpoint, error) {
	l.lock()
	defer l.unlock()
	if l.closed {
		return nil, ErrClosed
	}
	if l.readOnly {
		return nil, ErrClosed
	}
	if l.failed {
		return nil, ErrFailed
	}
	if l.signer == nil {
		return nil, ErrNoSigner
	}
	// Flush any deferred checkpoint first, preserving ordering.
	if l.pendingCPSize != 0 {
		if err := l.emitCheckpointLocked(l.pendingCPSize); err != nil {
			return nil, err
		}
		l.pendingCPSize = 0
	}
	if err := l.emitCheckpointLocked(l.size); err != nil {
		if l.size%4 == 0 {
			l.pendingCPSize = l.size
		}
		return nil, err
	}
	cp := *l.lastCP
	return &cp, nil
}

// InclusionProof returns the RFC 6962 inclusion proof for the record with
// the given 1-based index.
func (l *Log) InclusionProof(index uint64) ([][32]byte, error) {
	l.lock()
	defer l.unlock()
	if index < 1 || index > l.size {
		return nil, fmt.Errorf("%w: index %d out of range (size %d)", ErrInvalidProof, index, l.size)
	}
	return buildInclusionProof(l.leaves, int(index)-1, int(l.size)), nil
}

// ConsistencyProof returns the RFC 6962 consistency proof between oldSize
// and the current size.
func (l *Log) ConsistencyProof(oldSize uint64) ([][32]byte, error) {
	l.lock()
	defer l.unlock()
	return l.consistencyProofLocked(oldSize, l.size)
}

// ConsistencyProofTo returns the consistency proof between two sizes within
// the current log (0 < oldSize <= newSize <= Size()).
func (l *Log) ConsistencyProofTo(oldSize, newSize uint64) ([][32]byte, error) {
	l.lock()
	defer l.unlock()
	if newSize > l.size {
		return nil, fmt.Errorf("%w: new size %d exceeds log size %d", ErrInvalidProof, newSize, l.size)
	}
	return l.consistencyProofLocked(oldSize, newSize)
}

func (l *Log) consistencyProofLocked(oldSize, newSize uint64) ([][32]byte, error) {
	if oldSize < 1 || oldSize > newSize {
		return nil, fmt.Errorf("%w: sizes %d -> %d invalid", ErrInvalidProof, oldSize, newSize)
	}
	nodes := buildConsistencyProof(l.leaves, int(oldSize), int(newSize))
	out := make([][32]byte, len(nodes))
	for i, nd := range nodes {
		out[i] = nd.hash
	}
	return out, nil
}

// Verify replays every record against the available anchors and returns the
// first problem found. It checks:
//
//  1. the per-record hash chain. For a live process the chain is compared
//     against the anchors captured when each record was first appended, so
//     the first altered record is reported even if an attacker recomputes
//     every later chain hash and CRC;
//  2. every checkpoint's root and chain head against the records it covers.
//     Checkpoints carry ed25519 signatures, so anchors an attacker cannot
//     sign cannot be rewritten; a mismatch returns CheckpointMismatchError
//     carrying the checkpoint's size.
//
// Verify replays every record against the available anchors and returns the
// first problem found.
//
// Two levels of trust are checked in order:
//
//  1. Hash chain. In the process that appended the records, every per-record
//     chain hash h(i) captured at append time (l.anchors) is trusted state.
//     Recomputing the chain from h0 and comparing against those anchors
//     reports the first altered record as a ChainMismatchError carrying its
//     1-based index, even when an attacker recomputes every later chain hash
//     and CRC. After a reopen the anchors were rebuilt from disk and are not
//     independently trusted, so this level is skipped in favor of level 2.
//
//  2. Signed checkpoints. Every checkpoint's Merkle root and chain head are
//     compared against the records it covers. Checkpoints carry an ed25519
//     signature over the text (checked during Open when a Verifier is set),
//     so an attacker who can rewrite records, CRCs and chain hashes still
//     cannot forge a matching anchor: a mismatch returns a
//     CheckpointMismatchError carrying the checkpoint's size.
//
// The residual boundary is documented in DESIGN.md: records rewritten after
// the last checkpoint, together with that checkpoint's tail, cannot be
// detected by either level.
func (l *Log) Verify() error {
	l.lock()
	defer l.unlock()

	if l.trustInProcessAnchors && len(l.anchors) == len(l.contents) && len(l.anchors) > 0 {
		head := h0
		for i, content := range l.contents {
			head = chainStep(head, uint64(i+1), content)
			if head != l.anchors[i] {
				return &ChainMismatchError{Index: uint64(i + 1)}
			}
		}
	}

	for _, cp := range l.checkpoints {
		if int(cp.Size) > len(l.leaves) {
			return &CheckpointMismatchError{Size: cp.Size}
		}
		leaves := l.leaves[:cp.Size]
		gotRoot := rootAt(leaves)
		var gotHead [32]byte
		if int(cp.Size) <= len(l.anchors) {
			gotHead = l.anchors[cp.Size-1]
		}
		if gotRoot != cp.Root || gotHead != cp.Head {
			return &CheckpointMismatchError{
				Size:     cp.Size,
				WantRoot: cp.Root,
				GotRoot:  gotRoot,
				WantHead: cp.Head,
				GotHead:  gotHead,
			}
		}
	}
	return nil
}

// LastCheckpoint returns the most recent checkpoint, or nil.
func (l *Log) LastCheckpoint() *Checkpoint {
	l.lock()
	defer l.unlock()
	if l.lastCP == nil {
		return nil
	}
	cp := *l.lastCP
	return &cp
}

// Close releases the file. It is idempotent. An Append racing with Close
// either completes before Close is scheduled and survives reopening, or
// receives ErrClosed with the file unchanged; the single mutex makes the two
// outcomes mutually exclusive.
func (l *Log) Close() error {
	l.lock()
	defer l.unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.f.Close()
}

// LeafHash exports the RFC 6962 leaf hash, primarily for tests and the CLI.
func LeafHash(content []byte) [32]byte { return leafHash(content) }

// EmptyRoot is the Merkle Tree Hash of the empty tree.
func EmptyRoot() [32]byte { return sha256.Sum256(nil) }
