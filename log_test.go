package auditlog

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testKey(t *testing.T) (Ed25519Signer, Ed25519Verifier) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return Ed25519Signer{Priv: priv}, Ed25519Verifier{Pub: priv.Public().(ed25519.PublicKey)}
}

// specKey reproduces the 0x09 seed from the specification vector.
func specKey(t *testing.T) (Ed25519Signer, Ed25519Verifier) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x09
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return Ed25519Signer{Priv: priv}, Ed25519Verifier{Pub: priv.Public().(ed25519.PublicKey)}
}

func openTestLog(t *testing.T, fs FS, signer Signer, verifier Verifier) *Log {
	t.Helper()
	l, _, err := Open("log.audit", Options{FS: fs, Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return l
}

func TestAppendAndReopen(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)

	contents := make([][]byte, 7)
	for i := range contents {
		contents[i] = []byte(fmt.Sprintf("event-%d", i+1))
		seq, err := l.Append(contents[i])
		if err != nil {
			t.Fatalf("append %d: %v", i+1, err)
		}
		if seq != uint64(i+1) {
			t.Fatalf("seq = %d, want %d", seq, i+1)
		}
	}
	if l.Size() != 7 {
		t.Fatalf("size = %d, want 7", l.Size())
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("verify before close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: chain head and Merkle state must be rebuilt identically.
	l2, ri, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer l2.Close()
	if l2.Size() != 7 {
		t.Fatalf("reopened size = %d", l2.Size())
	}
	if l2.Head() != chainHead(contents) {
		t.Error("reopened chain head mismatch")
	}
	wantRoot := mth(leafHashes(contents))
	if l2.Root() != wantRoot {
		t.Error("reopened root mismatch")
	}
	if len(ri.Checkpoints) != 1 || ri.LastCheckpoint == nil || ri.LastCheckpoint.Size != 4 {
		t.Fatalf("recovery checkpoints = %+v", ri.Checkpoints)
	}
	if err := l2.Verify(); err != nil {
		t.Fatalf("verify after reopen: %v", err)
	}
}

func leafHashes(contents [][]byte) [][32]byte {
	out := make([][32]byte, len(contents))
	for i, c := range contents {
		out[i] = leafHash(c)
	}
	return out
}

func TestIncrementalRootMatchesFullRebuild200(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	defer l.Close()
	var contents [][]byte
	for i := 1; i <= 200; i++ {
		c := []byte(fmt.Sprintf("record-%04d", i))
		contents = append(contents, c)
		if _, err := l.Append(c); err != nil {
			t.Fatal(err)
		}
		// Incremental compact root must equal the naive full rebuild.
		want := mth(leafHashes(contents))
		if got := l.Root(); got != want {
			t.Fatalf("root mismatch at %d", i)
		}
		wantHead := chainHead(contents)
		if got := l.Head(); got != wantHead {
			t.Fatalf("head mismatch at %d", i)
		}
	}
}

func TestSyncCountPerAppend(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	mf := fs.get("log.audit")

	before := mf.syncs
	for i := 0; i < 3; i++ {
		if _, err := l.Append([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	// Three record frames, each synced before Append returns; no checkpoint
	// until size 4.
	if got := mf.syncs - before; got != 3 {
		t.Fatalf("syncs after 3 appends = %d, want 3", got)
	}
	if _, err := l.Append([]byte("y")); err != nil {
		t.Fatal(err)
	}
	// Fourth append syncs its record frame and the auto-checkpoint frame.
	if got := mf.syncs - before; got != 5 {
		t.Fatalf("syncs after 4 appends = %d, want 5", got)
	}
	l.Close()
}

func TestAutoAndExplicitCheckpoint(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	for i := 0; i < 4; i++ {
		if _, err := l.Append([]byte(fmt.Sprintf("e%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	cp := l.LastCheckpoint()
	if cp == nil || cp.Size != 4 {
		t.Fatalf("auto checkpoint missing: %+v", cp)
	}
	if cp.Root != l.Root() || cp.Head != l.Head() {
		t.Error("checkpoint anchors do not match live state")
	}
	if err := verifier.VerifyCheckpoint(cp.Text, cp.Signature); err != nil {
		t.Fatalf("checkpoint signature: %v", err)
	}
	// Explicit checkpoint at size 5.
	if _, err := l.Append([]byte("e4")); err != nil {
		t.Fatal(err)
	}
	cp2, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if cp2.Size != 5 {
		t.Fatalf("explicit checkpoint size = %d", cp2.Size)
	}
	l.Close()
}

func TestSpecCheckpointOnDisk(t *testing.T) {
	fs := newMemFS()
	signer, verifier := specKey(t)
	l := openTestLog(t, fs, signer, verifier)
	for i := 0; i < 4; i++ {
		if _, err := l.Append([]byte(fmt.Sprintf("event-%d", i+1))); err != nil {
			t.Fatal(err)
		}
	}
	cp := l.LastCheckpoint()
	if got := fmt.Sprintf("%x", cp.Root[:8]); got != "bea3b67f27e17fae" {
		t.Errorf("on-disk root prefix = %s", got)
	}
	if got := fmt.Sprintf("%x", cp.Head[:8]); got != "a82a1986ee3d9305" {
		t.Errorf("on-disk head prefix = %s", got)
	}
	if got := fmt.Sprintf("%x", cp.Signature[:8]); got != "925c8a32ddaca340" {
		t.Errorf("on-disk signature prefix = %s", got)
	}
	if err := verifier.VerifyCheckpoint(cp.Text, cp.Signature); err != nil {
		t.Fatal(err)
	}
	l.Close()
}

// failingSigner fails a configurable number of times before succeeding.
type failingSigner struct {
	real  Signer
	fails int
	calls int
}

func (s *failingSigner) SignCheckpoint(text []byte) ([]byte, error) {
	s.calls++
	if s.fails > 0 {
		s.fails--
		return nil, errors.New("signer unavailable")
	}
	return s.real.SignCheckpoint(text)
}

func TestSignerFailureDefersCheckpoint(t *testing.T) {
	fs := newMemFS()
	real, verifier := testKey(t)
	signer := &failingSigner{real: real, fails: 1}
	l, _, err := Open("log.audit", Options{FS: fs, Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := l.Append([]byte(fmt.Sprintf("e%d", i))); err != nil {
			t.Fatalf("append must succeed despite signer failure: %v", err)
		}
	}
	if l.LastCheckpoint() != nil {
		t.Fatal("no checkpoint may exist while the signer is failing")
	}
	if l.pendingCPSize != 4 {
		t.Fatalf("pending checkpoint = %d, want 4", l.pendingCPSize)
	}
	// No half checkpoint frame: the file contains exactly four record frames.
	mf := fs.get("log.audit")
	if n := countFrames(t, mf.bytes()); n != 4 {
		t.Fatalf("frame count = %d, want 4 records only", n)
	}
	// The next append triggers the deferred checkpoint before the new record
	// frame is written, so the size-4 anchor precedes record 5 on disk.
	if _, err := l.Append([]byte("e4")); err != nil {
		t.Fatal(err)
	}
	cp := l.LastCheckpoint()
	if cp == nil || cp.Size != 4 {
		t.Fatalf("deferred checkpoint not written: %+v", cp)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	// The deferred checkpoint must be positioned before record 5 so that the
	// file still replays after a reopen (checkpoint size == records preceding
	// it). This guards against emitting a stale checkpoint after later records.
	l.Close()
	l2, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
	if err != nil {
		t.Fatalf("reopen with deferred checkpoint: %v", err)
	}
	defer l2.Close()
	if l2.Size() != 5 {
		t.Fatalf("reopened size = %d, want 5", l2.Size())
	}
	if err := l2.Verify(); err != nil {
		t.Fatalf("verify after reopen: %v", err)
	}
}

// TestSignerFailureAcrossMultipleAppends: when the signer stays down, a
// deferred size-4 anchor that goes stale is dropped rather than written after
// later records; the file always remains replayable.
func TestSignerFailureAcrossMultipleAppends(t *testing.T) {
	fs := newMemFS()
	real, verifier := testKey(t)
	signer := &failingSigner{real: real, fails: 1 << 30} // always failing
	l, _, err := Open("log.audit", Options{FS: fs, Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := l.Append([]byte("e")); err != nil {
			t.Fatalf("append must succeed with a failing signer: %v", err)
		}
	}
	l.Close()

	// No checkpoint could be signed, but the record-only file must reopen.
	l2, ri, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
	if err != nil {
		t.Fatalf("reopen record-only log: %v", err)
	}
	defer l2.Close()
	if l2.Size() != 6 || len(ri.Checkpoints) != 0 {
		t.Fatalf("size=%d checkpoints=%d", l2.Size(), len(ri.Checkpoints))
	}
}

func countFrames(t *testing.T, data []byte) int {
	t.Helper()
	off := headerSize
	n := 0
	for off < len(data) {
		f, torn, err := readFrameAt(bytesReaderAt(data), int64(off), int64(len(data)))
		if err != nil {
			t.Fatalf("frame %d: %v", n, err)
		}
		if torn {
			t.Fatalf("unexpected torn frame at %d", off)
		}
		off = int(f.end)
		n++
	}
	return n
}

func TestTooLargeAndEmpty(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	defer l.Close()

	// Empty content is allowed and consumes a sequence number.
	seq, err := l.Append(nil)
	if err != nil || seq != 1 {
		t.Fatalf("empty append: seq=%d err=%v", seq, err)
	}
	big := make([]byte, MaxContentSize+1)
	if _, err := l.Append(big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if l.Size() != 1 {
		t.Fatalf("oversized append consumed a sequence: size=%d", l.Size())
	}
	// Exactly the limit is accepted.
	if _, err := l.Append(make([]byte, MaxContentSize)); err != nil {
		t.Fatalf("1MiB append rejected: %v", err)
	}
}

func TestNoSignerCheckpoint(t *testing.T) {
	fs := newMemFS()
	l := openTestLog(t, fs, nil, nil)
	defer l.Close()
	if _, err := l.Append([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(); !errors.Is(err, ErrNoSigner) {
		t.Fatalf("want ErrNoSigner, got %v", err)
	}
}

func TestCloseIdempotent(t *testing.T) {
	fs := newMemFS()
	l := openTestLog(t, fs, nil, nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after close: want ErrClosed, got %v", err)
	}
}

func TestErrorMessagesOmitContent(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	secret := "TOP-SECRET-RECORD-PAYLOAD"
	mf := fs.get("log.audit")
	// writeFrame issues four Writes; fail the content write (index 2) after
	// zero bytes. The rollback truncate still succeeds in this case.
	mf.failWritesAfter = 2
	mf.failPartial = 0
	_, err := l.Append([]byte(secret))
	if err == nil {
		t.Fatal("expected append failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked record content: %v", err)
	}
	// Sequence not consumed and the file rolled back.
	if l.Size() != 0 {
		t.Fatalf("size after failed append = %d", l.Size())
	}
	l.Close()
}
