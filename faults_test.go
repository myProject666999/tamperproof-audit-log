package auditlog

import (
	"errors"
	"testing"
)

// TestTornWriteRollsBack makes the content Write fail halfway. writeFrame
// must truncate back to the frame start, the sequence number must survive
// and reopening must show the pre-failure state.
func TestTornWriteRollsBack(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	for i := 0; i < 2; i++ {
		if _, err := l.Append([]byte("ok")); err != nil {
			t.Fatal(err)
		}
	}
	endAfterTwo := l.end
	mf := fs.get("log.audit")
	// writeFrame issues four Writes: type(0), length(1), content(2), crc(3).
	// Fail the content write after delivering 2 bytes.
	mf.failWritesAfter = 2
	mf.failPartial = 2

	_, err := l.Append([]byte("partial-content"))
	if err == nil {
		t.Fatal("expected write failure")
	}
	if l.failed {
		t.Fatal("rollback succeeded; log must not enter the failure state")
	}
	if l.Size() != 2 {
		t.Fatalf("size = %d, want 2 (sequence consumed?)", l.Size())
	}
	if l.end != endAfterTwo {
		t.Fatalf("end = %d, want %d (rollback incomplete)", l.end, endAfterTwo)
	}
	if mf.size() != endAfterTwo {
		t.Fatalf("file size = %d, want %d", mf.size(), endAfterTwo)
	}

	// Clear the fault and confirm normal operation resumes.
	mf.failWritesAfter = -1
	seq, err := l.Append([]byte("recovered"))
	if err != nil {
		t.Fatalf("append after recovery: %v", err)
	}
	if seq != 3 {
		t.Fatalf("seq after recovery = %d, want 3", seq)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Reopen: exactly three records, no torn frame reported.
	l2, ri, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer l2.Close()
	if l2.Size() != 3 || ri.DroppedBytes != 0 {
		t.Fatalf("reopen size=%d dropped=%d", l2.Size(), ri.DroppedBytes)
	}
}

// TestRollbackFailurePutsLogInFailedState makes both the write and the
// rollback truncate fail. Every later Append must return ErrFailed.
func TestRollbackFailurePutsLogInFailedState(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	if _, err := l.Append([]byte("first")); err != nil {
		t.Fatal(err)
	}
	mf := fs.get("log.audit")
	mf.failWritesAfter = 0
	mf.failTruncate = true

	_, err := l.Append([]byte("doomed"))
	if err == nil {
		t.Fatal("expected write failure")
	}
	if !l.failed {
		t.Fatal("log must enter permanent failure state when rollback fails")
	}
	// All subsequent appends fail with ErrFailed.
	for i := 0; i < 3; i++ {
		if _, err := l.Append([]byte("x")); !errors.Is(err, ErrFailed) {
			t.Fatalf("append %d after failed rollback: want ErrFailed, got %v", i, err)
		}
	}
	// Reads still work.
	if l.Size() != 1 {
		t.Fatalf("size = %d, want 1", l.Size())
	}
	l.Close()
}

// TestSyncFailureRollsBack makes Sync fail. The frame bytes may be in the
// file, but the truncate must remove them and the sequence must survive.
func TestSyncFailureRollsBack(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	if _, err := l.Append([]byte("a")); err != nil {
		t.Fatal(err)
	}
	end := l.end
	mf := fs.get("log.audit")
	mf.failSync = true
	_, err := l.Append([]byte("b"))
	if err == nil {
		t.Fatal("expected sync failure")
	}
	if l.Size() != 1 || l.end != end || mf.size() != end {
		t.Fatalf("rollback after sync failure incomplete: size=%d end=%d file=%d",
			l.Size(), l.end, mf.size())
	}
	l.Close()
}
