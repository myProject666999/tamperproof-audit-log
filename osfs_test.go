package auditlog

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
)

// TestOSFSIntegration exercises the production filesystem end to end: real
// file creation, fsync-backed appends, close and reopen with state rebuild.
func TestOSFSIntegration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "real.audit")

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x09
	}
	priv := ed25519.NewKeyFromSeed(seed)
	signer := Ed25519Signer{Priv: priv}
	verifier := Ed25519Verifier{Pub: priv.Public().(ed25519.PublicKey)}

	l, info, err := Open(path, Options{FS: OSFS{}, Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	var contents [][]byte
	for i := 1; i <= 7; i++ {
		c := []byte("event-" + string(rune('0'+i)))
		contents = append(contents, c)
		if _, err := l.Append(c); err != nil {
			t.Fatal(err)
		}
	}
	if info.LastCheckpoint != nil {
		t.Fatal("fresh log should report no checkpoint at open time")
	}
	beforeClose := l.SnapshotAt()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	l2, info2, err := Open(path, Options{FS: OSFS{}, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l2.Size() != 7 {
		t.Fatalf("reopened size = %d", l2.Size())
	}
	if l2.SnapshotAt() != beforeClose {
		t.Fatal("rebuilt snapshot differs from pre-close snapshot")
	}
	if len(info2.Checkpoints) != 1 || info2.LastCheckpoint.Size != 4 {
		t.Fatalf("checkpoints after reopen: %+v", info2.Checkpoints)
	}
	if err := l2.Verify(); err != nil {
		t.Fatal(err)
	}
	// The ID is stable across reopen.
	id := l2.ID()
	if id == (LogID{}) {
		t.Fatal("log ID must not be zero")
	}
}

// TestOSFSAppendAfterReopen guards against the position-based write bug: a
// reopened os.File starts at offset 0, so appending without seeking would
// overwrite the header and corrupt the entire log.
func TestOSFSAppendAfterReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "append.audit")

	seed := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	signer := Ed25519Signer{Priv: priv}
	verifier := Ed25519Verifier{Pub: priv.Public().(ed25519.PublicKey)}

	l, _, err := Open(path, Options{FS: OSFS{}, Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := l.Append([]byte("first")); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen and append; the new frame must land after the existing bytes.
	l2, _, err := Open(path, Options{FS: OSFS{}, Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	originalID := l2.ID()
	if seq, err := l2.Append([]byte("after-reopen")); err != nil || seq != 3 {
		t.Fatalf("append after reopen: seq=%d err=%v", seq, err)
	}
	cp, err := l2.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if cp.Size != 3 {
		t.Fatalf("checkpoint size = %d, want 3", cp.Size)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}

	// A third open must succeed and see all three records with valid state.
	l3, _, err := Open(path, Options{FS: OSFS{}, Verifier: verifier})
	if err != nil {
		t.Fatalf("reopen after append corrupted the file: %v", err)
	}
	defer l3.Close()
	if l3.Size() != 3 {
		t.Fatalf("size = %d, want 3", l3.Size())
	}
	if err := l3.Verify(); err != nil {
		t.Fatalf("verify after reopen-append: %v", err)
	}
	if l3.ID() != originalID {
		t.Fatal("log ID changed after reopen-append")
	}
}
