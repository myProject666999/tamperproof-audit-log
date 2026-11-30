package auditlog

import (
	"errors"
	"strings"
	"testing"
)

func TestReadOnlyMode(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 5, signer, verifier)

	// Append a torn tail so recovery has something to ignore.
	mf := fs.get("log.audit")
	original := mf.bytes()
	torn := append(append([]byte(nil), original...), frameRecord, 1, 2)
	mf.data = torn

	var diag strings.Builder
	l, ri, err := Open("log.audit", Options{
		FS: fs, Verifier: verifier, ReadOnly: true, Diagnostics: &diag,
	})
	if err != nil {
		t.Fatalf("read-only open: %v", err)
	}
	defer l.Close()
	if l.Size() != 5 {
		t.Fatalf("size = %d, want 5", l.Size())
	}
	if ri.DroppedBytes != int64(len(torn)-len(original)) {
		t.Fatalf("dropped = %d, want %d", ri.DroppedBytes, len(torn)-len(original))
	}
	// File bytes are untouched in read-only mode.
	if mf.size() != int64(len(torn)) {
		t.Fatal("read-only open modified the file")
	}
	if _, err := l.Append([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("read-only append: want ErrClosed, got %v", err)
	}
	if _, err := l.Checkpoint(); !errors.Is(err, ErrClosed) {
		t.Fatalf("read-only checkpoint: want ErrClosed, got %v", err)
	}
	// Reads and proofs still work.
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.InclusionProof(1); err != nil {
		t.Fatal(err)
	}
}

func TestReadOnlyRepairRejected(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 6, signer, verifier)
	mf := fs.get("log.audit")
	data := append([]byte(nil), mf.bytes()...)

	off := int64(headerSize)
	var record4Start, cpStart int64
	recordsSeen := 0
	for off < int64(len(data)) {
		f, _, err := readFrameAt(sliceReaderAt(data), off, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if f.typ == frameRecord {
			recordsSeen++
			if recordsSeen == 4 {
				record4Start = off
			}
		}
		if f.typ == frameCheckpoint {
			cpStart = off
		}
		off = f.end
	}
	spliced := append(append([]byte(nil), data[:record4Start+3]...), data[cpStart:]...)
	mf.data = spliced

	if _, _, err := Open("log.audit", Options{
		FS: fs, Verifier: verifier, ReadOnly: true, Repair: true,
	}); !errors.Is(err, ErrTruncatedBeforeCheckpoint) {
		t.Fatalf("want ErrTruncatedBeforeCheckpoint in read-only repair, got %v", err)
	}
}
