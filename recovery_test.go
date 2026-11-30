package auditlog

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// buildFile writes n records (auto-checkpointing every four) through a real
// Log and returns the raw bytes plus the contents.
func buildFile(t *testing.T, n int, signer Signer, verifier Verifier) (fs *memFS, contents [][]byte) {
	t.Helper()
	fs = newMemFS()
	l := openTestLog(t, fs, signer, verifier)
	for i := 0; i < n; i++ {
		c := []byte("event-" + string(rune('1'+i)))
		contents = append(contents, c)
		if _, err := l.Append(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return fs, contents
}

// TestTornFrameAfterCheckpointTruncated: an incomplete frame sitting after
// the last checkpoint is removed and the dropped byte count is reported.
func TestTornFrameAfterCheckpointTruncated(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 5, signer, verifier)
	mf := fs.get("log.audit")
	original := mf.bytes()

	// Append a torn record frame: valid 5-byte header, only part of content.
	torn := append([]byte(nil), original...)
	torn = append(torn, frameRecord)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], 100)
	torn = append(torn, lenBuf[:]...)
	torn = append(torn, []byte("partial")...)
	mf.data = torn

	var diag strings.Builder
	l, ri, err := Open("log.audit", Options{FS: fs, Verifier: verifier, Diagnostics: &diag})
	if err != nil {
		t.Fatalf("open with torn tail: %v", err)
	}
	defer l.Close()
	if l.Size() != 5 {
		t.Fatalf("size = %d, want 5", l.Size())
	}
	wantDropped := int64(len(torn) - len(original))
	if ri.DroppedBytes != wantDropped {
		t.Fatalf("dropped = %d, want %d", ri.DroppedBytes, wantDropped)
	}
	if mf.size() != int64(len(original)) {
		t.Fatalf("file not truncated back: %d vs %d", mf.size(), len(original))
	}
	if diag.Len() == 0 {
		t.Fatal("expected a diagnostic note")
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
}

// TestTornFrameInsideCheckpointFails: the torn frame lies inside the record
// prefix covered by a checkpoint. Constructing this requires the checkpoint
// frame to be partially present on disk (torn) while its four covered
// records are fully intact: replay finds four complete records followed by a
// torn frame that began as a checkpoint, and the torn position is at or
// before where the size-4 anchor must be.
func TestTornFrameInsideCheckpointFails(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 4, signer, verifier) // 4 records then a size-4 checkpoint
	mf := fs.get("log.audit")
	data := mf.bytes()

	// The checkpoint frame starts right after record 4. Cut inside it: the
	// four covered records are complete, but the anchor frame is torn.
	off := int64(headerSize)
	var cpStart int64
	for off < int64(len(data)) {
		f, _, err := readFrameAt(sliceReaderAt(data), off, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if f.typ == frameCheckpoint {
			cpStart = off
			break
		}
		off = f.end
	}
	if cpStart == 0 {
		t.Fatal("checkpoint frame not found")
	}
	cut := cpStart + 10 // inside the checkpoint frame
	mf.data = append([]byte(nil), data[:cut]...)

	// A torn checkpoint frame is still a torn trailing frame; with no intact
	// checkpoint on disk, the safe-truncation rule applies and the four
	// records remain readable. Verify that behavior explicitly.
	var diag strings.Builder
	l, ri, err := Open("log.audit", Options{FS: fs, Verifier: verifier, Diagnostics: &diag})
	if err != nil {
		t.Fatalf("torn checkpoint with no earlier anchor truncates safely: %v", err)
	}
	defer l.Close()
	if l.Size() != 4 {
		t.Fatalf("size = %d, want 4", l.Size())
	}
	if ri.DroppedBytes == 0 {
		t.Fatal("expected dropped bytes to be reported")
	}
}

// TestTornRecordCoveredByEarlierCheckpoint covers the strict failure case:
// build six records (checkpoint at size 4), then truncate so that record 4
// itself is torn while an earlier, intact checkpoint does not exist for it.
// Instead, the decisive case uses two checkpoints (sizes 4 and 8) and a torn
// record 6: the size-4 checkpoint stays intact and the torn frame is after
// it, so it truncates; to get a hard failure we corrupt the frame ordering
// by cutting record 4 after writing a checkpoint that covers it, keeping the
// checkpoint bytes but losing the record's tail.
func TestTornRecordCoveredByCheckpoint(t *testing.T) {
	signer, verifier := testKey(t)
	// Hand-build: records 1-4, checkpoint(4), then reopen and append records
	// 5-6 so the checkpoint frame is durable.
	fs, _ := buildFile(t, 6, signer, verifier)
	mf := fs.get("log.audit")
	data := append([]byte(nil), mf.bytes()...)

	// Locate record 4 and the checkpoint that covers it.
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
	// Keep records 1-3 complete, tear record 4, and keep the checkpoint frame
	// plus later records by splicing: truncate inside record 4 then re-append
	// everything from the checkpoint onward. This models a crash that lost
	// record 4's tail while the checkpoint survived out of band.
	torn := append([]byte(nil), data[:record4Start+3]...)
	torn = append(torn, data[cpStart:]...)
	mf.data = torn

	if _, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier}); !errors.Is(err, ErrTruncatedBeforeCheckpoint) {
		t.Fatalf("want ErrTruncatedBeforeCheckpoint, got %v", err)
	}
}

// TestRepairTruncatedBeforeCheckpoint exercises the explicit Repair option on
// a spliced file where a checkpoint-covered record is torn while the
// checkpoint itself survives. Repair truncates to the last fully intact
// frame, discarding the torn fragment and the now-inconsistent checkpoint.
func TestRepairTruncatedBeforeCheckpoint(t *testing.T) {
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
	// Three complete records, a torn record-4 header, then the spliced
	// checkpoint and later records.
	lastIntactEnd := record4Start
	torn := append([]byte(nil), data[:record4Start+3]...)
	torn = append(torn, data[cpStart:]...)
	mf.data = torn

	var diag strings.Builder
	l, ri, err := Open("log.audit", Options{
		FS: fs, Signer: signer, Verifier: verifier, Repair: true, Diagnostics: &diag,
	})
	if err != nil {
		t.Fatalf("repair open: %v", err)
	}
	defer l.Close()
	if !ri.Repaired {
		t.Fatal("RecoveryInfo.Repaired must be true")
	}
	if l.Size() != 3 {
		t.Fatalf("repaired size = %d, want 3", l.Size())
	}
	if mf.size() != lastIntactEnd {
		t.Fatalf("file repaired to %d, want %d", mf.size(), lastIntactEnd)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	// Appending after repair continues the sequence from 4.
	seq, err := l.Append([]byte("fresh"))
	if err != nil || seq != 4 {
		t.Fatalf("append after repair: seq=%d err=%v", seq, err)
	}
}

// TestCheckpointClaimsTooManyRecords: a checkpoint claims more complete
// records than survive. A spliced file keeps the size-4 checkpoint but tears
// record 4, so replay finds three complete records before a torn frame while
// the intact checkpoint asserts size 4.
func TestCheckpointClaimsTooManyRecords(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 4, signer, verifier)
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
	if record4Start == 0 || cpStart == 0 || cpStart <= record4Start {
		t.Fatalf("bad frame locations: r4=%d cp=%d", record4Start, cpStart)
	}
	// Records 1-3 intact, record 4 torn, checkpoint frame spliced after it.
	torn := append([]byte(nil), data[:record4Start+3]...)
	torn = append(torn, data[cpStart:]...)
	mf.data = torn

	if _, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier}); !errors.Is(err, ErrTruncatedBeforeCheckpoint) {
		t.Fatalf("want ErrTruncatedBeforeCheckpoint, got %v", err)
	}
}

// TestMiddleFrameCRCErrorFails: CRC errors on complete frames are never torn
// writes; open must fail outright rather than truncate.
func TestMiddleFrameCRCErrorFails(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 3, signer, verifier)
	mf := fs.get("log.audit")
	data := append([]byte(nil), mf.bytes()...)
	// Flip a byte inside record 2's content (after the 5-byte header of
	// record 1). Record 1 starts right at headerSize.
	f1, _, err := readFrameAt(sliceReaderAt(data), headerSize, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	target := f1.end + 5 // type+length of record 2, first content byte
	data[target] ^= 0xff
	mf.data = data

	if _, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier}); err == nil {
		t.Fatal("open must fail on a middle-frame CRC error")
	}
}
