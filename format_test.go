package auditlog

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"
)

func TestHeaderFormat(t *testing.T) {
	fs := newMemFS()
	l := openTestLog(t, fs, nil, nil)
	l.Close()
	data := fs.get("log.audit").bytes()
	if len(data) < headerSize {
		t.Fatal("file shorter than header")
	}
	if string(data[0:4]) != "AUDL" {
		t.Errorf("magic = %q", data[0:4])
	}
	if data[4] != 1 {
		t.Errorf("version = %d, want 1", data[4])
	}
	if len(data[5:21]) != 16 {
		t.Error("log ID must be 16 bytes")
	}
}

func TestFrameCRCCoversTypeLengthAndContent(t *testing.T) {
	content := []byte("abc")
	// type=1
	got := frameCRC(frameRecord, content)
	// Independently compute CRC over type || BE length || content.
	h := crc32.NewIEEE()
	h.Write([]byte{frameRecord})
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(content)))
	h.Write(lb[:])
	h.Write(content)
	if got != h.Sum32() {
		t.Fatal("CRC mismatch against independent computation")
	}
	// Changing the type changes the CRC.
	if frameCRC(frameCheckpoint, content) == got {
		t.Error("CRC must depend on frame type")
	}
	// Changing the length changes the CRC.
	longer := append(append([]byte(nil), content...), 0)
	if frameCRC(frameRecord, longer) == got {
		t.Error("CRC must depend on content length")
	}
}

func TestUnknownFrameTypeRejected(t *testing.T) {
	fs, _ := buildFile(t, 2, nil, nil)
	mf := fs.get("log.audit")
	data := append([]byte(nil), mf.bytes()...)
	// Append a frame with an illegal type byte but otherwise valid shape.
	bad := append(data, 99)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], 1)
	bad = append(bad, lb[:]...)
	bad = append(bad, 'x')
	crc := frameCRC(99, []byte{'x'})
	var cb [4]byte
	binary.BigEndian.PutUint32(cb[:], crc)
	bad = append(bad, cb[:]...)
	mf.data = bad
	if _, _, err := Open("log.audit", Options{FS: fs}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for unknown frame type, got %v", err)
	}
}

func TestBadSignatureRejectedOnOpen(t *testing.T) {
	signer, verifier := testKey(t)
	fs, _ := buildFile(t, 4, signer, verifier)
	mf := fs.get("log.audit")
	data := append([]byte(nil), mf.bytes()...)

	// Locate the checkpoint frame and flip a signature byte.
	off := int64(headerSize)
	var cpEnd int64
	for off < int64(len(data)) {
		f, _, err := readFrameAt(sliceReaderAt(data), off, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if f.typ == frameCheckpoint {
			cpEnd = f.end
			break
		}
		off = f.end
	}
	data[cpEnd-1] ^= 0xff // last signature byte
	mf.data = data
	if _, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for bad checkpoint signature, got %v", err)
	}
}

func TestCheckpointNumberingNotConsumed(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	defer l.Close()
	for i := 0; i < 8; i++ {
		seq, err := l.Append([]byte("r"))
		if err != nil {
			t.Fatal(err)
		}
		if seq != uint64(i+1) {
			t.Fatalf("seq = %d, want %d (checkpoint must not consume a number)", seq, i+1)
		}
	}
	if l.Size() != 8 {
		t.Fatalf("size = %d, want 8", l.Size())
	}
	// Two auto checkpoints at sizes 4 and 8.
	sizes := map[uint64]bool{}
	for _, cp := range l.checkpoints {
		sizes[cp.Size] = true
	}
	if !sizes[4] || !sizes[8] {
		t.Fatalf("missing auto checkpoints: %v", sizes)
	}
}

// TestFullHeaderWithOutOfRangeLengthIsTorn: a complete 5-byte frame header
// whose declared length runs past EOF is a torn tail and must be truncated,
// not treated as hard corruption (and therefore not repaired away either).
func TestFullHeaderWithOutOfRangeLengthIsTorn(t *testing.T) {
	fs, _ := buildFile(t, 2, nil, nil)
	mf := fs.get("log.audit")
	original := mf.bytes()

	torn := append([]byte(nil), original...)
	torn = append(torn, frameRecord)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], 0xFFFFFFFF) // body cannot fit
	torn = append(torn, lb[:]...)
	mf.data = torn

	l, ri, err := Open("log.audit", Options{FS: fs})
	if err != nil {
		t.Fatalf("out-of-range trailing length must be a torn frame, got %v", err)
	}
	defer l.Close()
	if l.Size() != 2 {
		t.Fatalf("size = %d, want 2", l.Size())
	}
	wantDropped := int64(len(torn) - len(original))
	if ri.DroppedBytes != wantDropped {
		t.Fatalf("dropped = %d, want %d", ri.DroppedBytes, wantDropped)
	}
	if mf.size() != int64(len(original)) {
		t.Fatal("torn frame not truncated")
	}
}
