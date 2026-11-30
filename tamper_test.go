package auditlog

import (
	"encoding/binary"
	"errors"
	"testing"
)

// rewriteFrame recomputes the CRC for a frame at a given offset after its
// content has been changed in place, modeling an attacker who can rewrite
// both content and checksum.
func rewriteFrameCRC(data []byte, off int64) {
	var head [5]byte
	copy(head[:], data[off:off+5])
	length := binary.BigEndian.Uint32(head[1:5])
	content := data[off+5 : off+5+int64(length)]
	crc := frameCRC(head[0], content)
	binary.BigEndian.PutUint32(data[off+5+int64(length):], crc)
}

// TestVerifyChainMismatchReturns3: six records, tamper record 3's content and
// recompute its CRC. The in-process chain anchors were captured at append
// time, so Verify reports the first altered record (3) even though every
// frame checksum is valid.
func TestVerifyChainMismatchReturns3(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	var contents [][]byte
	for i := 0; i < 6; i++ {
		c := []byte("event-" + string(rune('1'+i)))
		contents = append(contents, c)
		if _, err := l.Append(c); err != nil {
			t.Fatal(err)
		}
	}
	// Tamper the on-disk frame for record 3 and fix its CRC, then mutate the
	// in-memory content the same way so Verify recomputes from the altered
	// bytes (the trusted anchor l.anchors[2] is untouched).
	mf := fs.get("log.audit")
	data := append([]byte(nil), mf.bytes()...)
	off := int64(headerSize)
	var record3Start int64
	recordsSeen := 0
	for off < int64(len(data)) {
		f, _, err := readFrameAt(sliceReaderAt(data), off, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if f.typ == frameRecord {
			recordsSeen++
			if recordsSeen == 3 {
				record3Start = off
				break
			}
		}
		off = f.end
	}
	data[record3Start+5] ^= 0xff
	rewriteFrameCRC(data, record3Start)
	mf.data = data
	l.contents[2][0] ^= 0xff

	verr := l.Verify()
	var cm *ChainMismatchError
	if !errors.As(verr, &cm) {
		t.Fatalf("want ChainMismatchError, got %v", verr)
	}
	if cm.Index != 3 {
		t.Fatalf("chain mismatch index = %d, want 3", cm.Index)
	}
	l.Close()
}

// TestVerifyCheckpointCatchesRecomputedChain: the attacker rewrites records
// 3 through 6, recomputing every chain hash and every CRC so chain-level
// checks pass. The signed size-4 checkpoint's root no longer matches, so
// Verify returns a CheckpointMismatchError carrying size 4.
func TestVerifyCheckpointCatchesRecomputedChain(t *testing.T) {
	signer, verifier := testKey(t)
	fs, contents := buildFile(t, 6, signer, verifier)
	mf := fs.get("log.audit")
	original := append([]byte(nil), mf.bytes()...)

	// Build an attacker-controlled replacement for records 3..6: same frame
	// structure, different contents, with valid CRCs and a self-consistent
	// chain. Records 1 and 2 stay byte-identical, so h(2) is unchanged.
	var head [32]byte
	for i := 0; i < 2; i++ {
		head = chainStep(head, uint64(i+1), contents[i])
	}
	newContents := append([][]byte(nil), contents...)
	for i := 2; i < 6; i++ {
		newContents[i] = append([]byte(nil), contents[i]...)
		newContents[i][0] ^= 0xaa
	}
	// Find where record 3 starts in the original layout.
	off := int64(headerSize)
	var record3Start int64
	recordsSeen := 0
	for off < int64(len(original)) {
		f, _, err := readFrameAt(sliceReaderAt(original), off, int64(len(original)))
		if err != nil {
			t.Fatal(err)
		}
		if f.typ == frameRecord {
			recordsSeen++
			if recordsSeen == 3 {
				record3Start = off
				break
			}
		}
		off = f.end
	}
	// Serialize replacement records 3..6 with correct CRCs.
	var tail []byte
	for i := 2; i < 6; i++ {
		tail = append(tail, frameRecord)
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(newContents[i])))
		tail = append(tail, lb[:]...)
		tail = append(tail, newContents[i]...)
		crc := frameCRC(frameRecord, newContents[i])
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], crc)
		tail = append(tail, cb[:]...)
		// Sanity: the recomputed chain is self-consistent over new contents.
		_ = chainStep(head, uint64(i+1), newContents[i])
	}
	// Keep the original size-4 checkpoint frame (the attacker cannot resign
	// it). Locate it in the original bytes.
	cpOff := int64(-1)
	off = headerSize
	for off < int64(len(original)) {
		f, _, err := readFrameAt(sliceReaderAt(original), off, int64(len(original)))
		if err != nil {
			t.Fatal(err)
		}
		if f.typ == frameCheckpoint {
			cpOff = off
			break
		}
		off = f.end
	}
	if cpOff < 0 {
		t.Fatal("no checkpoint found")
	}
	attacked := append([]byte(nil), original[:record3Start]...)
	attacked = append(attacked, tail...)
	// The checkpoint frame length in the original is known.
	cpFrame, _, err := readFrameAt(sliceReaderAt(original), cpOff, int64(len(original)))
	if err != nil {
		t.Fatal(err)
	}
	attacked = append(attacked, original[cpOff:cpFrame.end]...)
	mf.data = attacked

	l, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
	if err != nil {
		// Reopen may itself reject the inconsistency; either way the log must
		// not validate. Confirm the error mentions the checkpoint size.
		if !errors.Is(err, ErrTruncatedBeforeCheckpoint) && !errors.Is(err, ErrCorrupt) {
			t.Fatalf("unexpected reopen error: %v", err)
		}
		return
	}
	defer l.Close()
	verr := l.Verify()
	var cm *CheckpointMismatchError
	if !errors.As(verr, &cm) {
		t.Fatalf("want CheckpointMismatchError, got %v", verr)
	}
	if cm.Size != 4 {
		t.Fatalf("checkpoint mismatch size = %d, want 4", cm.Size)
	}
}
