package auditlog

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// headerSize is magic(4) + version(1) + logID(16).
const headerSize = 21

var magic = [4]byte{'A', 'U', 'D', 'L'}

const formatVersion byte = 1

// frameOverhead is type(1) + length(4) + crc(4); content sits in between.
const frameOverhead = 9

// maxFrameSize bounds how large a single length-prefixed frame may be.
// Records cap at MaxContentSize; checkpoints are far smaller.
const maxFrameSize = MaxContentSize + frameOverhead

var crcTable = crc32.MakeTable(crc32.IEEE)

// rawFrame is a frame as decoded from disk.
type rawFrame struct {
	typ     byte
	content []byte
	// end is the absolute file offset just past the frame's CRC.
	end int64
}

// frameCRC computes the CRC-32 over type || length(big-endian) || content.
func frameCRC(typ byte, content []byte) uint32 {
	h := crc32.New(crcTable)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(content)))
	h.Write([]byte{typ})
	h.Write(lenBuf[:])
	h.Write(content)
	return h.Sum32()
}

// readFullAt reads exactly len(buf) bytes at offset off. A short read at EOF
// is reported as io.ErrUnexpectedEOF; clean EOF (zero bytes) as io.EOF.
func readFullAt(r io.ReaderAt, off int64, buf []byte) error {
	n, err := r.ReadAt(buf, off)
	if err == io.EOF && n == len(buf) {
		return nil
	}
	if err == nil && n == len(buf) {
		return nil
	}
	if err == nil {
		return io.ErrUnexpectedEOF
	}
	if errors.Is(err, io.EOF) && n > 0 {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readFrameAt reads the frame starting at off. It returns:
//   - frame, nil        : a complete, CRC-valid frame
//   - torn=true         : a structurally incomplete frame (short header or
//     short content/CRC) starting at off; the caller applies recovery rules
//   - error             : a structurally complete frame with a bad CRC, an
//     absurd length, etc. The file is corrupt and open must fail.
func readFrameAt(r io.ReaderAt, off int64, fileSize int64) (f rawFrame, torn bool, err error) {
	var head [5]byte
	available := fileSize - off
	if available < int64(len(head)) {
		return rawFrame{}, true, nil
	}
	if err := readFullAt(r, off, head[:]); err != nil {
		return rawFrame{}, true, nil
	}
	typ := head[0]
	if typ != frameRecord && typ != frameCheckpoint {
		return rawFrame{}, false, fmt.Errorf("%w: unknown frame type %d at offset %d", ErrCorrupt, typ, off)
	}
	length := binary.BigEndian.Uint32(head[1:5])
	total := frameOverhead + int64(length)
	// First decide whether the frame can possibly fit. A full header whose
	// body runs past EOF is a torn tail and is recoverable by truncation;
	// only a frame that fits yet exceeds the format limit is hard corruption.
	if off+total > fileSize {
		return rawFrame{}, true, nil
	}
	if total > maxFrameSize {
		return rawFrame{}, false, fmt.Errorf("%w: frame length %d exceeds limit at offset %d", ErrCorrupt, length, off)
	}
	content := make([]byte, length)
	if err := readFullAt(r, off+5, content); err != nil {
		return rawFrame{}, true, nil
	}
	var crcBuf [4]byte
	if err := readFullAt(r, off+5+int64(length), crcBuf[:]); err != nil {
		return rawFrame{}, true, nil
	}
	want := binary.BigEndian.Uint32(crcBuf[:])
	if got := frameCRC(typ, content); got != want {
		return rawFrame{}, false, fmt.Errorf("%w: crc mismatch at offset %d", ErrCorrupt, off)
	}
	return rawFrame{typ: typ, content: content, end: off + total}, false, nil
}

// writeFrame appends one frame at absolute offset frameStart and Syncs it
// before returning. It seeks explicitly rather than relying on the handle's
// current offset, so a reopened file (whose handle starts at offset 0)
// appends instead of overwriting the header. The write is all-or-nothing
// from the log's point of view: any I/O failure triggers a rollback to the
// pre-frame size. If the rollback itself fails, rollbackFailed is true and
// the caller must mark the log permanently failed.
func writeFrame(f File, frameStart int64, typ byte, content []byte) (newEnd int64, rollbackFailed bool, err error) {
	if _, err = f.Seek(frameStart, io.SeekStart); err != nil {
		return frameStart, false, err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(content)))
	crc := frameCRC(typ, content)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc)

	if _, err = f.Write([]byte{typ}); err != nil {
		goto rollback
	}
	if _, err = f.Write(lenBuf[:]); err != nil {
		goto rollback
	}
	if _, err = f.Write(content); err != nil {
		goto rollback
	}
	if _, err = f.Write(crcBuf[:]); err != nil {
		goto rollback
	}
	if err = f.Sync(); err != nil {
		goto rollback
	}
	return frameStart + frameOverhead + int64(len(content)), false, nil

rollback:
	if rerr := f.Truncate(frameStart); rerr != nil {
		return frameStart, true, fmt.Errorf("auditlog: write failed (%v); rollback also failed: %w", err, rerr)
	}
	if serr := f.Sync(); serr != nil {
		return frameStart, true, fmt.Errorf("auditlog: write failed (%v); rollback sync failed: %w", err, serr)
	}
	return frameStart, false, err
}
