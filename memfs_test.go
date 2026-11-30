package auditlog

import (
	"io"
	"os"
	"sync"
	"time"
)

// memFile is an in-memory File implementation for tests. It supports
// fault injection for writes and truncates, and counts Sync calls.
type memFile struct {
	mu sync.Mutex

	data []byte
	pos  int64

	// failWritesAfter, when >= 0, makes the (n+1)-th Write call counted
	// after arming (from 0) return an error after writing failPartial bytes
	// (0 = full failure before any byte lands).
	failWritesAfter int
	failPartial     int
	writes          int
	armed           bool

	// failTruncate makes Truncate return an error without changing data.
	failTruncate bool
	// failSync makes Sync return an error.
	failSync bool

	syncs       int
	closeCalled int
	closed      bool
}

func newMemFile() *memFile { return &memFile{failWritesAfter: -1} }

func (f *memFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pos >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.pos:])
	f.pos += int64(n)
	return n, nil
}

func (f *memFile) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *memFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, os.ErrClosed
	}
	// Arming a write fault resets the relative write counter, so callers can
	// target "the next content write" without accounting for header writes.
	if f.failWritesAfter >= 0 && !f.armed {
		f.armed = true
		f.writes = 0
	}
	idx := f.writes
	f.writes++
	if f.failWritesAfter >= 0 && idx == f.failWritesAfter {
		n := f.failPartial
		if n > len(p) {
			n = len(p)
		}
		f.grow(n)
		copy(f.data[f.pos:f.pos+int64(n)], p[:n])
		f.pos += int64(n)
		return n, io.ErrNoProgress
	}
	return f.writeLocked(p)
}

func (f *memFile) writeLocked(p []byte) (int, error) {
	f.grow(len(p))
	copy(f.data[f.pos:], p)
	f.pos += int64(len(p))
	return len(p), nil
}

func (f *memFile) grow(n int) {
	end := f.pos + int64(n)
	if int64(cap(f.data)) < end {
		bigger := make([]byte, end, end*2+16)
		copy(bigger, f.data)
		f.data = bigger
		return
	}
	f.data = f.data[:end]
}

func (f *memFile) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch whence {
	case io.SeekStart:
		f.pos = offset
	case io.SeekCurrent:
		f.pos += offset
	case io.SeekEnd:
		f.pos = int64(len(f.data)) + offset
	}
	return f.pos, nil
}

func (f *memFile) Truncate(size int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failTruncate {
		return io.ErrNoProgress
	}
	if size < int64(len(f.data)) {
		f.data = f.data[:size]
	} else {
		f.data = append(f.data, make([]byte, int(size)-len(f.data))...)
	}
	if f.pos > size {
		f.pos = size
	}
	return nil
}

func (f *memFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncs++
	if f.failSync {
		return io.ErrNoProgress
	}
	return nil
}

func (f *memFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.closeCalled++
	return nil
}

func (f *memFile) bytes() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.data...)
}

func (f *memFile) size() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.data))
}

// memFS maps names to memFiles and satisfies FS.
type memFS struct {
	mu    sync.Mutex
	files map[string]*memFile
}

func newMemFS() *memFS { return &memFS{files: map[string]*memFile{}} }

func (m *memFS) OpenFile(name string, flags int, perm os.FileMode) (File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[name]
	if !ok {
		if flags&os.O_CREATE == 0 {
			return nil, os.ErrNotExist
		}
		f = newMemFile()
		m.files[name] = f
		return f, nil
	}
	if flags&os.O_TRUNC != 0 {
		f.data = nil
		f.pos = 0
	}
	if flags&os.O_APPEND != 0 {
		f.pos = int64(len(f.data))
	}
	// A fresh handle is usable even if a previous handle was closed, matching
	// os.OpenFile semantics.
	f.closed = false
	return f, nil
}

func (m *memFS) Stat(name string) (os.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return &memFileInfo{name: name, size: int64(len(f.data))}, nil
}

func (m *memFS) get(name string) *memFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.files[name]
}

type memFileInfo struct {
	name string
	size int64
}

func (i *memFileInfo) Name() string       { return i.name }
func (i *memFileInfo) Size() int64        { return i.size }
func (i *memFileInfo) Mode() os.FileMode  { return 0o600 }
func (i *memFileInfo) ModTime() time.Time { return time.Time{} }
func (i *memFileInfo) IsDir() bool        { return false }
func (i *memFileInfo) Sys() any           { return nil }

// sliceReaderAt adapts a byte slice to io.ReaderAt for frame-level tests.
type sliceReaderAt []byte

func (s sliceReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(s)) {
		return 0, io.EOF
	}
	n := copy(p, s[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func bytesReaderAt(b []byte) io.ReaderAt { return sliceReaderAt(b) }
