package auditlog

import (
	"io"
	"os"
)

// FS is the injectable filesystem used by the log. Tests supply a faulting
// implementation to simulate torn writes, failing truncates and to count
// Sync calls; production code uses OSFS.
type FS interface {
	// OpenFile opens name with the usual os.OpenFile flag/perm semantics.
	OpenFile(name string, flags int, perm os.FileMode) (File, error)
	// Stat returns file metadata.
	Stat(name string) (os.FileInfo, error)
}

// File is the subset of *os.File operations the log relies on.
type File interface {
	io.Reader
	io.Writer
	io.Seeker
	io.ReaderAt
	// Truncate shrinks or extends the file to size.
	Truncate(size int64) error
	// Sync flushes written content to stable storage. The log treats every
	// durable frame boundary as a Sync call; tests observe Sync counts.
	Sync() error
	Close() error
}

// OSFS is the production filesystem backed by the os package.
type OSFS struct{}

// OpenFile implements FS.
func (OSFS) OpenFile(name string, flags int, perm os.FileMode) (File, error) {
	return os.OpenFile(name, flags, perm)
}

// Stat implements FS.
func (OSFS) Stat(name string) (os.FileInfo, error) {
	return os.Stat(name)
}
