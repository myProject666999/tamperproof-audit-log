// Package auditlog implements a tamper-evident append-only audit log.
//
// The on-disk layout is a fixed file header followed by a sequence of framed
// records and checkpoints. Every frame carries a CRC-32 checksum; records are
// additionally protected by a SHA-256 hash chain and a RFC 6962 Merkle tree,
// whose anchors are periodically signed inside checkpoint frames.
package auditlog

import "errors"

// Frame type bytes.
const (
	frameRecord     byte = 1
	frameCheckpoint byte = 2
)

// Sentinel errors returned by the package.
var (
	// ErrClosed is returned by Append or Checkpoint after Close, or by an
	// Append that loses the race against a concurrent Close.
	ErrClosed = errors.New("auditlog: log is closed")

	// ErrTooLarge is returned when an Append carries more than MaxContentSize
	// bytes. The sequence number is not consumed and the file is untouched.
	ErrTooLarge = errors.New("auditlog: record content exceeds 1MiB limit")

	// ErrTruncatedBeforeCheckpoint is returned when the file is damaged in a
	// way that loses records already covered by a checkpoint: either a torn
	// frame sits inside the checkpoint-covered prefix, or the checkpoint
	// claims more records than complete frames exist. The log is not opened
	// and nothing is repaired unless Options.Repair is set.
	ErrTruncatedBeforeCheckpoint = errors.New("auditlog: truncation before the last checkpoint")

	// ErrFailed is returned by Append once the log has entered its permanent
	// read-only failure state, which happens when a write fails and the
	// subsequent rollback (truncate) fails as well.
	ErrFailed = errors.New("auditlog: log is in a permanent failure state")

	// ErrNoSigner is returned by Checkpoint when no Signer was configured.
	ErrNoSigner = errors.New("auditlog: no checkpoint signer configured")

	// ErrCorrupt is returned for structural corruption that has no more
	// specific error, such as a bad header or an invalid checkpoint frame.
	ErrCorrupt = errors.New("auditlog: corrupt log file")

	// ErrInvalidProof is returned by the standalone proof verifiers.
	ErrInvalidProof = errors.New("auditlog: invalid proof")
)

// MaxContentSize is the inclusive upper bound on a record's content length
// (1 MiB). Checkpoint frames carry a small fixed-format text plus a 64-byte
// signature and never approach this limit.
const MaxContentSize = 1 << 20
