# tamperproof-audit-log

A tamper-evident, append-only audit log for Go 1.27. Records are protected
by a SHA-256 hash chain and an RFC 6962 Merkle tree; periodic
ed25519-signed checkpoints anchor both so an attacker who can rewrite bytes
(and recompute CRCs and chain hashes) still cannot rewrite history covered
by a checkpoint.

## Layout and primitives

* File header: magic `AUDL`, 1-byte version (`1`), 16-byte log ID.
* Frames: `type(1) || length(4, BE) || content || CRC-32(4)` over
  `type || length || content`. Type 1 is a record, type 2 a checkpoint.
* Chain: `h0 = 0³²`, `h(i) = SHA-256(h(i-1) || i(8,BE) || len(4,BE) || c)`.
* Merkle: leaf `SHA-256(0x00||c)`, node `SHA-256(0x01||left||right)`, RFC
  6962 split at the largest power of two below the leaf count.
* Checkpoint text (four newline-terminated lines: marker, size, root hex,
  head hex) followed by a 64-byte ed25519 signature over that text.

See [DESIGN.md](DESIGN.md) for the recovery rules, trust model and the
documented rollback boundary of single-file checkpoint storage.

## API

```go
l, info, err := auditlog.Open(path, auditlog.Options{
    FS:       auditlog.OSFS{},            // injectable; tests use a faulting FS
    Signer:   auditlog.Ed25519Signer{Priv: priv},
    Verifier: auditlog.Ed25519Verifier{Pub: pub},
    // Repair: true,                       // opt-in recovery, writes diagnostics
    // Diagnostics: diagWriter,
})

seq, err := l.Append(content)             // synced before return; <= 1 MiB
cp, err := l.Checkpoint()                 // force a checkpoint
snap := l.SnapshotAt()                    // size + root + head, one state
root, head := l.Root(), l.Head()

ip, _ := l.InclusionProof(index)
cp2, _ := l.ConsistencyProof(oldSize)
auditlog.VerifyInclusion(size, index, leafHash, root, ip)        // standalone
auditlog.VerifyConsistency(old, new, oldRoot, newRoot, cp2)      // standalone

err = l.Verify()                          // first problem, with its location
l.Close()
```

Errors: `ErrClosed`, `ErrTooLarge`, `ErrTruncatedBeforeCheckpoint`,
`ErrFailed` (permanent read-only state after a rollback that itself failed),
`ErrNoSigner`, `ErrCorrupt`, `ErrInvalidProof`. `ChainMismatchError` carries
the first bad record index; `CheckpointMismatchError` carries the checkpoint
size.

## Command line

```
go build ./cmd/auditlog
auditlog -file log.audit -pub <64 hex chars> [-repair] [-diag]
```

It opens (and, if needed, recovers) the log, prints id / record count /
anchors, runs `Verify`, and prints the first problem's location; non-zero
exit on any error.

## Tests

```
go test ./...        # exhaustive proof checks up to 200 leaves, fault
go test -race ./...  # injection, torn-write recovery, concurrency fences
```

The package's test vectors match the specification exactly: Merkle roots for
n = 1,2,3,5,7; the seven chain heads; the size-4 checkpoint root, head and
signature under the all-`0x09` seed; inclusion proof lengths (records 1 and 5
in 7 leaves, record 3 in 3 leaves); and consistency proof lengths 3→7, 4→7,
5→7 and 7→7.
