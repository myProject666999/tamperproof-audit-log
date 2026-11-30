# tamperproof-audit-log — design notes

An append-only audit log whose integrity does not depend on the storage
layer behaving. Every record is bound by a SHA-256 hash chain and an RFC
6962 Merkle tree; periodic, ed25519-signed checkpoints anchor both.

## On-disk format

```
header  = "AUDL" || version(1) || logID(16)                       21 bytes
frame   = type(1) || length(4, big-endian) || content || CRC-32(4)
record frame:  type = 1
checkpoint:    type = 2
```

The CRC-32 (IEEE) covers `type || length || content`. It exists to detect
torn writes and bit rot, **not** to stop an attacker: an attacker who can
rewrite bytes can recompute it. Tamper evidence comes from the chain, the
Merkle root and the signed checkpoints.

Records are numbered from 1; checkpoints consume no record number.

## Hash chain

`h0` is 32 zero bytes. For record `i` with content `c`:

```
h(i) = SHA-256(h(i-1) || i(8, BE) || len(c)(4, BE) || c)
```

## Merkle tree (RFC 6962)

* leaf:   `SHA-256(0x00 || content)`
* node:   `SHA-256(0x01 || left || right)`
* a non-power-of-two tree splits at the largest power of two below the leaf
  count; the trailing leaf is never duplicated.

The live log keeps a compact Merkle frontier, so each append is amortized
O(1) and the root is maintained incrementally. A test rebuilds every root
from scratch for sizes 1..200 and asserts equality with the incremental
value, including after a full close/reopen cycle.

## Checkpoints

Every four appends a checkpoint is written automatically; callers may also
force one. The frame content is:

```
audit-checkpoint-v1\n
<size decimal>\n
<root hex 64 chars>\n
<head hex 64 chars>\n
<ed25519 signature over exactly the preceding text, 64 bytes>
```

The private key never enters this package: the caller supplies a `Signer`
(and a `Verifier` for reads). If the signer fails, the record still commits
and the checkpoint is deferred to the next append; no half-written
checkpoint frame is ever left behind because the frame write is
all-or-nothing (see *Write atomicity*).

## Proofs

Inclusion and consistency proofs follow RFC 6962. The consistency proof is
the RFC `SUBPROOF` recursion; when the old size is a power of two the first
emitted node is the whole old-tree root, which the verifier already holds,
so it is omitted. This yields the required proof sizes:

| old → new | hashes |
|-----------|--------|
| 3 → 7     | 4      |
| 4 → 7     | 1      |
| 5 → 7     | 4      |
| 7 → 7     | 0      |

Both `VerifyInclusion` and `VerifyConsistency` are standalone: they take
only roots, sizes and the proof, with no log instance and no record
contents. An exhaustive test builds and verifies every inclusion and
consistency proof for all sizes up to 200 and rejects tampered leaves,
roots and proof hashes.

## Recovery on open

Replay walks frame by frame and distinguishes three situations:

1. **Clean file.** All frames are complete and CRC-valid; state is rebuilt.
2. **Incomplete trailing frame after the last checkpoint.** The tail cannot
   contain acknowledged data, so it is truncated to the last complete frame
   and `RecoveryInfo.DroppedBytes` reports how many bytes were discarded.
3. **Incomplete frame inside a checkpoint-covered prefix, or a checkpoint
   that claims more records than survive.** Acknowledged data is lost. Open
   returns `ErrTruncatedBeforeCheckpoint` and changes nothing. Recovery
   happens only with the explicit `Options.Repair`, which truncates to the
   last fully intact frame and writes a diagnostic to
   `Options.Diagnostics`.

A CRC error on a *structurally complete* frame is never a torn write and
always fails open outright. To also catch a checkpoint frame that survived
a surgical deletion of an earlier covered record, recovery probes the tail
after a torn frame for CRC-valid, signature-valid checkpoint frames; a
surviving anchor whose size exceeds the complete record count triggers case
3 rather than a silent truncation.

## Verification and the trust model

There are two trust levels, checked in order.

1. **Hash chain within a process.** While a process is appending, every
   per-record `h(i)` is captured in memory as it is produced. Recomputing
   the chain and comparing against those anchors reports the first altered
   record by its 1-based index even when an attacker recomputes every later
   chain hash and CRC — the captured anchor cannot be recomputed away.
2. **Signed checkpoints across a reopen.** After restart the in-memory
   anchors are gone, so trust rests on checkpoints whose ed25519 signature
   was verified during open. An attacker can rewrite records, CRCs and chain
   hashes, but cannot forge a checkpoint; any root or head mismatch returns
   `CheckpointMismatchError` carrying the checkpoint's size.

Record-level localization after a reopen is therefore only as precise as
the most recent checkpoint, which is the strongest guarantee a fixed
checkpoint format (root + head + signature) can provide.

## Checkpoint placement: same file vs. separate file — chosen: same file

Checkpoints are frames in the log file itself.

* **Why.** A torn write can interleave record and checkpoint frames, but
  placing them in one file gives a single total write order and a single
  fsync boundary: a checkpoint can never durably exist without the records
  it anchors preceding it in the same byte stream, and the recovery rules
  above reason about one offset space. There is one file to provision,
  rotate and copy.
* **What is given up, and the undetected-rollback boundary.** Because the
  anchor lives in the same file, an attacker who controls the file can
  delete the tail *together with every checkpoint that covered the deleted
  records*. Rewriting the records after the last surviving checkpoint is
  then indistinguishable from legitimate new appends: no remaining anchor
  covers them. This is the fundamental, documented limit of single-file
  anchoring.
* **The alternative and its cost.** A separate, externally anchored
  checkpoint file (or a witnessed signature) makes rollback detectable even
  when the log tail is deleted, because the anchor outlives the records. The
  cost is two files that can disagree: the checkpoint may reference a size
  the log does not (yet) have, or vice versa, requiring reconciliation, two
  fsync domains, and handling for a missing or stale anchor. Deployments
  that need rollback detection beyond the last in-file checkpoint should
  export `Checkpoint()` signatures to an external witness; the package keeps
  the signed text self-contained for exactly that purpose.

## Write atomicity and the failure state

`Append` serializes one frame as four writes (type, length, content, CRC)
followed by a sync. Every write is preceded by an explicit `Seek` to the
frame's absolute starting offset, so the code never depends on the file
handle's current position — in particular a reopened `*os.File`, whose
offset starts at zero, appends rather than overwriting the header. If any
write or the sync fails, the file is truncated back to the frame's starting
offset and synced again, so the sequence number is never consumed and no
partial frame remains. If that rollback truncate itself fails, the log
enters a permanent read-only failure state: all further appends return
`ErrFailed`, while reads and proofs keep working. The injected `FS`
interface lets tests force a mid-frame I/O error and a failing truncate, and
counts sync calls (one per durable frame).

### Deferred checkpoints never trail later records

A checkpoint frame is only valid when the number of records preceding it
equals its signed size (enforced during replay). Therefore a checkpoint
deferred by a signer failure is retried at the *start* of the next append,
before the new record frame is written. If the signer is still unavailable
the stale deferred anchor is dropped once its size no longer equals the
record count, and a fresh checkpoint anchors the next multiple of four.
This guarantees that no checkpoint frame can ever land after records newer
than the ones it covers, which would otherwise make the file unopenable.

A frame header whose declared length runs past end of file is classified as
a torn tail (truncated on open); only a frame that fully fits yet exceeds
the 1 MiB limit is hard corruption.

Error messages may carry the sequence number, checkpoint size and log ID,
but never record contents.

## Concurrency

A single mutex serializes mutating operations.

* Concurrent appends acquire sequence numbers under the lock, so records
  land in sequence-number order with no gaps and every returned number is
  durable before `Append` returns.
* `Close` racing an `Append` has exactly two outcomes: the append completes
  first and survives a reopen, or it receives `ErrClosed` with the file
  byte-for-byte unchanged.
* `Root`, `Head` and `SnapshotAt` take the same lock and therefore always
  report one completed-append state: the size, root and chain head in a
  snapshot correspond to each other.

## Limits

Record content is opaque bytes, may be empty, and is capped at 1 MiB; an
oversized append returns `ErrTooLarge` without consuming a sequence number.
