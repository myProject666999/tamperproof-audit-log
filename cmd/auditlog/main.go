// Command auditlog verifies a tamperproof audit log file and prints the
// location of the first problem it finds.
//
// Usage:
//
//	auditlog -file path/to/log.audit -pub key.hex [-repair]
//
// The public key is the ed25519 verification key encoded as 64 hex bytes
// (32 bytes). With no key, checkpoint signatures are parsed structurally but
// not cryptographically checked. Exit status is zero on a clean log and
// non-zero on any verification or recovery error.
package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"

	"tamperproof-audit-log"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "auditlog:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("auditlog", flag.ContinueOnError)
	file := fs.String("file", "", "path to the audit log file (required)")
	pubHex := fs.String("pub", "", "ed25519 public key as 64 hex chars (optional)")
	repair := fs.Bool("repair", false, "repair a truncation before the last checkpoint")
	diag := fs.Bool("diag", false, "print recovery diagnostics to stderr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("-file is required")
	}

	opts := auditlog.Options{Repair: *repair}
	if *diag {
		opts.Diagnostics = os.Stderr
	}
	if *pubHex != "" {
		raw, err := hex.DecodeString(*pubHex)
		if err != nil {
			return fmt.Errorf("decode public key: %w", err)
		}
		if len(raw) != 32 {
			return fmt.Errorf("public key must be 32 bytes, got %d", len(raw))
		}
		opts.Verifier = auditlog.Ed25519Verifier{Pub: raw}
	}

	l, info, err := auditlog.Open(*file, opts)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer l.Close()

	if info.DroppedBytes > 0 {
		fmt.Printf("recovery: discarded %d incomplete trailing byte(s)\n", info.DroppedBytes)
	}
	if info.Repaired {
		fmt.Printf("recovery: repaired truncation, log now has %d records\n", l.Size())
	}

	fmt.Printf("log id: %x\n", l.ID())
	fmt.Printf("records: %d\n", l.Size())
	if cp := l.LastCheckpoint(); cp != nil {
		fmt.Printf("last checkpoint: size=%d root=%x head=%x\n", cp.Size, cp.Root[:8], cp.Head[:8])
	}
	fmt.Printf("root: %x\n", l.Root())
	fmt.Printf("head: %x\n", l.Head())

	if err := l.Verify(); err != nil {
		return describeVerifyError(err)
	}
	fmt.Println("verify: OK")
	return nil
}

// describeVerifyError renders the first-problem location in the form the
// specification asks for.
func describeVerifyError(err error) error {
	var cm *auditlog.ChainMismatchError
	if errors.As(err, &cm) {
		return fmt.Errorf("verify: first problem at record %d (chain hash mismatch)", cm.Index)
	}
	var cp *auditlog.CheckpointMismatchError
	if errors.As(err, &cp) {
		return fmt.Errorf("verify: first problem at checkpoint size %d (anchor mismatch)", cp.Size)
	}
	return fmt.Errorf("verify: %w", err)
}
