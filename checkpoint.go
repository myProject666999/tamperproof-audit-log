package auditlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
)

// checkpointTextPrefix is the first line of every checkpoint.
const checkpointTextPrefix = "audit-checkpoint-v1"

// ed25519SigSize is the fixed signature length appended to a checkpoint.
const ed25519SigSize = ed25519.SignatureSize // 64

// Signer signs checkpoint text. The signer is injected by the caller so the
// log package never owns or persists private key material.
type Signer interface {
	// SignCheckpoint signs exactly the rendered four-line checkpoint text,
	// including trailing newlines.
	SignCheckpoint(text []byte) (signature []byte, err error)
}

// Verifier verifies checkpoint signatures against the caller-supplied key.
type Verifier interface {
	VerifyCheckpoint(text, signature []byte) error
}

// Ed25519Signer is the standard Signer implementation.
type Ed25519Signer struct {
	Priv ed25519.PrivateKey
}

// SignCheckpoint implements Signer.
func (s Ed25519Signer) SignCheckpoint(text []byte) ([]byte, error) {
	if len(s.Priv) != ed25519.PrivateKeySize {
		return nil, errors.New("auditlog: invalid ed25519 private key")
	}
	return ed25519.Sign(s.Priv, text), nil
}

// Ed25519Verifier is the standard Verifier implementation.
type Ed25519Verifier struct {
	Pub ed25519.PublicKey
}

// VerifyCheckpoint implements Verifier.
func (v Ed25519Verifier) VerifyCheckpoint(text, signature []byte) error {
	if len(v.Pub) != ed25519.PublicKeySize {
		return errors.New("auditlog: invalid ed25519 public key")
	}
	if !ed25519.Verify(v.Pub, text, signature) {
		return errors.New("auditlog: checkpoint signature verification failed")
	}
	return nil
}

// Checkpoint is a parsed, verified checkpoint anchor.
type Checkpoint struct {
	// Size is the number of records covered by this checkpoint.
	Size uint64
	// Root is the Merkle Tree Hash over records 1..Size.
	Root [32]byte
	// Head is the chain hash h(Size).
	Head [32]byte
	// Text is the exact signed text (four lines, each newline-terminated).
	Text []byte
	// Signature is the ed25519 signature over Text.
	Signature []byte
}

// renderCheckpoint builds the signed text portion of a checkpoint frame:
//
//	audit-checkpoint-v1\n
//	<size decimal>\n
//	<root hex>\n
//	<head hex>\n
//
// Every line including the last is newline-terminated.
func renderCheckpoint(size uint64, root, head [32]byte) []byte {
	var b bytes.Buffer
	b.WriteString(checkpointTextPrefix)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatUint(size, 10))
	b.WriteByte('\n')
	var hexBuf [64]byte
	hex.Encode(hexBuf[:], root[:])
	b.Write(hexBuf[:])
	b.WriteByte('\n')
	hex.Encode(hexBuf[:], head[:])
	b.Write(hexBuf[:])
	b.WriteByte('\n')
	return b.Bytes()
}

// buildCheckpoint renders text, asks signer for the signature and returns the
// full checkpoint frame content (text || signature).
func buildCheckpoint(signer Signer, size uint64, root, head [32]byte) (content []byte, text []byte, sig []byte, err error) {
	text = renderCheckpoint(size, root, head)
	sig, err = signer.SignCheckpoint(text)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(sig) != ed25519SigSize {
		return nil, nil, nil, fmt.Errorf("auditlog: signer returned %d-byte signature, want %d", len(sig), ed25519SigSize)
	}
	content = make([]byte, 0, len(text)+ed25519SigSize)
	content = append(content, text...)
	content = append(content, sig...)
	return content, text, sig, nil
}

// parseCheckpoint parses and cryptographically verifies a checkpoint frame's
// content. verifier may be nil, in which case the signature is not checked
// (used only in contexts where the caller explicitly opted out).
func parseCheckpoint(content []byte, verifier Verifier) (*Checkpoint, error) {
	if len(content) < ed25519SigSize {
		return nil, fmt.Errorf("%w: checkpoint frame shorter than signature", ErrCorrupt)
	}
	split := len(content) - ed25519SigSize
	text := content[:split]
	sig := content[split:]

	lines := bytes.Split(text, []byte("\n"))
	// Four newline-terminated lines split to five pieces, the last empty.
	if len(lines) != 5 || len(lines[4]) != 0 {
		return nil, fmt.Errorf("%w: checkpoint text is not four newline-terminated lines", ErrCorrupt)
	}
	if string(lines[0]) != checkpointTextPrefix {
		return nil, fmt.Errorf("%w: unexpected checkpoint prefix", ErrCorrupt)
	}
	size, err := strconv.ParseUint(string(lines[1]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: checkpoint size is not a number: %v", ErrCorrupt, err)
	}
	if size == 0 {
		return nil, fmt.Errorf("%w: checkpoint size must be positive", ErrCorrupt)
	}
	root, err := parseHexLine(lines[2], "root")
	if err != nil {
		return nil, err
	}
	head, err := parseHexLine(lines[3], "head")
	if err != nil {
		return nil, err
	}
	if verifier != nil {
		if err := verifier.VerifyCheckpoint(text, sig); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
	}
	return &Checkpoint{
		Size:      size,
		Root:      root,
		Head:      head,
		Text:      append([]byte(nil), text...),
		Signature: append([]byte(nil), sig...),
	}, nil
}

func parseHexLine(line []byte, field string) ([32]byte, error) {
	var out [32]byte
	if len(line) != 64 {
		return out, fmt.Errorf("%w: checkpoint %s is not 64 hex chars", ErrCorrupt, field)
	}
	dst := make([]byte, 32)
	n, err := hex.Decode(dst, line)
	if err != nil || n != 32 {
		return out, fmt.Errorf("%w: checkpoint %s is not valid hex: %v", ErrCorrupt, field, err)
	}
	copy(out[:], dst)
	return out, nil
}
