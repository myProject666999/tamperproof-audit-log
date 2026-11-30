package auditlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func hexPrefix8(t *testing.T, h [32]byte) string {
	t.Helper()
	return hex.EncodeToString(h[:8])
}

func TestSpecMerkleVectors(t *testing.T) {
	contents := make([][]byte, 7)
	leaves := make([][32]byte, 7)
	for i := range contents {
		contents[i] = []byte("event-" + string(rune('1'+i)))
		leaves[i] = leafHash(contents[i])
	}
	want := map[int]string{
		1: "a9e8895f52faac9f",
		2: "6cb734bb736bdc48",
		3: "bac99e6bfdc5a773",
		5: "ac76e00684dedf25",
		7: "9e8996aeed1b2e62",
	}
	for n, prefix := range want {
		got := hexPrefix8(t, mth(leaves[:n]))
		if got != prefix {
			t.Errorf("MTH n=%d = %s, want %s", n, got, prefix)
		}
		// Incremental compact tree must match the full rebuild.
		var ct compactTree
		for i := 0; i < n; i++ {
			ct.add(leaves[i])
		}
		if got := hexPrefix8(t, ct.root()); got != prefix {
			t.Errorf("compact root n=%d = %s, want %s", n, got, prefix)
		}
	}
}

func TestSpecChainVectors(t *testing.T) {
	contents := make([][]byte, 7)
	for i := range contents {
		contents[i] = []byte("event-" + string(rune('1'+i)))
	}
	want := []string{
		"b87e68005bd108db",
		"ae9d25892d5e5aba",
		"65f0503df1a2a802",
		"a82a1986ee3d9305",
		"6c559f075ca57cd2",
		"c34a95d1056911e5",
		"f8cce2a865fb152b",
	}
	head := h0
	for i, c := range contents {
		head = chainStep(head, uint64(i+1), c)
		if got := hexPrefix8(t, head); got != want[i] {
			t.Errorf("h(%d) = %s, want %s", i+1, got, want[i])
		}
	}
}

func TestSpecCheckpointVector(t *testing.T) {
	// Deterministic key from 32 seed bytes of 0x09.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0x09
	}
	priv := ed25519.NewKeyFromSeed(seed)
	signer := Ed25519Signer{Priv: priv}

	contents := make([][]byte, 4)
	var leaves [][32]byte
	head := h0
	for i := range contents {
		contents[i] = []byte("event-" + string(rune('1'+i)))
		head = chainStep(head, uint64(i+1), contents[i])
		leaves = append(leaves, leafHash(contents[i]))
	}
	root := mth(leaves)
	content, text, sig, err := buildCheckpoint(signer, 4, root, head)
	if err != nil {
		t.Fatal(err)
	}
	if got := hexPrefix8(t, root); got != "bea3b67f27e17fae" {
		t.Errorf("checkpoint root = %s, want bea3b67f27e17fae", got)
	}
	if got := hexPrefix8(t, head); got != "a82a1986ee3d9305" {
		t.Errorf("checkpoint head = %s, want a82a1986ee3d9305", got)
	}
	if got := hex.EncodeToString(sig[:8]); got != "925c8a32ddaca340" {
		t.Errorf("signature prefix = %s, want 925c8a32ddaca340", got)
	}
	if !strings.HasSuffix(string(text), "\n") {
		t.Error("checkpoint text must end with newline")
	}
	if len(content) != len(text)+64 {
		t.Errorf("checkpoint content = %d bytes, want text + 64", len(content))
	}
	// Round-trip parse and verify.
	verifier := Ed25519Verifier{Pub: priv.Public().(ed25519.PublicKey)}
	cp, err := parseCheckpoint(content, verifier)
	if err != nil {
		t.Fatalf("parse checkpoint: %v", err)
	}
	if cp.Size != 4 || cp.Root != root || cp.Head != head {
		t.Errorf("parsed checkpoint mismatch: %+v", cp)
	}
}
