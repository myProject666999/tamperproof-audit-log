package auditlog

import (
	"crypto/sha256"
	"encoding/binary"
)

// h0 is the genesis chain head: 32 zero bytes.
var h0 [32]byte

// leafHash implements the RFC 6962 leaf hash: SHA-256(0x00 || data).
func leafHash(data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// nodeHash implements the RFC 6962 internal node hash:
// SHA-256(0x01 || left || right).
func nodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// chainStep computes h(i) = SHA-256(h(i-1) || seq(8, big-endian) ||
// contentLen(4, big-endian) || content). seq is the 1-based record number.
func chainStep(prev [32]byte, seq uint64, content []byte) [32]byte {
	h := sha256.New()
	h.Write(prev[:])
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seq)
	h.Write(buf[:])
	var lbuf [4]byte
	binary.BigEndian.PutUint32(lbuf[:], uint32(len(content)))
	h.Write(lbuf[:])
	h.Write(content)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// chainHead rebuilds the full chain head over contents. It is used during
// recovery and by tests. contents[0] is record number 1.
func chainHead(contents [][]byte) [32]byte {
	head := h0
	for i, c := range contents {
		head = chainStep(head, uint64(i+1), c)
	}
	return head
}

// mth is the naive, full-rebuild RFC 6962 Merkle Tree Hash over the given
// leaf hashes. The empty-tree hash is SHA-256(""). It is used by tests and
// as a reference implementation; the live log maintains the root
// incrementally via compactTree.
func mth(leaves [][32]byte) [32]byte {
	n := len(leaves)
	if n == 0 {
		return sha256.Sum256(nil)
	}
	if n == 1 {
		return leaves[0]
	}
	// Split at the largest power of two strictly smaller than n; the
	// trailing leaf is never duplicated.
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return nodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

// compactTree is an incremental RFC 6962 Merkle tree ("compact Merkle tree
// frontier"). entries holds the perfect-subtree roots whose concatenation
// covers exactly size leaves, sorted smallest (lowest level) first; levels[i]
// is the height of entries[i] (0 = leaf). Add is amortized O(1), Root is
// O(log n) by folding the entries from the largest to the smallest.
type compactTree struct {
	entries [][32]byte
	levels  []int
}

// add appends one leaf hash, merging equal-height frontiers exactly as the
// binary representation of the leaf count dictates.
func (t *compactTree) add(h [32]byte) {
	level := 0
	for len(t.levels) > 0 && t.levels[len(t.levels)-1] == level {
		top := t.entries[len(t.entries)-1]
		t.entries = t.entries[:len(t.entries)-1]
		t.levels = t.levels[:len(t.levels)-1]
		// The existing frontier is the left subtree, the new node the right.
		h = nodeHash(top, h)
		level++
	}
	t.entries = append(t.entries, h)
	t.levels = append(t.levels, level)
}

// root folds the frontier entries (smallest last) into the Merkle Tree Hash.
// Folding left-to-right over reversed entries reproduces mth: e.g. size 3
// gives H(H(a,b), c).
func (t *compactTree) root() [32]byte {
	if len(t.entries) == 0 {
		return sha256.Sum256(nil)
	}
	r := t.entries[len(t.entries)-1]
	for i := len(t.entries) - 2; i >= 0; i-- {
		r = nodeHash(t.entries[i], r)
	}
	return r
}
