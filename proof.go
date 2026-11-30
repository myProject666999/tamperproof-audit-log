package auditlog

// This file implements RFC 6962 inclusion and consistency proofs.
//
// Both verifiers are standalone: given only roots, sizes and the proof
// itself, with no log instance and no record contents.
//
// Consistency proof sizes mandated by the specification:
//
//	3 -> 7 : 4 hashes
//	4 -> 7 : 1 hash
//	5 -> 7 : 4 hashes
//	7 -> 7 : 0 hashes

// taggedHash is a perfect-subtree hash covering leaves [start, end).
type taggedHash struct {
	hash       [32]byte
	start, end int
}

// largestPow2LT returns the largest power of two strictly smaller than n
// (n must be >= 2). This is the RFC 6962 tree split point.
func largestPow2LT(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func isPow2(n int) bool {
	return n > 0 && n&(n-1) == 0
}

// subtreeMTH returns MTH over leaves[lo:hi].
func subtreeMTH(leaves [][32]byte, lo, hi int) [32]byte {
	return mth(leaves[lo:hi])
}

// inclusionNodes returns the tagged sibling nodes on the path from leaf idx
// to the root of the tree spanning [off, off+n), bottom-up.
func inclusionNodes(leaves [][32]byte, idx, n, off int) []taggedHash {
	if n == 1 {
		return nil
	}
	k := largestPow2LT(n)
	if idx < k {
		path := inclusionNodes(leaves, idx, k, off)
		return append(path, taggedHash{subtreeMTH(leaves, off+k, off+n), off + k, off + n})
	}
	path := inclusionNodes(leaves, idx-k, n-k, off+k)
	return append(path, taggedHash{subtreeMTH(leaves, off, off+k), off, off + k})
}

// buildInclusionProof returns the inclusion proof for 0-based leaf idx in a
// tree of n leaves.
func buildInclusionProof(leaves [][32]byte, idx, n int) [][32]byte {
	nodes := inclusionNodes(leaves, idx, n, 0)
	out := make([][32]byte, len(nodes))
	for i, nd := range nodes {
		out[i] = nd.hash
	}
	return out
}

// subproof is the RFC 6962 SUBPROOF recursion. It returns the hashes proving
// that the first m leaves of the n-leaf tree rooted at [off, off+n) are a
// prefix of it. b marks whether the recursion has entered the right half of
// a parent node (mirroring the RFC's b flag).
func subproof(leaves [][32]byte, m, n, off int, b bool) []taggedHash {
	if m == n {
		if b {
			return nil
		}
		return []taggedHash{{hash: subtreeMTH(leaves, off, off+n), start: off, end: off + n}}
	}
	k := largestPow2LT(n)
	if m <= k {
		out := subproof(leaves, m, k, off, false)
		return append(out, taggedHash{hash: subtreeMTH(leaves, off+k, off+n), start: off + k, end: off + n})
	}
	out := subproof(leaves, m-k, n-k, off+k, true)
	return append(out, taggedHash{hash: subtreeMTH(leaves, off, off+k), start: off, end: off + k})
}

// buildConsistencyProof returns the tagged proof nodes for 0 < m <= n, in
// emission order. m == n yields an empty proof.
//
// When m is a power of two the first SUBPROOF hash is the whole old tree
// root MTH(D[0:m]); the verifier already holds it as oldRoot, so RFC 6962
// omits that first hash.
func buildConsistencyProof(leaves [][32]byte, m, n int) []taggedHash {
	if m == n {
		return nil
	}
	out := subproof(leaves, m, n, 0, false)
	if isPow2(m) {
		out = out[1:]
	}
	return out
}

// consistencyIntervals mirrors the SUBPROOF recursion using only sizes, so a
// verifier can bind every supplied hash to its leaf interval without the
// leaves themselves. The power-of-two old-root node is omitted exactly as in
// buildConsistencyProof.
func consistencyIntervals(m, n, off int, b bool) []taggedHash {
	if m == n {
		if b {
			return nil
		}
		return []taggedHash{{start: off, end: off + n}}
	}
	k := largestPow2LT(n)
	if m <= k {
		out := consistencyIntervals(m, k, off, false)
		return append(out, taggedHash{start: off + k, end: off + n})
	}
	out := consistencyIntervals(m-k, n-k, off+k, true)
	return append(out, taggedHash{start: off, end: off + k})
}

// consistencySlots returns the verifier-facing intervals for a proof from
// old size m to new size n, with the implicit old-root node dropped for a
// power-of-two m.
func consistencySlots(m, n int) []taggedHash {
	if m == n {
		return nil
	}
	out := consistencyIntervals(m, n, 0, false)
	if isPow2(m) {
		out = out[1:]
	}
	return out
}

// VerifyInclusion checks that leafHash is the record at index (1-based) in a
// tree of the given size whose Merkle Tree Hash is root. It needs no access
// to the log or to any record contents.
//
// It follows the RFC 6962 section 2.1.1 bit-walker: fn is the 0-based leaf
// index (index-1), sn is size-1. For an imperfect tree the path of a
// right-edge leaf is shorter than floor(log2(size)); such a proof still ends
// exactly at the root, so acceptance is decided by the final root comparison
// rather than by a fixed proof length. A proof longer than the path is
// rejected inside the loop once sn reaches zero.
func VerifyInclusion(size, index uint64, leafHash, root [32]byte, proof [][32]byte) error {
	if size == 0 || index < 1 || index > size {
		return ErrInvalidProof
	}
	fn := index - 1
	sn := size - 1
	r := leafHash
	for _, p := range proof {
		if sn == 0 {
			return ErrInvalidProof // proof longer than the leaf's path
		}
		// fn == sn only holds on the first iteration; afterwards parity
		// alone decides left/right placement.
		if fn == sn || fn&1 == 1 {
			r = nodeHash(p, r)
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if r != root {
		return ErrInvalidProof
	}
	return nil
}

// VerifyConsistency checks that proof proves newRoot is an extension of
// oldRoot from oldSize to newSize. Both sizes count records; 0 < oldSize <=
// newSize. It needs no access to the log or to any record contents.
//
// The verifier reconstructs the full SUBPROOF interval list from the two
// sizes alone. For a power-of-two old size that list starts with the whole
// old-tree interval [0,m), whose hash the verifier already holds as oldRoot;
// every subsequent interval must match the next supplied proof hash. The
// recursion then folds old and new accumulators exactly as MTH does.
func VerifyConsistency(oldSize, newSize uint64, oldRoot, newRoot [32]byte, proof [][32]byte) error {
	m, n := int(oldSize), int(newSize)
	if m < 1 || n < m {
		return ErrInvalidProof
	}
	if m == n {
		if len(proof) != 0 || oldRoot != newRoot {
			return ErrInvalidProof
		}
		return nil
	}
	full := consistencyIntervals(m, n, 0, false)
	// For a power-of-two m the first full node is the implicit whole-old-tree
	// root; the proof carries every other node.
	implicit := 0
	if isPow2(m) {
		implicit = 1
	}
	if len(full)-implicit != len(proof) {
		return ErrInvalidProof
	}
	v := &consistencyVerifier{full: full, proof: proof}
	oldAcc, newAcc, err := v.verifySubproof(m, n, 0, false, oldRoot)
	if err != nil {
		return err
	}
	if v.fullIdx != len(full) || v.proofIdx != len(proof) {
		return ErrInvalidProof
	}
	if oldAcc != oldRoot || newAcc != newRoot {
		return ErrInvalidProof
	}
	return nil
}

// consistencyVerifier holds the shared cursors while replaying one SUBPROOF
// recursion. fullIdx walks every expected interval (including the implicit
// whole-old-tree node when m is a power of two); proofIdx walks only the
// hashes actually present in the supplied proof.
type consistencyVerifier struct {
	full     []taggedHash
	proof    [][32]byte
	fullIdx  int
	proofIdx int
}

// take returns the hash for the next SUBPROOF node at [start,end). When that
// node is the implicit whole-old-tree root (first interval, power-of-two m)
// its value is the trusted seed and no proof hash is consumed.
func (v *consistencyVerifier) take(start, end int, seed [32]byte) ([32]byte, error) {
	if v.fullIdx >= len(v.full) {
		return [32]byte{}, ErrInvalidProof
	}
	slot := v.full[v.fullIdx]
	if slot.start != start || slot.end != end {
		return [32]byte{}, ErrInvalidProof
	}
	v.fullIdx++
	// With one more full interval than proof hash, the first consumed node is
	// the implicit whole-old-tree root and takes the trusted seed value.
	if len(v.full) == len(v.proof)+1 && v.fullIdx == 1 {
		return seed, nil
	}
	if v.proofIdx >= len(v.proof) {
		return [32]byte{}, ErrInvalidProof
	}
	h := v.proof[v.proofIdx]
	v.proofIdx++
	return h, nil
}

// verifySubproof is the verifier-side twin of subproof. It consumes exactly
// the hashes one SUBPROOF call emits and folds them into:
//
//   - oldAcc: the Merkle hash over the old leaves inside this subtree,
//     ultimately oldRoot over [0,m);
//   - newAcc: the Merkle hash over all leaves inside this subtree,
//     ultimately newRoot over [0,n).
//
// seed is the trusted oldRoot, substituted for the implicit whole-old-tree
// node when m is a power of two.
func (v *consistencyVerifier) verifySubproof(m, n, off int, b bool, seed [32]byte) (oldAcc, newAcc [32]byte, err error) {
	if m == n {
		if b {
			// Unreachable for m < n (see subproof); reject defensively.
			return [32]byte{}, [32]byte{}, ErrInvalidProof
		}
		h, err := v.take(off, off+n, seed)
		if err != nil {
			return [32]byte{}, [32]byte{}, err
		}
		return h, h, nil
	}
	k := largestPow2LT(n)
	if m <= k {
		// The old prefix lies entirely in the left subtree.
		lo, ln, err := v.verifySubproof(m, k, off, false, seed)
		if err != nil {
			return [32]byte{}, [32]byte{}, err
		}
		right, err := v.take(off+k, off+n, seed)
		if err != nil {
			return [32]byte{}, [32]byte{}, err
		}
		// The old tree does not reach the right subtree, so its accumulator
		// stays the left one; the new tree adds the right subtree on top.
		return lo, nodeHash(ln, right), nil
	}
	// The old prefix crosses the split into the right subtree.
	ro, rn, err := v.verifySubproof(m-k, n-k, off+k, true, seed)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	left, err := v.take(off, off+k, seed)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	return nodeHash(left, ro), nodeHash(left, rn), nil
}
