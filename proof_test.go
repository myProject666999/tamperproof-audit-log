package auditlog

import (
	"testing"
)

func sampleLeaves(n int) [][32]byte {
	leaves := make([][32]byte, n)
	for i := 0; i < n; i++ {
		leaves[i] = leafHash([]byte("event-" + string(rune('1'+i))))
	}
	return leaves
}

func TestSpecInclusionProofLengths(t *testing.T) {
	leaves := sampleLeaves(7)
	cases := []struct {
		size, index, want int
	}{
		{7, 1, 3},
		{7, 5, 3},
		{3, 3, 1},
	}
	for _, c := range cases {
		proof := buildInclusionProof(leaves[:c.size], c.index-1, c.size)
		if len(proof) != c.want {
			t.Errorf("inclusion size=%d index=%d: got %d hashes, want %d",
				c.size, c.index, len(proof), c.want)
		}
		root := mth(leaves[:c.size])
		if err := VerifyInclusion(uint64(c.size), uint64(c.index), leaves[c.index-1], root, proof); err != nil {
			t.Errorf("VerifyInclusion size=%d index=%d: %v", c.size, c.index, err)
		}
	}
}

func TestSpecConsistencyProofLengths(t *testing.T) {
	leaves := sampleLeaves(7)
	cases := []struct {
		oldSize, newSize, want int
	}{
		{3, 7, 4},
		{4, 7, 1},
		{5, 7, 4},
		{7, 7, 0},
	}
	for _, c := range cases {
		nodes := buildConsistencyProof(leaves, c.oldSize, c.newSize)
		if len(nodes) != c.want {
			t.Errorf("consistency %d->%d: got %d hashes, want %d",
				c.oldSize, c.newSize, len(nodes), c.want)
		}
		proof := make([][32]byte, len(nodes))
		for i, nd := range nodes {
			proof[i] = nd.hash
		}
		oldRoot := mth(leaves[:c.oldSize])
		newRoot := mth(leaves[:c.newSize])
		if err := VerifyConsistency(uint64(c.oldSize), uint64(c.newSize), oldRoot, newRoot, proof); err != nil {
			t.Errorf("VerifyConsistency %d->%d: %v", c.oldSize, c.newSize, err)
		}
	}
}

func TestProofsExhaustive(t *testing.T) {
	const max = 200
	leaves := sampleLeaves(max)
	for n := 1; n <= max; n++ {
		rootN := mth(leaves[:n])
		// Every inclusion proof verifies standalone.
		for i := 1; i <= n; i++ {
			proof := buildInclusionProof(leaves[:n], i-1, n)
			if err := VerifyInclusion(uint64(n), uint64(i), leaves[i-1], rootN, proof); err != nil {
				t.Fatalf("inclusion n=%d i=%d: %v", n, i, err)
			}
			// A tampered leaf must be rejected.
			bad := leaves[i-1]
			bad[0] ^= 0xff
			if err := VerifyInclusion(uint64(n), uint64(i), bad, rootN, proof); err == nil {
				t.Fatalf("inclusion n=%d i=%d accepted tampered leaf", n, i)
			}
			// A truncated proof must be rejected.
			if len(proof) > 0 {
				if err := VerifyInclusion(uint64(n), uint64(i), leaves[i-1], rootN, proof[:len(proof)-1]); err == nil {
					t.Fatalf("inclusion n=%d i=%d accepted truncated proof", n, i)
				}
			}
		}
		// Every consistency proof verifies standalone.
		for m := 1; m <= n; m++ {
			nodes := buildConsistencyProof(leaves, m, n)
			proof := make([][32]byte, len(nodes))
			for i, nd := range nodes {
				proof[i] = nd.hash
			}
			oldRoot := mth(leaves[:m])
			if err := VerifyConsistency(uint64(m), uint64(n), oldRoot, rootN, proof); err != nil {
				t.Fatalf("consistency m=%d n=%d: %v (proof len %d)", m, n, err, len(proof))
			}
			// Wrong roots must be rejected.
			if m < n && len(proof) > 0 {
				wrongRoot := rootN
				wrongRoot[0] ^= 0xff
				if err := VerifyConsistency(uint64(m), uint64(n), oldRoot, wrongRoot, proof); err == nil {
					t.Fatalf("consistency m=%d n=%d accepted wrong new root", m, n)
				}
				badProof := append([][32]byte(nil), proof...)
				badProof[0][0] ^= 0xff
				if err := VerifyConsistency(uint64(m), uint64(n), oldRoot, rootN, badProof); err == nil {
					t.Fatalf("consistency m=%d n=%d accepted tampered proof", m, n)
				}
			}
		}
	}
}

func TestVerifyProofInputValidation(t *testing.T) {
	var r [32]byte
	if err := VerifyInclusion(0, 1, r, r, nil); err == nil {
		t.Error("size 0 must be rejected")
	}
	if err := VerifyInclusion(5, 6, r, r, nil); err == nil {
		t.Error("index > size must be rejected")
	}
	if err := VerifyConsistency(0, 5, r, r, nil); err == nil {
		t.Error("oldSize 0 must be rejected")
	}
	if err := VerifyConsistency(5, 4, r, r, nil); err == nil {
		t.Error("oldSize > newSize must be rejected")
	}
	if err := VerifyConsistency(3, 3, r, r, [][32]byte{r}); err == nil {
		t.Error("equal sizes with non-empty proof must be rejected")
	}
	if err := VerifyConsistency(3, 3, r, r, nil); err != nil {
		t.Errorf("equal sizes, empty proof, equal roots should pass: %v", err)
	}
	other := r
	other[0] = 1
	if err := VerifyConsistency(3, 3, r, other, nil); err == nil {
		t.Error("equal sizes with different roots must be rejected")
	}
}

func TestProofNodesCanonical(t *testing.T) {
	// Every SUBPROOF node lies inside [0,n), and the verifier derives
	// exactly the same intervals from sizes alone.
	leaves := sampleLeaves(100)
	for n := 1; n <= 100; n++ {
		for m := 1; m <= n; m++ {
			nodes := buildConsistencyProof(leaves, m, n)
			for _, nd := range nodes {
				if nd.start < 0 || nd.end > n || nd.start >= nd.end {
					t.Fatalf("node out of range: m=%d n=%d [%d,%d)", m, n, nd.start, nd.end)
				}
			}
			slots := consistencySlots(m, n)
			if len(slots) != len(nodes) {
				t.Fatalf("slot count mismatch m=%d n=%d", m, n)
			}
			for i, nd := range nodes {
				if nd.start != slots[i].start || nd.end != slots[i].end {
					t.Fatalf("interval mismatch m=%d n=%d at %d: got [%d,%d) want [%d,%d)",
						m, n, i, nd.start, nd.end, slots[i].start, slots[i].end)
				}
			}
		}
	}
}

func TestSubproofIntervalsSpec(t *testing.T) {
	// Spot-check the exact node intervals for the specification's sizes,
	// with the implicit whole-old-tree node dropped for power-of-two m.
	cases := []struct {
		m, n int
		want [][2]int
	}{
		{3, 7, [][2]int{{2, 3}, {3, 4}, {0, 2}, {4, 7}}},
		{4, 7, [][2]int{{4, 7}}},
		{5, 7, [][2]int{{4, 5}, {5, 6}, {6, 7}, {0, 4}}},
		{7, 7, nil},
	}
	for _, c := range cases {
		got := consistencySlots(c.m, c.n)
		if len(got) != len(c.want) {
			t.Fatalf("%d->%d: got %d nodes, want %d", c.m, c.n, len(got), len(c.want))
		}
		for i, w := range c.want {
			if got[i].start != w[0] || got[i].end != w[1] {
				t.Fatalf("%d->%d node %d: got [%d,%d), want [%d,%d)",
					c.m, c.n, i, got[i].start, got[i].end, w[0], w[1])
			}
		}
	}
}
