package auditlog

import (
	"testing"
)

// TestVerifiersNoPanicOnGarbage feeds random and adversarial inputs to the
// standalone verifiers and requires an error return, never a panic.
func TestVerifiersNoPanicOnGarbage(t *testing.T) {
	var root [32]byte
	root[0] = 1
	sizes := []uint64{0, 1, 2, 3, 4, 7, 8, 100, 1 << 20}
	proofLens := []int{0, 1, 2, 3, 5, 10, 40}

	for _, size := range sizes {
		for _, idx := range []uint64{0, 1, 2, size, size + 1} {
			for _, pl := range proofLens {
				proof := make([][32]byte, pl)
				for i := range proof {
					proof[i][0] = byte(i)
				}
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("VerifyInclusion panicked size=%d idx=%d len=%d: %v", size, idx, pl, r)
						}
					}()
					_ = VerifyInclusion(size, idx, root, root, proof)
				}()
			}
		}
	}

	for _, m := range sizes {
		for _, n := range append(sizes, m) {
			for _, pl := range proofLens {
				proof := make([][32]byte, pl)
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("VerifyConsistency panicked m=%d n=%d len=%d: %v", m, n, pl, r)
						}
					}()
					_ = VerifyConsistency(m, n, root, root, proof)
				}()
			}
		}
	}
}

// TestVerifyConsistencyWrongHashRejected ensures a proof with the right
// length but a corrupted hash is rejected across the whole size range.
func TestVerifyConsistencyWrongHashRejected(t *testing.T) {
	leaves := sampleLeaves(50)
	for n := 2; n <= 50; n++ {
		newRoot := mth(leaves[:n])
		for m := 1; m < n; m++ {
			nodes := buildConsistencyProof(leaves, m, n)
			proof := make([][32]byte, len(nodes))
			for i, nd := range nodes {
				proof[i] = nd.hash
			}
			oldRoot := mth(leaves[:m])
			if err := VerifyConsistency(uint64(m), uint64(n), oldRoot, newRoot, proof); err != nil {
				t.Fatalf("valid proof %d->%d rejected: %v", m, n, err)
			}
			// Corrupt every hash position one at a time.
			for i := range proof {
				bad := append([][32]byte(nil), proof...)
				bad[i][0] ^= 0xff
				if err := VerifyConsistency(uint64(m), uint64(n), oldRoot, newRoot, bad); err == nil {
					t.Fatalf("corrupted proof hash %d accepted for %d->%d", i, m, n)
				}
			}
			// A wrong old root must be rejected even with a structurally valid proof.
			wrongOld := oldRoot
			wrongOld[0] ^= 0xff
			if err := VerifyConsistency(uint64(m), uint64(n), wrongOld, newRoot, proof); err == nil {
				t.Fatalf("wrong old root accepted %d->%d", m, n)
			}
		}
	}
}
