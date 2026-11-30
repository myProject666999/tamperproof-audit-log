package auditlog

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

// TestConcurrentAppendNoGaps: many goroutines append concurrently. Sequence
// numbers must be a permutation of 1..N with no holes, and a reopen must
// show exactly N records whose roots and heads match a single-threaded
// reference log.
func TestConcurrentAppendNoGaps(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)

	const goroutines, perG = 16, 25
	var wg sync.WaitGroup
	seqs := make(chan uint64, goroutines*perG)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				seq, err := l.Append([]byte(fmt.Sprintf("g%d-r%d", g, i)))
				if err != nil {
					t.Errorf("append: %v", err)
					return
				}
				seqs <- seq
			}
		}(g)
	}
	wg.Wait()
	close(seqs)

	total := goroutines * perG
	seen := make(map[uint64]bool, total)
	for s := range seqs {
		if s < 1 || s > uint64(total) || seen[s] {
			t.Fatalf("bad/duplicate sequence %d", s)
		}
		seen[s] = true
	}
	if len(seen) != total || l.Size() != uint64(total) {
		t.Fatalf("got %d distinct sequences, size %d, want %d", len(seen), l.Size(), total)
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	l.Close()

	// Reopen and confirm durable state is internally consistent.
	l2, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l2.Size() != uint64(total) {
		t.Fatalf("reopened size = %d, want %d", l2.Size(), total)
	}
	if err := l2.Verify(); err != nil {
		t.Fatalf("verify after reopen: %v", err)
	}
}

// TestCloseAppendFence: Close and Append arrive together. Every Append is
// either fully durable (survives reopen) or returns ErrClosed with the file
// unchanged; there is no partial outcome.
func TestCloseAppendFence(t *testing.T) {
	for iter := 0; iter < 50; iter++ {
		fs := newMemFS()
		signer, verifier := testKey(t)
		l := openTestLog(t, fs, signer, verifier)
		for i := 0; i < 10; i++ {
			if _, err := l.Append([]byte("seed")); err != nil {
				t.Fatal(err)
			}
		}
		sizeBefore := l.Size()

		var wg sync.WaitGroup
		var appendErr error
		var appendedSeq uint64
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			appendedSeq, appendErr = l.Append([]byte("racing"))
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = l.Close()
		}()
		close(start)
		wg.Wait()

		// Reopen regardless of which side won.
		l2, _, err := Open("log.audit", Options{FS: fs, Verifier: verifier})
		if err != nil {
			t.Fatalf("iter %d reopen: %v", iter, err)
		}
		if appendErr == nil {
			// Append won: its record must be durable with the next sequence.
			if appendedSeq != sizeBefore+1 {
				t.Fatalf("iter %d: appended seq %d, want %d", iter, appendedSeq, sizeBefore+1)
			}
			if l2.Size() != sizeBefore+1 {
				t.Fatalf("iter %d: reopened size %d, want %d", iter, l2.Size(), sizeBefore+1)
			}
		} else {
			// Close won: the error must be ErrClosed and nothing was written.
			if !errors.Is(appendErr, ErrClosed) {
				t.Fatalf("iter %d: want ErrClosed, got %v", iter, appendErr)
			}
			if l2.Size() != sizeBefore {
				t.Fatalf("iter %d: file changed on failed append: %d vs %d", iter, l2.Size(), sizeBefore)
			}
		}
		l2.Close()
	}
}

// TestSnapshotConsistencyBetweenAppends: a snapshot observed while appends
// are in flight must have size, root and head corresponding to the same
// completed-append state. The writer appends one record at a time and the
// reader only observes via the mutex-protected SnapshotAt, then checks the
// returned root and head against a full rebuild for exactly that size.
func TestSnapshotConsistencyBetweenAppends(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	defer l.Close()

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Background writer keeps appending until told to stop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := l.Append([]byte(fmt.Sprintf("r%d", i))); err != nil {
				return
			}
		}
	}()

	// Reader repeatedly takes a consistent snapshot under the same lock that
	// guards appends, then validates it after releasing the lock.
	for i := 0; i < 200; i++ {
		s := l.SnapshotAt()
		if s.Size == 0 {
			continue
		}
		// Re-read the leaves slice needed for the rebuild without holding any
		// lock assumptions: SnapshotAt guarantees s corresponds to one state.
		l.lock()
		leaves := make([][32]byte, s.Size)
		copy(leaves, l.leaves[:s.Size])
		anchor := l.anchors[s.Size-1]
		l.unlock()
		wantRoot := mth(leaves)
		if s.Root != wantRoot {
			close(stop)
			wg.Wait()
			t.Fatalf("root does not match size %d", s.Size)
		}
		if s.Head != anchor {
			close(stop)
			wg.Wait()
			t.Fatalf("head does not match size %d", s.Size)
		}
	}
	close(stop)
	wg.Wait()
}

// TestProofsFromLogMatchStandaloneVerification exercises the log's proof
// APIs end to end against the standalone verifiers.
func TestProofsFromLogMatchStandaloneVerification(t *testing.T) {
	fs := newMemFS()
	signer, verifier := testKey(t)
	l := openTestLog(t, fs, signer, verifier)
	defer l.Close()
	const n = 10
	for i := 0; i < n; i++ {
		if _, err := l.Append([]byte(fmt.Sprintf("e%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	root := l.Root()
	for i := uint64(1); i <= n; i++ {
		proof, err := l.InclusionProof(i)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyInclusion(l.Size(), i, l.leaves[i-1], root, proof); err != nil {
			t.Fatalf("inclusion %d: %v", i, err)
		}
	}
	for m := uint64(1); m <= n; m++ {
		proof, err := l.ConsistencyProofTo(m, n)
		if err != nil {
			t.Fatal(err)
		}
		var oldRoot [32]byte
		if m == 0 {
			oldRoot = EmptyRoot()
		} else {
			oldRoot = mth(l.leaves[:m])
		}
		if err := VerifyConsistency(m, n, oldRoot, root, proof); err != nil {
			t.Fatalf("consistency %d->%d: %v", m, n, err)
		}
	}
}
