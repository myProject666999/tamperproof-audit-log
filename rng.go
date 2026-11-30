package auditlog

import "crypto/rand"

// readRandom fills b with cryptographic randomness, returning the number of
// bytes written. Log identifiers only need to be unique.
func readRandom(b []byte) (int, error) {
	return rand.Read(b)
}
