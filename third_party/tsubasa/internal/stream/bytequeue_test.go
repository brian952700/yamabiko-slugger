// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"bytes"
	mrand "math/rand"
	"testing"
)

// The queue against a plain slice, under random pushes, reads at offsets,
// discards and reads, across chunk boundaries.
func TestByteQueueAgainstASlice(t *testing.T) {
	rng := mrand.New(mrand.NewSource(3))
	var q byteQueue
	var ref []byte
	next := byte(0)
	for step := 0; step < 20000; step++ {
		switch rng.Intn(4) {
		case 0:
			p := make([]byte, rng.Intn(3*queueChunk/2))
			for i := range p {
				p[i] = next
				next++
			}
			q.push(p)
			ref = append(ref, p...)
		case 1:
			if len(ref) == 0 {
				continue
			}
			off := rng.Intn(len(ref))
			n := rng.Intn(len(ref) - off + 1)
			got := q.appendAt([]byte("x"), off, n)
			if !bytes.Equal(got[1:], ref[off:off+n]) || got[0] != 'x' {
				t.Fatalf("step %d: appendAt(%d, %d) differs", step, off, n)
			}
		case 2:
			n := rng.Intn(len(ref) + 2)
			q.discard(n)
			ref = ref[min(n, len(ref)):]
		case 3:
			p := make([]byte, rng.Intn(queueChunk*2))
			m := q.read(p)
			want := min(len(p), len(ref))
			if m != want || !bytes.Equal(p[:m], ref[:m]) {
				t.Fatalf("step %d: read %d, want %d", step, m, want)
			}
			ref = ref[m:]
		}
		if q.len() != len(ref) {
			t.Fatalf("step %d: len %d, want %d", step, q.len(), len(ref))
		}
	}
}
