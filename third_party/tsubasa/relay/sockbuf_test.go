// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"testing"
)

// A system that refuses a size over its limit still ends with a buffer within
// a quarter of that limit, and one that takes anything gets what was asked.
func TestGrowBufferStepsDownToWhatTheSystemGives(t *testing.T) {
	for _, limit := range []int{
		1864135,  // FreeBSD: kern.ipc.maxsockbuf of 2 MiB, less its overhead
		7456540,  // macOS: 8 MiB, less the same
		16 << 20, // no limit in the way
		100 << 10,
	} {
		var asked []int
		got := growBuffer(func(n int) error {
			asked = append(asked, n)
			if n > limit {
				return errors.New("no buffer space available")
			}
			return nil
		})
		if got > limit || got < limit/4*3 && got != udpSocketBuffer {
			t.Errorf("limit %d: got a buffer of %d, asking %v", limit, got, asked)
		}
		if asked[0] != udpSocketBuffer {
			t.Errorf("limit %d: asked first for %d, not %d", limit, asked[0], udpSocketBuffer)
		}
		if asked[len(asked)-1] != got {
			t.Errorf("limit %d: went on asking after it got %d: %v", limit, got, asked)
		}
	}
	// A system that refuses everything is asked a bounded number of times and
	// left with its default.
	calls := 0
	if got := growBuffer(func(int) error { calls++; return errors.New("no") }); got != 0 || calls == 0 || calls > 32 {
		t.Errorf("refused everything: got %d after %d requests", got, calls)
	}
}
