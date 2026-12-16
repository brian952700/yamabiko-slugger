// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"io"
	"testing"
	"time"
)

// BenchmarkBulk moves b.N MiB through a pair over a fast path: the stream
// layer's own CPU cost per byte.
func BenchmarkBulk(b *testing.B) {
	cl, sv, _, _ := pair(b, pathSpec{rate: 400e6 / 8, delay: 2 * time.Millisecond, queueLimit: 10 * time.Millisecond}, nil)
	defer cl.Close()
	defer sv.Close()
	s, _ := cl.Open("x:1")
	chunk := make([]byte, 1<<20)
	go func() {
		for i := 0; i < b.N; i++ {
			_, _ = s.Write(chunk)
		}
		_ = s.CloseWrite()
	}()
	ss, err := sv.Accept(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(1 << 20)
	b.ResetTimer()
	n, err := io.Copy(io.Discard, ss)
	if err != nil || n != int64(b.N)<<20 {
		b.Fatalf("%d bytes, %v", n, err)
	}
}
