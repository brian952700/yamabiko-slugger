// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"syscall"
	"testing"
	"time"
)

// quietTB drops the log, which would otherwise be the benchmark's output.
type quietTB struct{ testing.TB }

func (quietTB) Log(...any)          {}
func (quietTB) Logf(string, ...any) {}

// BenchmarkStreamDownload downloads 16 MB a time over a loopback tunnel,
// client and server in this process, and reports the process's CPU time per
// MB: what sending and receiving a stream costs, the system calls included.
func BenchmarkStreamDownload(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, _ := streamPair(ctx, quietTB{b}, true, 0)
	var r0 syscall.Rusage
	_ = getrusage(&r0)
	start := time.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := cli.OpenStream("source.test:9")
		if err != nil {
			b.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		if n, err := io.Copy(io.Discard, c); err != nil || n != 16<<20 {
			b.Fatalf("downloaded %d bytes: %v", n, err)
		}
		c.Close()
	}
	b.StopTimer()
	var r1 syscall.Rusage
	if getrusage(&r1) == nil {
		mb := float64(b.N) * 16
		cpu := rusageCPU(r1) - rusageCPU(r0)
		b.ReportMetric(cpu.Seconds()*1000/mb, "cpu-ms/MB")
		b.ReportMetric(mb*8/time.Since(start).Seconds(), "Mbit/s")
	}
}
