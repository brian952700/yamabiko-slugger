// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"io"
	"net"
	"testing"
	"time"
)

// BenchmarkTLSConnStream is a tunnel's writer over the look's records on the
// loopback: one message of a packet's size to a Write, as the stream's framing
// writes them, read back at the other end. It reports the records used for each
// megabyte beside the speed.
func BenchmarkTLSConnStream(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	srv := NewServer([][]byte{testPSK(1)}, DefaultShape)
	type res struct {
		c   *TLSConn
		err error
	}
	accepted := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- res{nil, err}
			return
		}
		tc, _, _, _, err := srv.AcceptTLS(c, nil, nil)
		accepted <- res{tc, err}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer raw.Close()
	tm, err := ChromeTLS()
	if err != nil {
		b.Fatal(err)
	}
	counter := &countingConn{Conn: raw}
	client, _, err := TLSClientHandshake(counter, tm, testPSK(1), "www.example.org")
	if err != nil {
		b.Fatal(err)
	}
	a := <-accepted
	if a.err != nil {
		b.Fatal(a.err)
	}
	const msg = 1302
	done := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(io.Discard, a.c)
		done <- n
	}()
	buf := make([]byte, msg)
	counter.writes = 0
	b.SetBytes(msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := client.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	// Everything written has reached the other end before the clock stops.
	if f, ok := any(client).(interface{ Flush() error }); ok {
		if err := f.Flush(); err != nil {
			b.Fatal(err)
		}
	}
	_ = raw.(*net.TCPConn).CloseWrite()
	select {
	case n := <-done:
		if n != int64(b.N)*msg {
			b.Fatalf("%d bytes read of %d written", n, int64(b.N)*msg)
		}
	case <-time.After(30 * time.Second):
		b.Fatal("the reader did not finish")
	}
	b.StopTimer()
	b.ReportMetric(float64(counter.writes)/(float64(b.N)*msg/1e6), "records/MB")
}

// countingConn counts the writes made to a connection: one a record.
type countingConn struct {
	net.Conn
	writes int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes++
	return c.Conn.Write(p)
}
