// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// settled waits until n has stood still for half a second, and returns it.
func settled(t *testing.T, n *atomic.Int64) int64 {
	t.Helper()
	last, since := n.Load(), time.Now()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if now := n.Load(); now != last {
			last, since = now, time.Now()
		} else if time.Since(since) > 500*time.Millisecond {
			return last
		}
	}
	t.Fatalf("still moving after 15 s, at %d bytes", last)
	return 0
}

// A stream takes no more from its writer than its end was told it may hold
// unsent. With nobody reading at the far end, and windows small at both ends
// so that little is sent, a download stops at what the server may hold and
// an upload at what the client may: a bound that did not reach its stream
// connection lets all 2 MB through.
func TestAStreamTakesFromItsWriterWhatItsEndMayHold(t *testing.T) {
	const all, bound, most = 2 << 20, 64 << 10, 256 << 10
	for _, tc := range []struct {
		name     string
		srv, cli Config
		upload   bool
	}{
		{"a download: the server's", Config{StreamWindow: bound, StreamSendBuffer: bound}, Config{StreamWindow: bound}, false},
		{"an upload: the client's", Config{StreamWindow: bound}, Config{StreamWindow: bound, StreamSendBuffer: bound}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base := Config{
				PSK:     crypto.DerivePSK("stream bounds test pre-shared key, long"),
				Win:     sizing.Window{Lo: 312, Hi: 532},
				MaxWire: 1452,
				Policy:  sizing.Auto,
				Idle:    30 * time.Second,
				Logger:  testLogger(t),
			}
			with := func(c Config) Config {
				out := base
				out.StreamWindow, out.ConnWindow, out.StreamSendBuffer = c.StreamWindow, c.ConnWindow, c.StreamSendBuffer
				return out
			}
			srvCfg := with(tc.srv)
			srvCfg.Streams = true
			srvConn := udpListen(t)
			defer srvConn.Close()
			srv := NewServer(srvConn, startEcho(ctx, t), srvCfg)
			// What the server dials is in memory, where nothing is buffered:
			// a source that writes as fast as it is taken from, and a
			// destination that never reads.
			var moved atomic.Int64
			srv.streamDial = func(context.Context, string) (net.Conn, error) {
				near, far := net.Pipe()
				context.AfterFunc(ctx, func() { far.Close() })
				if !tc.upload {
					go feed(far, all, &moved)
				}
				return near, nil
			}
			go srv.Run(ctx)
			local := udpListen(t)
			defer local.Close()
			cli := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), with(tc.cli), 5*time.Second)
			if err := cli.Start(ctx); err != nil {
				t.Fatalf("client start: %v", err)
			}
			c, err := cli.OpenStream("far.test:1")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tc.upload {
				go feed(c, all, &moved)
			}
			if n := settled(t, &moved); n < bound || n > most {
				t.Fatalf("%d bytes were taken with nobody reading: between %d and %d was expected (%d is all of it)", n, bound, most, all)
			}
		})
	}
}

// feed writes n bytes to c, some at a time, and counts in moved what c took.
func feed(c net.Conn, n int, moved *atomic.Int64) {
	chunk := make([]byte, 8<<10)
	for n > 0 {
		k, err := c.Write(chunk)
		moved.Add(int64(k))
		if err != nil {
			return
		}
		n -= k
	}
}
