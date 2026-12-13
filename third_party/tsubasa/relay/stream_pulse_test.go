// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// holeProxy forwards TCP connections to target until told to swallow them: a path
// that starts dropping every packet. A swallowed connection stays open at both
// ends, carries nothing either way, and passes on no close.
type holeProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	pairs  []*holePair
}

type holePair struct {
	swallow      atomic.Bool
	serverClosed atomic.Bool // the server end closed its side
}

func newHoleProxy(t *testing.T, target string) *holeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &holeProxy{ln: ln, target: target}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				down.Close()
				continue
			}
			pair := &holePair{}
			p.mu.Lock()
			p.pairs = append(p.pairs, pair)
			p.mu.Unlock()
			t.Cleanup(func() { down.Close(); up.Close() })
			pipe := func(dst, src net.Conn, fromServer bool) {
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if n > 0 && !pair.swallow.Load() {
						_, _ = dst.Write(buf[:n])
					}
					if err != nil {
						if fromServer {
							pair.serverClosed.Store(true)
						}
						if !pair.swallow.Load() {
							dst.Close()
						}
						return
					}
				}
			}
			go pipe(up, down, false)
			go pipe(down, up, true)
		}
	}()
	return p
}

// swallowAll turns every connection made so far into a black hole and returns them.
func (p *holeProxy) swallowAll() []*holePair {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pair := range p.pairs {
		pair.swallow.Store(true)
	}
	return append([]*holePair(nil), p.pairs...)
}

func (p *holeProxy) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pairs)
}

func streamPulseSetup(t *testing.T, ctx context.Context, serverBeat, clientBeat time.Duration) (*holeProxy, *chanApp, *syncBuffer) {
	t.Helper()
	cfg := Config{
		PSK:     crypto.DerivePSK("stream pulse test pre-shared key, long enough"),
		MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
	}
	echo := startEcho(ctx, t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := NewStreamServer(ln, echo, cfg)
	srv.beat = serverBeat
	go srv.Run(ctx)
	proxy := newHoleProxy(t, ln.Addr().String())

	logs := &syncBuffer{}
	ccfg := cfg
	ccfg.Logger = log.New(logs, "", 0)
	app := &chanApp{in: make(chan []byte, 8), out: make(chan []byte, 8)}
	client := NewStreamClient(app, StreamDialer(proxy.ln.Addr().String(), nil), ccfg)
	client.beat = clientBeat
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return proxy, app, logs
}

func streamEchoes(app *chanApp, msg string, wait time.Duration) bool {
	app.in <- []byte(msg)
	select {
	case got := <-app.out:
		return bytes.Equal(got, []byte(msg))
	case <-time.After(wait):
		return false
	}
}

// A stream whose path starts swallowing packets must be noticed and redialled.
// TCP by itself takes minutes: writes keep succeeding into the socket buffer and
// reads just wait. Both ends now send keepalives and drop a stream that has gone
// silent, so the client redials and the server lets the dead session go.
func TestSilentStreamIsDroppedAndRedialled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const beat = 100 * time.Millisecond
	proxy, app, logs := streamPulseSetup(t, ctx, beat, beat)
	if !streamEchoes(app, "before", 2*time.Second) {
		t.Fatal("no echo through the fresh stream")
	}
	time.Sleep(3 * beat) // each end hears a keepalive from the other
	dead := proxy.swallowAll()
	swallowed := time.Now()

	for !strings.Contains(logs.String(), "stream reconnected") {
		if time.Since(swallowed) > 5*time.Second {
			t.Fatalf("the client had not redialled 5s after its stream went silent (dead after %v):\n%s",
				streamDeadBeats*beat, logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("redialled %v after the stream went silent", time.Since(swallowed).Round(10*time.Millisecond))
	if !strings.Contains(logs.String(), "stream silent") {
		t.Fatalf("redialled, but not because of the silence:\n%s", logs.String())
	}
	for end := time.Now().Add(3 * time.Second); !streamEchoes(app, "after", 300*time.Millisecond); {
		if time.Now().After(end) {
			t.Fatal("no echo through the redialled stream")
		}
	}
	for end := time.Now().Add(3 * time.Second); !dead[0].serverClosed.Load(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the server kept the dead stream's session")
		}
	}
}

// A peer that predates the keepalives sends none, and an idle stream to it must
// not be mistaken for a dead one.
func TestStreamToAPeerWithoutKeepalivesIsKept(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const beat = 100 * time.Millisecond
	proxy, app, logs := streamPulseSetup(t, ctx, -1, beat) // the server sends none
	if !streamEchoes(app, "before", 2*time.Second) {
		t.Fatal("no echo through the fresh stream")
	}
	time.Sleep(3 * streamDeadBeats * beat) // idle for three times what would be dead
	if !streamEchoes(app, "after", 2*time.Second) {
		t.Fatal("no echo after idling")
	}
	if n := proxy.count(); n != 1 || strings.Contains(logs.String(), "stream silent") {
		t.Fatalf("an idle stream to a peer without keepalives was dropped (%d connections):\n%s", n, logs.String())
	}
}

// And a stream both ends are beating on is alive however idle the application is.
func TestIdleStreamWithKeepalivesIsKept(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const beat = 100 * time.Millisecond
	proxy, app, logs := streamPulseSetup(t, ctx, beat, beat)
	if !streamEchoes(app, "before", 2*time.Second) {
		t.Fatal("no echo through the fresh stream")
	}
	time.Sleep(3 * streamDeadBeats * beat)
	if !streamEchoes(app, "after", 2*time.Second) {
		t.Fatal("no echo after idling")
	}
	if n := proxy.count(); n != 1 || strings.Contains(logs.String(), "stream silent") {
		t.Fatalf("an idle but live stream was dropped (%d connections):\n%s", n, logs.String())
	}
}
