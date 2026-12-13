// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// sharedUp is one upstream every session reads, as the sessions of a
// single-client TUN server all read the one device. What the clients send
// comes out on wrote.
type sharedUp struct{ ch, wrote chan []byte }

func (u *sharedUp) WriteApp(p []byte) error {
	select {
	case u.wrote <- append([]byte(nil), p...):
	default:
	}
	return nil
}
func (u *sharedUp) ReadApp() ([]byte, error) {
	select {
	case p := <-u.ch:
		return p, nil
	case <-time.After(time.Second): // as long as a TUN read waits
		return nil, errUpTimeout
	}
}
func (u *sharedUp) Close() error { return nil }

// startClient starts a client to srv with an application socket that has sent
// it one datagram, so that the client knows where to deliver.
func startClient(t *testing.T, ctx context.Context, srv *net.UDPConn, cfg Config) (*net.UDPConn, *Client) {
	t.Helper()
	local := udpListen(t)
	cli := NewClient(local, srv.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	if _, err := app.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	return app, cli
}

func sessionCount(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// A client that comes back to a single-client server (restarted, or
// reconnected) gets every reply: the session it left behind no longer takes
// its share off the shared upstream.
func TestASingleClientServerHandsEverythingToTheNewSession(t *testing.T) {
	for _, single := range []bool{true, false} {
		t.Run(fmt.Sprintf("single=%v", single), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg := probeCfg()
			cfg.Idle = time.Minute
			srvConn := udpListen(t)
			up := &sharedUp{ch: make(chan []byte), wrote: make(chan []byte, 16)}
			arrived := func(what string) {
				t.Helper()
				select {
				case <-up.wrote: // the client's first datagram reached the server
				case <-time.After(5 * time.Second):
					t.Fatalf("%s: the client's first datagram never reached the server", what)
				}
			}
			srv := NewServer(srvConn, nil, cfg)
			srv.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
			srv.single = single
			go srv.Run(ctx)

			ctx1, stop1 := context.WithCancel(ctx)
			startClient(t, ctx1, srvConn, cfg)
			arrived("the first client")
			waitFor(t, func() bool { return sessionCount(srv) == 1 })
			stop1() // the client goes away without a word, as a killed one does

			app2, _ := startClient(t, ctx, srvConn, cfg)
			if !single {
				// Without the flag sessions stand side by side: proxy mode
				// serves several clients, each with an upstream of its own.
				waitFor(t, func() bool { return sessionCount(srv) == 2 })
				return
			}
			waitFor(t, func() bool { return sessionCount(srv) == 1 })
			// The new client has sent on its session, so it is listening and
			// the session is current; at once after, a reader of the replaced
			// session, if there were one, would still be inside its read.
			arrived("the new client")

			const n = 200
			go func() {
				for i := 0; i < n; i++ {
					up.ch <- []byte(fmt.Sprintf("reply %d", i))
				}
			}()
			got := 0
			buf := make([]byte, 2048)
			for got < n {
				_ = app2.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := app2.Read(buf); err != nil {
					break
				}
				got++
			}
			if got != n {
				t.Fatalf("the new client got %d of %d replies", got, n)
			}
		})
	}
}

// A session that is closed gets nothing more from the upstream, though its
// client is still there to hear it.
func TestAClosedSessionGetsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	srvConn := udpListen(t)
	up := &sharedUp{ch: make(chan []byte), wrote: make(chan []byte, 16)}
	srv := NewServer(srvConn, nil, cfg)
	srv.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
	srv.single = true
	go srv.Run(ctx)
	app, _ := startClient(t, ctx, srvConn, cfg)
	select {
	case <-up.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("the client's first datagram never reached the server")
	}
	up.ch <- []byte("while open")
	buf := make([]byte, 2048)
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Read(buf); err != nil {
		t.Fatalf("a reply while the session was open did not arrive: %v", err)
	}
	srv.closeAllSessions()
	up.ch <- []byte("after it closed")
	_ = app.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := app.Read(buf); err == nil {
		t.Fatalf("a closed session was sent %q", buf[:n])
	}
}

func TestATunServerIsSingleClient(t *testing.T) {
	if s := NewTunServer(udpListen(t), nil, probeCfg()); !s.single {
		t.Fatal("NewTunServer does not replace old sessions")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
