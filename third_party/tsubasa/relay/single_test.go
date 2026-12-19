// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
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

// farWire is a server's socket a one-way delay away from its clients, each of
// them still at its own address, and the datagrams in the order sent.
type farWire struct {
	*net.UDPConn
	delay   time.Duration
	in, out chan farDatagram
	mu      sync.Mutex
	until   time.Time
	ports   map[int]bool
}

type farDatagram struct {
	b    []byte
	addr *net.UDPAddr
	at   time.Time
}

func newFarWire(t *testing.T, delay time.Duration) *farWire {
	w := &farWire{UDPConn: udpListen(t), delay: delay, in: make(chan farDatagram, 4096), out: make(chan farDatagram, 4096), ports: map[int]bool{}}
	go func() {
		buf := make([]byte, maxDatagram)
		for {
			n, addr, err := w.UDPConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			w.mu.Lock()
			w.ports[addr.Port] = true
			w.mu.Unlock()
			w.in <- farDatagram{append([]byte(nil), buf[:n]...), addr, time.Now().Add(delay)}
		}
	}()
	go func() {
		for d := range w.out {
			time.Sleep(time.Until(d.at))
			_, _ = w.UDPConn.WriteToUDP(d.b, d.addr)
		}
	}()
	return w
}

func (w *farWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	w.mu.Lock()
	until := w.until
	w.mu.Unlock()
	var late <-chan time.Time
	if !until.IsZero() {
		late = time.After(time.Until(until))
	}
	select {
	case d := <-w.in:
		time.Sleep(time.Until(d.at))
		return copy(b, d.b), d.addr, nil
	case <-late:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (w *farWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	w.out <- farDatagram{append([]byte(nil), b...), addr, time.Now().Add(w.delay)}
	return len(b), nil
}

func (w *farWire) SetReadDeadline(t time.Time) error {
	w.mu.Lock()
	w.until = t
	w.mu.Unlock()
	return nil
}

func (w *farWire) sources() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.ports)
}

// A client that moves to a new session while it is sending and being sent to
// (a hop to fresh ports) loses nothing either way at a single-client server:
// what it sent on the old session before it had the new one still counts, and
// the server goes on sending on the old one until it hears the new. So too
// for a client that only listens: it says where it is with a keepalive.
func TestAClientThatMovesToANewSessionLosesNothingAtASingleClientServer(t *testing.T) {
	for _, sends := range []bool{true, false} {
		t.Run(fmt.Sprintf("the client sends=%v", sends), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg := probeCfg()
			wire := newFarWire(t, 40*time.Millisecond) // a round trip of 80 ms: a session is two of them in the making
			up := &sharedUp{ch: make(chan []byte), wrote: make(chan []byte, 8192)}
			srv := NewServer(wire, nil, cfg)
			srv.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
			srv.single = true
			go srv.Run(ctx)
			app, cli := startClient(t, ctx, wire.UDPConn, cfg)
			select {
			case <-up.wrote: // the hello
			case <-time.After(5 * time.Second):
				t.Fatal("the client's first datagram never reached the server")
			}

			const n, every, moves = 1000, 5 * time.Millisecond, 2
			number := func(i int) []byte { return binary.BigEndian.AppendUint32(make([]byte, 0, 104), uint32(i))[:104] }
			down := map[uint32]bool{}
			heard := make(chan struct{})
			go func() { // what the client's application is sent
				defer close(heard)
				buf := make([]byte, 2048)
				for len(down) < n {
					_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
					k, err := app.Read(buf)
					if err != nil {
						return
					}
					if k == 104 {
						down[binary.BigEndian.Uint32(buf)] = true
					}
				}
			}()
			go func() { // the client moves twice while the datagrams go
				for i := 0; i < moves; i++ {
					time.Sleep(1700 * time.Millisecond) // a session under 1.5 s old is left alone
					cli.reconnect(false)
				}
			}()
			for i := 0; i < n; i++ {
				if sends {
					if _, err := app.Write(number(i)); err != nil {
						t.Fatal(err)
					}
				}
				select {
				case up.ch <- number(i):
				case <-time.After(2 * time.Second):
					t.Fatalf("the server's upstream was not read for 2 s at datagram %d", i)
				}
				time.Sleep(every)
			}
			<-heard
			if got := wire.sources(); got != 1+moves {
				t.Fatalf("the client came from %d addresses, not %d: it did not move as the test means it to", got, 1+moves)
			}
			if len(down) != n {
				t.Errorf("the client's application got %d of %d datagrams", len(down), n)
			}
			if !sends {
				return
			}
			got := map[uint32]bool{}
			for end := time.After(time.Second); len(got) < n; {
				select {
				case p := <-up.wrote:
					if len(p) == 104 {
						got[binary.BigEndian.Uint32(p)] = true
					}
				case <-end:
					t.Fatalf("the server's upstream got %d of %d datagrams", len(got), n)
				}
			}
		})
	}
}

// leakyWire is a server's socket that, while leaking, loses every sixth
// datagram each way.
type leakyWire struct {
	*net.UDPConn
	leaking atomic.Bool
	in, out atomic.Uint32
}

func (w *leakyWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	for {
		n, addr, err := w.UDPConn.ReadFromUDP(b)
		if err == nil && w.leaking.Load() && w.in.Add(1)%6 == 0 {
			continue
		}
		return n, addr, err
	}
}

func (w *leakyWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if w.leaking.Load() && w.out.Add(1)%6 == 0 {
		return len(b), nil
	}
	return w.UDPConn.WriteToUDP(b, addr)
}

// A session made in place of one to the same server sends the repairs the old
// one was asked for from its first packet, and its peer is asked at once for
// what the old one's was: a path that loses is not left with one repair to a
// generation until the new session has been counted. The path is made to lose
// until each end asks the other for more than the least, and is then quiet,
// so that nothing but the move changes what is asked.
func TestASessionMadeInPlaceOfOneSendsAndAsksAsItDid(t *testing.T) {
	for _, single := range []bool{false, true} {
		t.Run(fmt.Sprintf("single=%v", single), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg := probeCfg()
			cfg.FEC = FECConfig{Enabled: true, MaxGen: 8, FlushInterval: 20 * time.Millisecond, AdaptInterval: 150 * time.Millisecond, HARQ: true, MinRedundancy: 1}
			wire := &leakyWire{UDPConn: udpListen(t)}
			up := &sharedUp{ch: make(chan []byte), wrote: make(chan []byte, 16)}
			var srv *Server
			if single {
				srv = NewServer(wire, nil, cfg)
				srv.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
				srv.single = true
			} else {
				srv = NewServer(wire, startEcho(ctx, t), cfg)
			}
			go srv.Run(ctx)
			app, cli := startClient(t, ctx, wire.UDPConn, cfg)
			go func() { // what comes back is read and dropped
				buf := make([]byte, maxDatagram)
				for {
					if _, err := app.Read(buf); err != nil {
						return
					}
				}
			}()
			clientLink := func() *link.Link {
				cli.mu.Lock()
				defer cli.mu.Unlock()
				return cli.link
			}
			serverLink := func() *link.Link { // of the newest session
				srv.mu.Lock()
				defer srv.mu.Unlock()
				var newest *serverSession
				for _, ss := range srv.sessions {
					if newest == nil || ss.born > newest.born {
						newest = ss
					}
				}
				return newest.link
			}
			wire.leaking.Store(true)
			for end := time.Now().Add(10 * time.Second); clientLink().Redundancy() < 2 || serverLink().Redundancy() < 2; {
				if time.Now().After(end) {
					t.Fatalf("on a path losing a sixth, the client sends %d repairs to a generation and the server %d",
						clientLink().Redundancy(), serverLink().Redundancy())
				}
				_, _ = app.Write(make([]byte, 100))
				if single {
					select {
					case up.ch <- make([]byte, 100):
					default:
					}
				}
				time.Sleep(2 * time.Millisecond)
			}
			wire.leaking.Store(false)
			time.Sleep(1600 * time.Millisecond) // quiet: nothing more arrives to report on; and a session under 1.5 s old is left alone
			before := clientLink()
			a, b := before.Redundancy(), serverLink().Redundancy()
			if a < 2 || b < 2 {
				t.Fatalf("after the quiet the client sends %d repairs to a generation and the server %d: the test's premise", a, b)
			}
			cli.reconnect(false)
			if clientLink() == before {
				t.Fatal("the client made no new session")
			}
			if got := clientLink().Redundancy(); got != a {
				t.Errorf("the client's new session begins with %d repairs to a generation, its old one sent %d", got, a)
			}
			waitFor(t, func() bool { return serverLink().ID() == clientLink().ID() && serverLink().Redundancy() == b })
			time.Sleep(3 * cfg.FEC.AdaptInterval) // and no report made of nothing takes it back
			if got := serverLink().Redundancy(); got != b {
				t.Errorf("the server's new session sends %d repairs to a generation, its old one sent %d", got, b)
			}
			if got := clientLink().Redundancy(); got != a {
				t.Errorf("the client's new session sends %d repairs to a generation a moment later, its old one sent %d", got, a)
			}
		})
	}
}

// A client of a server of several that moves to a new session and then only
// listens is still sent what is for its inner address, after it has let the
// old session's wire go: the new session has the address on the client's
// word, not at the first packet the client next sends from it.
func TestAClientOfSeveralThatMovesIsStillSentWhatIsForItsAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
	defer func() { cancel(); close(dev.done) }()
	cfg := probeCfg()
	hub := newTunHub(dev)
	srvConn := udpListen(t)
	go func() { _ = hub.run(ctx) }()
	srv := newMultiTunServerHub(srvConn, hub, cfg)
	go srv.Run(ctx)
	app, cli := startClient(t, ctx, srvConn, cfg)
	sent := func(what string) {
		t.Helper()
		dev.reads <- ipPacket("192.0.2.1", "10.9.0.2")
		buf := make([]byte, 2048)
		_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := app.Read(buf); err != nil || n != 20 {
			t.Fatalf("%s: a packet for the client's address did not reach it (%d bytes, %v)", what, n, err)
		}
	}
	if _, err := app.Write(ipPacket("10.9.0.2", "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the server has the address
	sent("on the first session")
	time.Sleep(1500 * time.Millisecond) // a session under 1.5 s old is left alone
	cli.reconnect(false)
	time.Sleep(6 * time.Second) // the old wire is drained for 2 s, from a second or two after the move, and closed
	sent("after the client moved and said nothing more")
	if n := sessionCount(srv); n != 1 {
		t.Errorf("the server has %d sessions for its one client, long after the client moved", n)
	}
}

// The service behind a relay sees a client that moves to a new session come
// from the port it came from: the new session has the old one's upstream
// socket. A session is not given another's on a word that is not a datagram
// of that other.
func TestTheServiceBehindARelaySeesAClientThatMovesFromTheSamePort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	service, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	var mu sync.Mutex
	ports := map[int]bool{}
	go func() { // an echo that notes where its datagrams come from
		b := make([]byte, maxDatagram)
		for {
			n, a, err := service.ReadFromUDP(b)
			if err != nil {
				return
			}
			mu.Lock()
			ports[a.Port] = true
			mu.Unlock()
			_, _ = service.WriteToUDP(b[:n], a)
		}
	}()
	srvConn := udpListen(t)
	srv := NewServer(srvConn, service.LocalAddr().(*net.UDPAddr), cfg)
	go srv.Run(ctx)
	app, cli := startClient(t, ctx, srvConn, cfg)
	echoed := func(what string) {
		t.Helper()
		buf := make([]byte, 2048)
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
			if _, err := app.Write([]byte(what)); err != nil {
				t.Fatal(err)
			}
			_ = app.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && string(buf[:n]) == what {
				return
			}
		}
		t.Fatalf("%s: no echo", what)
	}
	echoed("on the first session")
	_, bystander := startClient(t, ctx, srvConn, cfg) // another client, with a session and an upstream socket of its own
	_ = bystander
	waitFor(t, func() bool { return sessionCount(srv) == 2 })
	time.Sleep(1600 * time.Millisecond) // a session under 1.5 s old is left alone
	mu.Lock()
	before := len(ports)
	mu.Unlock()
	cli.reconnect(false)
	echoed("on the second session")
	time.Sleep(2500 * time.Millisecond) // the old wire is let go
	echoed("after the old session's wire was let go")
	mu.Lock()
	after := len(ports)
	mu.Unlock()
	if after != before {
		t.Errorf("the service saw %d source ports before the client moved and %d after", before, after)
	}
	if n := sessionCount(srv); n != 2 {
		t.Errorf("the server has %d sessions for its two clients, long after one of them moved", n)
	}

	// A session that names another without a datagram of it gets nothing of it.
	srv.mu.Lock()
	var newest, other *serverSession
	for _, ss := range srv.sessions {
		if newest == nil || ss.born > newest.born {
			newest = ss
		}
	}
	for _, ss := range srv.sessions {
		if ss != newest && ss.heir.Load() == nil {
			other = ss
		}
	}
	srv.mu.Unlock()
	if other == nil {
		t.Fatal("no other session to name")
	}
	forged := binary.BigEndian.AppendUint32(nil, other.link.ID())
	srv.inPlaceOf(newest, append(forged, make([]byte, 40)...))
	if other.heir.Load() != nil {
		t.Error("a session took the place of one it had no datagram of")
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
