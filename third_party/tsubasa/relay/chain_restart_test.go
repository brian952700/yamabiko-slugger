// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// A chain must come back when the server at its far end restarts. The server
// answers the middle's old session with silence, and the client below keeps
// hearing the middle, so only the middle's own segment can notice.
func TestChainRecoversWhenItsServerRestarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("chain restart test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Failover: time.Second,
	}
	echo := startEcho(ctx, t)
	srv := udpListen(t)
	defer srv.Close()
	serve := func(c context.Context) chan struct{} {
		done := make(chan struct{})
		go func() { defer close(done); _ = NewServer(srv, echo, cfg).Run(c) }()
		return done
	}
	first, stopFirst := context.WithCancel(ctx)
	firstDone := serve(first)

	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, cfg).Run(ctx)
	local := udpListen(t)
	defer local.Close()
	if err := NewClient(local, mid.LocalAddr().(*net.UDPAddr), cfg, 0).Start(ctx); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	buf := make([]byte, 2048)
	echoes := func(wait time.Duration) bool {
		if _, err := app.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(time.Now().Add(wait))
		n, err := app.Read(buf)
		return err == nil && string(buf[:n]) == "ping"
	}
	for up := time.Now().Add(5 * time.Second); !echoes(200 * time.Millisecond); {
		if time.Now().After(up) {
			t.Fatal("the chain never came up")
		}
	}

	// The server restarts: the same address, none of its sessions.
	stopFirst()
	<-firstDone
	serve(ctx)
	restarted := time.Now()
	for !echoes(100 * time.Millisecond) {
		if time.Since(restarted) > 10*time.Second {
			t.Fatal("the chain did not recover within 10s of its server restarting")
		}
	}
	t.Logf("recovered %v after the server restarted", time.Since(restarted).Round(100*time.Millisecond))
}

// syncBuffer is a bytes.Buffer safe to log into from several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// The other side of the same watch: a segment whose next hop is answering must
// keep its session however long the traffic runs.
func TestLiveChainKeepsItsSegment(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("live chain test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Failover: time.Second,
	}
	echo := startEcho(ctx, t)
	srv := udpListen(t)
	defer srv.Close()
	go NewServer(srv, echo, cfg).Run(ctx)
	var midLog syncBuffer
	upCfg := cfg
	upCfg.Logger = log.New(&midLog, "", 0)
	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, upCfg).Run(ctx)
	local := udpListen(t)
	defer local.Close()
	if err := NewClient(local, mid.LocalAddr().(*net.UDPAddr), cfg, 0).Start(ctx); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	buf := make([]byte, 2048)
	echoed := 0
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		_, _ = app.Write([]byte("ping"))
		_ = app.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, err := app.Read(buf); err == nil && string(buf[:n]) == "ping" {
			echoed++
		}
	}
	if echoed == 0 {
		t.Fatal("nothing echoed through the chain")
	}
	if ups := strings.Count(midLog.String(), "tunnel up"); ups != 1 {
		t.Fatalf("the segment came up %d times over 4s of live traffic, want once:\n%s", ups, midLog.String())
	}
}

// A client that moves to a new session with a relay in a chain keeps the
// chain behind it: its new session takes the old one's segment to the next
// hop, so that nothing is made again further on and the service at the end
// sees the port it knew; and the segment's status reaches the client on the
// session it has moved to.
func TestAChainKeepsItsSegmentWhenItsClientMoves(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("moving chain test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Measure: true, // a segment says of itself what it has measured
	}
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
	srv := udpListen(t)
	defer srv.Close()
	go NewServer(srv, service.LocalAddr().(*net.UDPAddr), cfg).Run(ctx)
	var midLog syncBuffer
	upCfg := cfg
	upCfg.Logger = log.New(&midLog, "", 0)
	mid := udpListen(t)
	defer mid.Close()
	relay := NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, upCfg)
	relay.SetStatusInterval(200 * time.Millisecond)
	go relay.Run(ctx)
	app, cli := startClient(t, ctx, mid, cfg)
	echoed := func(what string) {
		t.Helper()
		buf := make([]byte, 2048)
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
			_, _ = app.Write([]byte(what))
			_ = app.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && string(buf[:n]) == what {
				return
			}
		}
		t.Fatalf("%s: no echo through the chain", what)
	}
	status := func(what string) {
		t.Helper()
		cli.mu.Lock()
		cli.hops = nil // what the segment said of itself so far
		cli.mu.Unlock()
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
			echoed(what)
			cli.mu.Lock()
			said := len(cli.hops) > 0
			cli.mu.Unlock()
			if said {
				return
			}
		}
		t.Errorf("%s: the segment's status did not reach the client", what)
	}
	echoed("on the first session")
	status("on the first session")
	time.Sleep(1600 * time.Millisecond) // a session under 1.5 s old is left alone
	session := func() uint32 {
		cli.mu.Lock()
		defer cli.mu.Unlock()
		return cli.link.ID()
	}
	before := session()
	cli.reconnect(false)
	if session() == before {
		t.Fatal("the client made no new session")
	}
	echoed("on the second session")
	time.Sleep(6 * time.Second) // the old wire is let go
	echoed("after the old session's wire was let go")
	status("after the old session's wire was let go")
	mu.Lock()
	seen := len(ports)
	mu.Unlock()
	if seen != 1 {
		t.Errorf("the service at the end saw %d source ports", seen)
	}
	if ups := strings.Count(midLog.String(), "tunnel up"); ups != 2 {
		// One for each session of the client: the second is made with the
		// session, before the client has said what it takes the place of, and
		// let go when it has.
		t.Errorf("the relay's segment came up %d times:\n%s", ups, midLog.String())
	}
}

// chainEcho is an application at the client's end of a chain: it sends a
// datagram to the echo at the far end and waits for it to come back.
type chainEcho struct {
	t   *testing.T
	app *net.UDPConn
}

func newChainEcho(ctx context.Context, t *testing.T, relay *net.UDPAddr, cfg Config, keepalive time.Duration) *chainEcho {
	t.Helper()
	local := udpListen(t)
	t.Cleanup(func() { local.Close() })
	if err := NewClient(local, relay, cfg, keepalive).Start(ctx); err != nil {
		t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	return &chainEcho{t, app}
}

// back waits for msg to come back, without sending anything.
func (e *chainEcho) back(msg string, wait time.Duration) bool {
	buf := make([]byte, 2048)
	_ = e.app.SetReadDeadline(time.Now().Add(wait))
	for {
		n, err := e.app.Read(buf)
		if err != nil {
			return false
		}
		if string(buf[:n]) == msg {
			return true
		}
	}
}

func (e *chainEcho) echoes(msg string, wait time.Duration) bool {
	e.t.Helper()
	if _, err := e.app.Write([]byte(msg)); err != nil {
		e.t.Fatal(err)
	}
	return e.back(msg, wait)
}

// A chain that has sat idle is still there. The client keeps its own hop alive
// with keepalives, and the relay answers them itself: the relay's client of
// the next hop has to say the same to that hop, or the hop lets its session
// go, and what is sent next goes nowhere until the silence is noticed
// (Failover) and the handshake made again.
func TestAnIdleChainIsStillThere(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("idle chain test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second, Failover: time.Second,
	}
	srvCfg := cfg
	srvCfg.Idle = 2 * time.Second // the server at the end lets a silent session go after this
	srv := udpListen(t)
	defer srv.Close()
	go NewServer(srv, startEcho(ctx, t), srvCfg).Run(ctx)
	var midLog syncBuffer
	upCfg := cfg
	upCfg.Logger = log.New(&midLog, "", 0)
	mid := udpListen(t)
	defer mid.Close()
	relay := NewMiddle(mid, srv.LocalAddr().(*net.UDPAddr), cfg, upCfg)
	relay.SetKeepalive(500 * time.Millisecond)
	go relay.Run(ctx)
	app := newChainEcho(ctx, t, mid.LocalAddr().(*net.UDPAddr), cfg, 500*time.Millisecond)
	for up := time.Now().Add(5 * time.Second); !app.echoes("ping", 200*time.Millisecond); {
		if time.Now().After(up) {
			t.Fatal("the chain never came up")
		}
	}
	time.Sleep(5 * time.Second) // idle, for more than twice what the server keeps a silent session
	if !app.echoes("after", 300*time.Millisecond) {
		t.Fatalf("the first datagram after 5s idle did not come back:\n%s", midLog.String())
	}
	if ups := strings.Count(midLog.String(), "tunnel up"); ups != 1 {
		t.Fatalf("the relay made its session with the next hop %d times, want once:\n%s", ups, midLog.String())
	}
}

// What a client sends before the relay's next hop has answered is carried once
// it has. A session's first datagrams reach a relay ahead of the handshake
// they set off, which takes the next hop's round trips: they wait for it.
func TestAChainCarriesWhatCameBeforeItsNextHopAnswered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("first datagram test pre-shared key, long"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second,
	}
	srv := udpListen(t)
	defer srv.Close()
	go NewServer(srv, startEcho(ctx, t), cfg).Run(ctx)
	far := udpListen(t) // the next hop is 100 ms away, each way
	go (&delayTap{conn: far, server: srv.LocalAddr().(*net.UDPAddr), delay: 100 * time.Millisecond}).run(ctx)
	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, far.LocalAddr().(*net.UDPAddr), cfg, cfg).Run(ctx)
	app := newChainEcho(ctx, t, mid.LocalAddr().(*net.UDPAddr), cfg, 0)
	if !app.echoes("first", 5*time.Second) { // sent once, at once
		t.Fatal("the datagram sent before the next hop had answered never came back")
	}
}

// A relay with several addresses for its next hop goes to the one that
// answers, as a client with several servers does.
func TestAChainGoesToTheNextHopThatAnswers(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 900 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("next hops test pre-shared key, long one"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second,
	}
	srv := udpListen(t)
	defer srv.Close()
	go NewServer(srv, startEcho(ctx, t), cfg).Run(ctx)
	nobody := udpListen(t) // an address where nothing answers
	defer nobody.Close()
	mid := udpListen(t)
	defer mid.Close()
	next := []*net.UDPAddr{nobody.LocalAddr().(*net.UDPAddr), srv.LocalAddr().(*net.UDPAddr)}
	go NewMiddleTo(mid, next, cfg, cfg).Run(ctx)
	app := newChainEcho(ctx, t, mid.LocalAddr().(*net.UDPAddr), cfg, 0)
	if !app.echoes("ping", 6*time.Second) {
		t.Fatal("nothing came back through the second address of the next hop")
	}
}

// vpnPort is a VPN client's application side in a test: packets put in out go
// into the tunnel, and what comes out of it is found in in.
type vpnPort struct{ out, in chan []byte }

func (p *vpnPort) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-p.out:
		return pkt, nil
	case <-time.After(50 * time.Millisecond):
		return nil, ErrNoPacket
	}
}

func (p *vpnPort) WritePacket(pkt []byte) error {
	select {
	case p.in <- append([]byte(nil), pkt...):
	default:
	}
	return nil
}

func (p *vpnPort) Close() error { return nil }

// A relay carries a VPN's packets as it carries any application's: clients of
// a VPN server reach it through one, each from an inner address of its own,
// and what comes back for an address goes to the client that has it. It
// carries no streams: it does not say that it takes them, though the server
// behind it does, and a client is told so (yamabiko then keeps TCP in
// packets).
func TestVPNClientsGoThroughARelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("vpn through a relay test pre-shared key"),
		Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
	}
	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
	defer close(dev.done)
	hub := newTunHub(dev)
	go hub.run(ctx)
	srvConn := udpListen(t)
	defer srvConn.Close()
	srvCfg := cfg
	srvCfg.Streams = true
	go newMultiTunServerHub(srvConn, hub, srvCfg).Run(ctx)
	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, srvConn.LocalAddr().(*net.UDPAddr), cfg, cfg).Run(ctx)

	client := func() (*Client, *vpnPort) {
		port := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
		cli := NewPacketClient(port, []*net.UDPAddr{mid.LocalAddr().(*net.UDPAddr)}, cfg, 0)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("client start: %v", err)
		}
		return cli, port
	}
	one, onePort := client()
	_, twoPort := client()
	inner := map[*vpnPort]string{onePort: "10.9.0.2", twoPort: "10.9.0.3"}
	for port, addr := range inner {
		port.out <- ipPacket(addr, "192.0.2.1")
		select {
		case pkt := <-dev.wrote:
			if src, _, _ := innerIPs(pkt); src.String() != addr {
				t.Fatalf("the server's device was given a packet from %v, want %s", src, addr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the packet from %s did not reach the server's device", addr)
		}
	}
	for port, addr := range inner {
		dev.reads <- ipPacket("192.0.2.1", addr)
		select {
		case pkt := <-port.in:
			if _, dst, _ := innerIPs(pkt); dst.String() != addr {
				t.Fatalf("the client at %s was given a packet for %v", addr, dst)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("what came back for %s did not reach its client", addr)
		}
	}
	if _, err := one.OpenStream("far.test:80"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("a stream through a relay: %v, want that it takes none", err)
	}
}
