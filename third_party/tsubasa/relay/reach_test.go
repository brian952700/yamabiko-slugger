// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// reachRig is a server of several clients on a faked device, and what is
// needed to be a client of it.
type reachRig struct {
	t    *testing.T
	ctx  context.Context
	cfg  Config
	dev  *fakeDevice
	conn *net.UDPConn
	srv  *Server
	stop context.CancelFunc
}

func newReachRig(t *testing.T, cfg Config) *reachRig {
	ctx, cancel := context.WithCancel(context.Background())
	if cfg.PSK == nil {
		cfg.PSK = crypto.DerivePSK("the key of the tests of who is reached, long")
	}
	cfg.Win, cfg.MaxWire, cfg.Policy = sizing.Window{}, 1452, sizing.Auto
	r := &reachRig{t: t, ctx: ctx, cfg: cfg, conn: udpListen(t),
		dev: &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 1024), done: make(chan struct{})}}
	r.serve()
	t.Cleanup(func() { cancel(); r.stop(); close(r.dev.done); r.conn.Close() })
	return r
}

// serve starts the server; again starts it anew on the same port, as when
// its program is started again: it knows no session and no address.
func (r *reachRig) serve() {
	ctx, stop := context.WithCancel(r.ctx)
	r.stop = stop
	r.srv = newMultiTunServerHub(r.conn, newTunHub(r.dev), r.cfg)
	r.srv.hubExternal = false // as NewMultiTunServer: this server runs the hub
	go r.srv.Run(ctx)
}

func (r *reachRig) again() {
	r.t.Helper()
	at := r.conn.LocalAddr().(*net.UDPAddr)
	r.stop()
	r.conn.Close()
	var err error
	if r.conn, err = net.ListenUDP("udp", at); err != nil {
		r.t.Fatal(err)
	}
	r.serve()
}

// client is a client of the rig; from, when given, is the inner address its
// first packet is sent from, which the server knows it by.
func (r *reachRig) client(ctx context.Context, cfg Config, from string, keepalive time.Duration) (*vpnPort, *Client) {
	r.t.Helper()
	app := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	cli := NewPacketClient(app, []*net.UDPAddr{r.conn.LocalAddr().(*net.UDPAddr)}, cfg, keepalive)
	if err := cli.Start(ctx); err != nil {
		r.t.Fatal(err)
	}
	if from != "" {
		app.out <- ipPacket(from, "192.0.2.1")
		select {
		case <-r.dev.wrote:
		case <-time.After(5 * time.Second):
			r.t.Fatalf("the first packet from %s did not reach the device", from)
		}
	}
	return app, cli
}

// answered says which of apps a reply for the inner address to is given to,
// -1 for none within wait.
func (r *reachRig) answered(to string, wait time.Duration, apps ...*vpnPort) int {
	r.dev.reads <- ipPacket("192.0.2.1", to)
	end := time.After(wait)
	for {
		for i, a := range apps {
			select {
			case <-a.in:
				return i
			default:
			}
		}
		select {
		case <-end:
			return -1
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// Two sessions of one inner address, as one program has with two of its
// clients on one server: what is for the address goes to the one that sent
// from it last, for as long as that one is heard. The other sends, hears
// nothing and asks whether its path is there, once and again: the address
// stays where it is. When the one that has it is gone, with nothing to tell
// the server so, and has been silent for as long as a client waits before it
// asks, the other's asking gives it the address, and it needs no new session
// for it.
func TestASessionIsAnsweredAgainWhenTheOtherOfItsAddressIsGone(t *testing.T) {
	r := newReachRig(t, Config{})
	cfg := r.cfg
	cfg.Failover = 3 * time.Second // it asks after one and a half of hearing nothing, and is answered
	first, firstClient := r.client(r.ctx, cfg, "10.9.0.2", 0)
	ctx, stop := context.WithCancel(r.ctx)
	later, _ := r.client(ctx, cfg, "10.9.0.2", 200*time.Millisecond) // heard five times a second
	firstClient.mu.Lock()
	session := firstClient.link.ID()
	firstClient.mu.Unlock()
	// sends has the first go on sending for d, and counts the replies each got.
	sends := func(d time.Duration) (got [2]int) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			first.out <- ipPacket("10.9.0.2", "192.0.2.1")
			if i := r.answered("10.9.0.2", 200*time.Millisecond, first, later); i >= 0 {
				got[i]++
			}
			for len(r.dev.wrote) > 0 {
				<-r.dev.wrote
			}
		}
		return got
	}
	if got := sends(4 * time.Second); got[0] != 0 || got[1] == 0 {
		t.Fatalf("with both there and the later one heard, through the other's askings the replies went %d to the first and %d to the later: want all to the later", got[0], got[1])
	}
	stop()
	end := time.Now().Add(10 * time.Second)
	for sends(200 * time.Millisecond)[0] == 0 {
		if time.Now().After(end) {
			t.Fatal("the session that is still there was not answered again in 10 s")
		}
	}
	firstClient.mu.Lock()
	now := firstClient.link.ID()
	firstClient.mu.Unlock()
	if now != session {
		t.Fatalf("it was answered again, on a new session (%d, was %d)", now, session)
	}
}

// silentSince is a session last heard from at a time, to the hub.
type silentSince time.Time

func (s silentSince) heardAt() time.Time { return time.Time(s) }

// A session over a stream is heard by its keepalives and keeps its address
// against another's asking; and it takes the address back, by its
// keepalives, from one that sent later and has been silent long enough.
func TestASessionOverAStreamTakesItsAddressBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Config{PSK: crypto.DerivePSK("the key of the tests of who is reached, long"), Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto}
	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 64), done: make(chan struct{})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hub := newTunHub(dev)
	go hub.run(ctx)
	go newStreamServerHub(ln, hub, cfg).Run(ctx)
	t.Cleanup(func() { cancel(); close(dev.done); ln.Close() })

	app := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	cli := NewStreamPacketClient(app, StreamDialer(ln.Addr().String(), nil), cfg)
	cli.beat = 200 * time.Millisecond
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}
	app.out <- ipPacket("10.9.0.2", "192.0.2.1")
	select {
	case <-dev.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("the first packet did not reach the device")
	}
	ip := netip.MustParseAddr("10.9.0.2")
	answered := func(wait time.Duration) bool {
		for end := time.After(wait); ; {
			dev.reads <- ipPacket("192.0.2.1", "10.9.0.2")
			select {
			case <-app.in:
				return true
			case <-end:
				return false
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	time.Sleep(time.Second) // five of its keepalives
	hub.reclaim(ip, "another", func([]byte) {}, time.Now().Add(-500*time.Millisecond))
	hub.mu.RLock()
	has := hub.byIP[ip].owner
	hub.mu.RUnlock()
	if has == any("another") {
		t.Fatal("the address was taken from a session over a stream that had been heard in the half second before")
	}
	hub.register(ip, silentSince(time.Now()), func([]byte) {})
	if !answered(5 * time.Second) {
		t.Fatal("the session over the stream did not take its address back in 5 s")
	}
}

// A session another has taken the place of leaves its addresses with that
// one, which has been heard since: a keepalive of it that was still on its
// way does not take them back, to lose them when it is let go.
func TestASessionThatWasReplacedDoesNotTakeItsAddressBack(t *testing.T) {
	r := newReachRig(t, Config{})
	_, cli := r.client(r.ctx, r.cfg, "10.9.0.2", 300*time.Millisecond)
	cli.mu.Lock()
	old := cli.link
	cli.mu.Unlock()
	time.Sleep(1600 * time.Millisecond) // a handshake this fresh is not made again; and its keepalives have been answered
	cli.reconnect(false)
	cli.mu.Lock()
	now := cli.link
	cli.mu.Unlock()
	if now == old {
		t.Fatal("no new session was made")
	}
	ip := netip.MustParseAddr("10.9.0.2")
	holder := func() any {
		r.srv.hub.mu.RLock()
		defer r.srv.hub.mu.RUnlock()
		return r.srv.hub.byIP[ip].owner
	}
	session := func(l uint32) *serverSession {
		r.srv.mu.Lock()
		defer r.srv.mu.Unlock()
		return r.srv.sessions[l]
	}
	end := time.Now().Add(time.Second)
	for holder() != any(session(now.ID())) {
		if time.Now().After(end) {
			t.Fatal("the new session did not get the address of the one it took the place of")
		}
		time.Sleep(10 * time.Millisecond)
	}
	was := session(old.ID())
	if was == nil || was.kaAnswered.Load() == 0 {
		t.Fatal("the old session is gone already, or had no keepalive answered: nothing of it would take an address")
	}
	late, err := net.DialUDP("udp", nil, r.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	time.Sleep(600 * time.Millisecond) // a keepalive is answered twice a second at most
	if _, err := late.Write(old.Keepalive()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if holder() != any(session(now.ID())) {
		t.Fatal("a late keepalive of the replaced session took the address back")
	}
}

// A client with nothing to send finds that its session is gone when the
// server is started again: its keepalive, which that server answered before,
// goes unanswered, and it makes a new session. A server that has answered
// none is not given up on for answering none.
func TestAnIdleClientMakesANewSessionWhenTheServerIsStartedAgain(t *testing.T) {
	r := newReachRig(t, Config{})
	cfg := r.cfg
	cfg.Failover = 500 * time.Millisecond // less than the keepalives are apart, as it is by default
	start := func() *Client {
		cli := NewPacketClient(&vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)},
			[]*net.UDPAddr{r.conn.LocalAddr().(*net.UDPAddr)}, cfg, time.Second)
		if err := cli.Start(r.ctx); err != nil {
			t.Fatal(err)
		}
		return cli
	}
	cli, unanswered := start(), start()
	state := func(c *Client) (session uint32, heard bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.link.ID(), c.kaHeard == c.link
	}
	end := time.Now().Add(5 * time.Second)
	for {
		_, a := state(cli)
		_, b := state(unanswered)
		if a && b {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the server answered no keepalive in 5 s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	was, _ := state(cli)
	other, _ := state(unanswered)
	// Idle for three keepalives, each answered: it keeps the session it has.
	time.Sleep(3 * time.Second)
	if now, _ := state(cli); now != was {
		t.Fatal("an idle client whose keepalives were answered made a new session")
	}
	r.again()
	unanswered.mu.Lock()
	unanswered.kaHeard = nil // as with a server that answers no keepalive
	unanswered.mu.Unlock()
	has := func(session uint32) bool {
		r.srv.mu.Lock()
		defer r.srv.mu.Unlock()
		return r.srv.sessions[session] != nil
	}
	end = time.Now().Add(8 * time.Second)
	for {
		if now, _ := state(cli); now != was && has(now) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the idle client has no session with the server 8 s after its new start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(2 * time.Second) // as long again as it took the first, and more
	if now, _ := state(unanswered); now != other {
		t.Fatal("a client of a server that answers no keepalive made a new session for want of an answer")
	}
}

// An idle client whose keepalives go unanswered asks the server it is with
// for a new session, and goes to no other: the server it was set to is not
// left for the next in its list because nothing was said for a while. And
// it is in no hurry: it asks for as long as keepalives are apart, where that
// is longer than it takes to give a path up, before it takes the session
// for gone.
func TestAnIdleClientStaysWithItsServer(t *testing.T) {
	r := newReachRig(t, Config{})
	other := newReachRig(t, Config{PSK: r.cfg.PSK})
	cfg := r.cfg
	cfg.Failover = 500 * time.Millisecond
	said := &syncBuffer{}
	cfg.Logger = log.New(said, "", 0)
	const apart = 3 * time.Second
	cli := NewPacketClient(&vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)},
		[]*net.UDPAddr{r.conn.LocalAddr().(*net.UDPAddr), other.conn.LocalAddr().(*net.UDPAddr)}, cfg, apart)
	if err := cli.Start(r.ctx); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(10 * time.Second)
	for heard := false; !heard; time.Sleep(20 * time.Millisecond) {
		cli.mu.Lock()
		heard = cli.kaHeard == cli.link
		cli.mu.Unlock()
		if time.Now().After(end) {
			t.Fatal("the server answered no keepalive in 10 s")
		}
	}
	r.stop() // the server it is with is gone, and the other is there
	r.conn.Close()
	var waited time.Duration
	for end := time.Now().Add(15 * time.Second); waited == 0; time.Sleep(50 * time.Millisecond) {
		if _, rest, ok := strings.Cut(said.String(), "a keepalive unanswered for "); ok {
			d, _, _ := strings.Cut(rest, ",")
			waited, _ = time.ParseDuration(d)
		}
		if time.Now().After(end) {
			t.Fatal("the idle client did not take its session for gone in 15 s")
		}
	}
	if waited < apart {
		t.Fatalf("it took the session for gone after %v, with keepalives %v apart", waited, apart)
	}
	time.Sleep(time.Second) // the new session it asks for, of a server that is not there
	if at := cli.ActiveServer(); at != 0 {
		t.Fatalf("an idle client left its server for the one at %d", at)
	}
	other.srv.mu.Lock()
	n := len(other.srv.sessions)
	other.srv.mu.Unlock()
	if n != 0 {
		t.Fatalf("the other server has %d sessions of a client that was idle", n)
	}
}

// Keepalives closer together than the time to give a path up: a server
// silent for several of them, and for less than that time, is not given up
// on. (The wire between the two carries nothing back for a while.)
func TestAnIdleClientWaitsOutTheTimeToGiveAPathUp(t *testing.T) {
	r := newReachRig(t, Config{})
	server := r.conn.LocalAddr().(*net.UDPAddr)
	wire := udpListen(t)
	t.Cleanup(func() { wire.Close() })
	var mute atomic.Bool
	go func() {
		var client *net.UDPAddr
		buf := make([]byte, 2048)
		for {
			n, from, err := wire.ReadFromUDP(buf)
			if err != nil {
				return
			}
			switch {
			case from.Port != server.Port:
				client = from
				_, _ = wire.WriteToUDP(buf[:n], server)
			case client != nil && !mute.Load():
				_, _ = wire.WriteToUDP(buf[:n], client)
			}
		}
	}()
	cfg := r.cfg
	cfg.Failover = 4 * time.Second
	said := &syncBuffer{}
	cfg.Logger = log.New(said, "", 0)
	cli := NewPacketClient(&vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)},
		[]*net.UDPAddr{wire.LocalAddr().(*net.UDPAddr)}, cfg, 500*time.Millisecond)
	if err := cli.Start(r.ctx); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(5 * time.Second)
	for heard := false; !heard; time.Sleep(20 * time.Millisecond) {
		cli.mu.Lock()
		heard = cli.kaHeard == cli.link
		cli.mu.Unlock()
		if time.Now().After(end) {
			t.Fatal("the server answered no keepalive in 5 s")
		}
	}
	mute.Store(true)
	time.Sleep(2500 * time.Millisecond) // five keepalives, and less than the four seconds
	mute.Store(false)
	time.Sleep(time.Second)
	if strings.Contains(said.String(), "a keepalive unanswered") {
		t.Fatalf("a server silent for 2.5 s was given up on, with 4 s to give a path up:\n%s", said.String())
	}
}
