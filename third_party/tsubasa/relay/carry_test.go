// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// carriedChain is a chain whose payload is sessions: a client of a relay, the
// relay, and at the end a carrier with a server on its wire that takes
// streams (every stream is given 4 MB to read) and echoes datagrams. Its
// relay is of a build before bare payloads when old says so.
type carriedChain struct {
	port  *CarryPort   // sessions are carried on it
	end   Config       // the configuration of the server at the end
	relay *Middle      // the relay in between
	wire  *carriedWire // the wire of the server at the end
}

func newCarriedChain(ctx context.Context, t *testing.T, old bool) *carriedChain {
	t.Helper()
	hop := Config{
		PSK: crypto.DerivePSK("the chain's own pre-shared key, for its hops"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
		FEC: FECConfig{Enabled: true, MaxGen: 16, HARQ: true}, Reorder: true,
	}
	end := Config{
		PSK: crypto.DerivePSK("the far server's pre-shared key, not the chain's"),
		Win: sizing.Window{}, MaxWire: 1380 - CarriedOverhead, Policy: sizing.Auto, Idle: 30 * time.Second,
	}
	last := udpListen(t)
	t.Cleanup(func() { last.Close() })
	carrier, wire := NewCarrier(last, hop)
	go carrier.Run(ctx)
	endCfg := end
	endCfg.Streams = true
	ch := &carriedChain{end: end, wire: wire.(*carriedWire)}
	srv := NewServer(wire, startEcho(ctx, t), endCfg)
	srv.streamDial = func(context.Context, string) (net.Conn, error) {
		near, far := net.Pipe()
		context.AfterFunc(ctx, func() { far.Close() })
		go feed(far, 4<<20, new(atomic.Int64))
		return near, nil
	}
	go srv.Run(ctx)
	mid := udpListen(t)
	t.Cleanup(func() { mid.Close() })
	relayCfg := hop
	relayCfg.noBare = old
	ch.relay = NewMiddle(mid, last.LocalAddr().(*net.UDPAddr), relayCfg, relayCfg)
	go ch.relay.Run(ctx)
	ch.port = NewCarryPort()
	if err := NewPacketClient(ch.port, []*net.UDPAddr{mid.LocalAddr().(*net.UDPAddr)}, hop, 0).Start(ctx); err != nil {
		t.Fatalf("the chain's client: %v", err)
	}
	return ch
}

// download reads a stream of 4 MB through the session.
func download(t *testing.T, cli *Client) {
	t.Helper()
	c, err := cli.OpenStream("source.test:9")
	if err != nil {
		t.Fatalf("a stream through the chain: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	if n, err := io.CopyN(io.Discard, c, 4<<20); err != nil {
		t.Fatalf("read %d of %d bytes of a stream through the chain: %v", n, 4<<20, err)
	}
}

// carried starts a session through the chain, and returns it with its
// application's side.
func carried(ctx context.Context, t *testing.T, port *CarryPort, cfg Config) (*Client, *vpnPort) {
	t.Helper()
	app := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	cli := NewCarriedClient(app, port, cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("a session through the chain: %v", err)
	}
	return cli, app
}

func comesBack(t *testing.T, app *vpnPort, msg string) {
	t.Helper()
	app.out <- []byte(msg)
	for end := time.After(5 * time.Second); ; {
		select {
		case got := <-app.in:
			if string(got) == msg {
				return
			}
		case <-end:
			t.Fatalf("%q did not come back through the chain", msg)
		}
	}
}

// Two ends keep a session of their own through a chain that carries it: the
// server at the end is reached under its own key, which no hop has, and
// datagrams and streams go between the two as they do over a socket. Two
// sessions go through one chain side by side, each on a channel of its own;
// and one whose key is not the server's is not answered, though the chain
// carried it there. The packets of the streams go bare the whole way, both
// ways: 4 MB is some three thousand packets down and their reports up.
func TestSessionsAreCarriedThroughAChain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := newCarriedChain(ctx, t, false)
	port, end := ch.port, ch.end
	one, oneApp := carried(ctx, t, port, end)
	two, twoApp := carried(ctx, t, port, end)
	comesBack(t, oneApp, "from the first")
	comesBack(t, twoApp, "from the second")
	download(t, one)
	download(t, two)
	if down, up, between := port.cameBare.Load(), ch.wire.cameBare.Load(), ch.relay.passedBare.Load(); down < 5000 || up < 20 || between < down+up {
		t.Fatalf("of two streams of 4 MB, %d packets reached the client bare, %d the server, and the relay passed %d on bare: want the streams' packets, some 6000 down and their reports up, and the relay all of them", down, up, between)
	}

	old := handshakeTimeout
	handshakeTimeout = 900 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	stranger := end
	stranger.PSK = crypto.DerivePSK("a key the server at the end does not have")
	sctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	app := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	if err := NewCarriedClient(app, port, stranger, 0).Start(sctx); err == nil {
		t.Fatal("a session under a key the server does not have was made")
	}
}

// A session through a chain that makes its handshake again takes a new
// channel, as over sockets it would a new port, goes on, and lets the old
// channel go.
func TestACarriedSessionIsMadeAgainOnANewChannel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := newCarriedChain(ctx, t, false)
	port, end := ch.port, ch.end
	cli, app := carried(ctx, t, port, end)
	comesBack(t, app, "before")
	channels := func() (n int, first uint16) {
		port.mu.Lock()
		defer port.mu.Unlock()
		for ch := range port.chans {
			first = ch
		}
		return len(port.chans), first
	}
	_, was := channels()
	if err := cli.handshake(); err != nil {
		t.Fatalf("the handshake made again: %v", err)
	}
	comesBack(t, app, "after")
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if n, now := channels(); n == 1 && now != was {
			return
		} else if time.Now().After(end) {
			t.Fatalf("%d channels open, the last numbered %d, 10s after the session was made again from channel %d: want one, and another", n, now, was)
		}
	}
}

// Through a relay of a build that knows nothing of bare payloads, a carried
// session's stream packets go as datagrams, behind their channel, and the
// stream is read all the same: such a relay would pass on nothing that was
// sent to it bare.
func TestACarriedStreamGoesAsDatagramsWhereAHopTakesNoneBare(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := newCarriedChain(ctx, t, true)
	cli, app := carried(ctx, t, ch.port, ch.end)
	comesBack(t, app, "through the old relay")
	download(t, cli)
	if down, up, between := ch.port.cameBare.Load(), ch.wire.cameBare.Load(), ch.relay.passedBare.Load(); down+up+between != 0 {
		t.Fatalf("%d packets reached the client bare, %d the server, and the relay passed %d on bare: it takes none", down, up, between)
	}
}

// A VPN server that serves several clients over one TUN takes, beside those
// that reach it directly, the clients whose sessions a chain carries. Such a
// client is a client like the others: it is known by its own key, which the
// chain does not have, so what the server allows a key holds through the
// chain (an inner address that is not the key's is refused), and it may open
// streams. What the two ends are set to do to their wire -- error correction,
// obfuscation -- they leave to the hops for a carried session, both of them,
// or the handshake inside would not be read.
func TestAVPNServerTakesClientsThroughAChainAndDirectly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wire := Config{
		Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
		FEC: FECConfig{Enabled: true, MaxGen: 16, HARQ: true}, Obfs: true, Reorder: true,
	}
	chainKey := crypto.DerivePSK("the chain's key: its hops', and no client's")
	ownKey := crypto.DerivePSK("the key of the client that comes through the chain")
	sharedKey := crypto.DerivePSK("the key the server's other clients share")

	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
	defer close(dev.done)
	direct, last := udpListen(t), udpListen(t)
	defer direct.Close()
	defer last.Close()
	srvCfg := wire
	srvCfg.PSK, srvCfg.Streams = sharedKey, true
	srvCfg.Peers = []Peer{{Name: "through the chain", PSK: ownKey, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32")}}}
	srvCfg.Carried = &Carried{Conn: last, PSK: chainKey}
	srv := newMultiTunServerHub(direct, newTunHub(dev), srvCfg)
	srv.hubExternal = false // as NewMultiTunServer: this server runs the hub
	go srv.Run(ctx)

	hop := wire
	hop.PSK = chainKey
	mid := udpListen(t)
	defer mid.Close()
	go NewMiddle(mid, last.LocalAddr().(*net.UDPAddr), hop, hop).Run(ctx)
	port := NewCarryPort()
	if err := NewPacketClient(port, []*net.UDPAddr{mid.LocalAddr().(*net.UDPAddr)}, hop, 0).Start(ctx); err != nil {
		t.Fatalf("the chain's client: %v", err)
	}

	throughCfg := wire
	throughCfg.PSK = ownKey
	throughCfg.MaxWire, _ = CarriedSizes(0)
	through, throughApp := carried(ctx, t, port, throughCfg)
	directCfg := wire
	directCfg.PSK = sharedKey
	directApp := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	if err := NewPacketClient(directApp, []*net.UDPAddr{direct.LocalAddr().(*net.UDPAddr)}, directCfg, 0).Start(ctx); err != nil {
		t.Fatalf("the client that reaches the server directly: %v", err)
	}

	reaches := func(app *vpnPort, from string) bool {
		app.out <- ipPacket(from, "192.0.2.1")
		select {
		case pkt := <-dev.wrote:
			src, _, _ := innerIPs(pkt)
			return src.String() == from
		case <-time.After(2 * time.Second):
			return false
		}
	}
	if !reaches(throughApp, "10.9.0.2") {
		t.Fatal("a packet from the client through the chain, from its own inner address, did not reach the device")
	}
	if !reaches(directApp, "10.9.0.3") {
		t.Fatal("a packet from the client that reaches the server directly did not reach the device")
	}
	if reaches(throughApp, "10.9.0.9") {
		t.Fatal("the client through the chain sent from an inner address that is not its key's, and the server took it")
	}
	for addr, app := range map[string]*vpnPort{"10.9.0.2": throughApp, "10.9.0.3": directApp} {
		dev.reads <- ipPacket("192.0.2.1", addr)
		select {
		case pkt := <-app.in:
			if _, dst, _ := innerIPs(pkt); dst.String() != addr {
				t.Fatalf("the client at %s was given a packet for %v", addr, dst)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("what came back for %s did not reach its client", addr)
		}
	}
	if c, err := through.OpenStream("far.test:80"); err != nil {
		t.Fatalf("a stream from the client through the chain: %v", err)
	} else {
		c.Close()
	}

	// A client that brings a chain's client of its own, as the programs do.
	viaCfg := wire
	viaCfg.PSK = sharedKey
	viaCfg.MaxWire, _ = CarriedSizes(0)
	viaApp := &vpnPort{out: make(chan []byte, 8), in: make(chan []byte, 8)}
	if err := NewCarriedClientVia(viaApp, []*net.UDPAddr{mid.LocalAddr().(*net.UDPAddr)}, hop, viaCfg, 0).Start(ctx); err != nil {
		t.Fatalf("a client with a chain's client of its own: %v", err)
	}
	if !reaches(viaApp, "10.9.0.4") {
		t.Fatal("a packet from the client with a chain's client of its own did not reach the device")
	}
	cancel() // before the wires are closed under the servers
}

// A read of a carried wire that is under way ends when its deadline is moved
// to now, as a socket's does: it is how a client that has made its session
// again leaves the read of the old wire for the new one.
func TestACarriedWiresReadEndsWhenItsDeadlineIsMoved(t *testing.T) {
	c, err := NewCarryPort().dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(time.Minute))
	read := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 16))
		read <- err
	}()
	time.Sleep(50 * time.Millisecond) // the read is under way
	_ = c.SetReadDeadline(time.Now())
	select {
	case err := <-read:
		if !isTimeout(err) {
			t.Fatalf("the read ended with %v, want a timeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the read went on after its deadline was moved to now")
	}
}

// A carried session keeps no sizes clear of its own, whatever window its
// end was given: the hops keep their paths' sizes clear.
func TestACarriedSessionLeavesTheSizesToTheHops(t *testing.T) {
	cfg := Config{PSK: make([]byte, crypto.PSKSize), Win: sizing.Window{Lo: 576, Hi: 1200}, Policy: sizing.Auto}
	if c := NewCarriedClient(nil, NewCarryPort(), cfg, 0); c.cfg.Win != (sizing.Window{}) {
		t.Fatalf("the carried session shapes its datagrams to %+v; the hops are to", c.cfg.Win)
	}
}
