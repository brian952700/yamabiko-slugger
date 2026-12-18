// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

// chanApp is an in-memory appPort for tests: push a datagram on `in`, read what
// the transport delivers back on `out`.
type chanApp struct {
	in  chan []byte
	out chan []byte
}

func (a *chanApp) ReadPacket() ([]byte, error) {
	select {
	case p := <-a.in:
		return p, nil
	case <-time.After(500 * time.Millisecond):
		return nil, errUpTimeout // lets the loop re-check ctx
	}
}
func (a *chanApp) WritePacket(p []byte) error {
	a.out <- append([]byte(nil), p...)
	return nil
}
func (a *chanApp) Close() error { return nil }

type trackingListener struct {
	net.Listener
	accepted chan net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- c
	}
	return c, err
}

// TestStreamTransportEcho runs the TCP/stream fallback end-to-end: a client and
// server over a loopback TCP connection, datagrams echoed through the upstream,
// including a payload large enough to be fragmented.
func TestStreamTransportEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("stream transport test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
	echo := startEcho(ctx, t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go NewStreamServer(ln, echo, cfg).Run(ctx)

	app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	cli := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), cfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("stream client start: %v", err)
	}

	for _, n := range []int{1, 50, 500, 533, 1500, 8000} { // 533/8000 force pad/split
		msg := make([]byte, n)
		for i := range msg {
			msg[i] = byte(i*7 + n)
		}
		app.in <- msg
		select {
		case got := <-app.out:
			if !bytes.Equal(got, msg) {
				t.Errorf("n=%d echo mismatch: got %d bytes", n, len(got))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("n=%d: no echo within 3s", n)
		}
	}
}

func TestStreamClientSwitchCurrentExitIsNoop(t *testing.T) {
	c := &StreamClient{}
	if err := c.SwitchTo(0); err != nil {
		t.Fatalf("SwitchTo(0): %v", err)
	}
	if err := c.SwitchTo(1); err == nil {
		t.Fatal("SwitchTo(1) unexpectedly succeeded on a single-exit stream client")
	}
}

func TestStreamClientRejectsMissingDependencies(t *testing.T) {
	if err := (&StreamClient{}).Start(context.Background()); err == nil {
		t.Fatal("Start accepted a nil application and dialer")
	}
	c := &StreamClient{app: &chanApp{in: make(chan []byte), out: make(chan []byte)}}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start accepted a nil dialer")
	}
	if c.started.Load() {
		t.Fatal("validation failure consumed the stream client's one-shot Start")
	}
	if err := (&StreamServer{}).Run(context.Background()); err == nil {
		t.Fatal("Run accepted a nil listener")
	}
}

func TestStreamClientReconnectsAfterConnectionLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("stream reconnect test pre-shared key, long enough"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second,
	}
	echo := startEcho(ctx, t)
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	ln := &trackingListener{Listener: base, accepted: make(chan net.Conn, 4)}
	go NewStreamServer(ln, echo, cfg).Run(ctx)

	app := &chanApp{in: make(chan []byte, 8), out: make(chan []byte, 8)}
	client := NewStreamClient(app, StreamDialer(base.Addr().String(), nil), cfg)
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var first net.Conn
	select {
	case first = <-ln.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept initial stream")
	}
	app.in <- []byte("before")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("before")) {
			t.Fatalf("initial echo = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("initial stream did not echo")
	}
	_ = first.Close()
	select {
	case <-ln.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("client did not reconnect")
	}
	app.in <- []byte("after")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("after")) {
			t.Fatalf("post-reconnect echo = %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reconnected stream did not echo")
	}
}

func TestStreamHubSlowPeerDoesNotBlockOtherClients(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 4), wrote: make(chan []byte, 4), done: make(chan struct{})}
	hub := newTunHub(dev)
	serverConn, clientConn := net.Pipe()
	cfg := probeCfg()
	srv := newStreamServerHub(nil, hub, cfg)
	serveDone, hubDone := make(chan struct{}), make(chan struct{})
	go func() { srv.serve(ctx, serverConn); close(serveDone) }()
	go func() { _ = hub.run(ctx); close(hubDone) }()
	defer func() {
		cancel()
		clientConn.Close()
		serverConn.Close()
		close(dev.done)
		<-serveDone
		<-hubDone
	}()
	cli := NewStreamClient(nil, func(context.Context) (net.Conn, error) { return clientConn, nil }, cfg)
	session, err := cli.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wires, err := session.link.Encode(ipPacket("10.9.0.2", "1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if err := session.sc.WriteMsg(w); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-dev.wrote:
	case <-time.After(time.Second):
		t.Fatal("client did not register")
	}
	fast := make(chan []byte, 1)
	hub.register(netip.MustParseAddr("10.9.0.3"), "fast", func(p []byte) { fast <- p })
	// This stream peer stops reading completely. Its first reply blocks a
	// synchronous net.Pipe write, but another client's reply must still pass.
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.2")
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.3")
	select {
	case <-fast:
	case <-time.After(time.Second):
		t.Fatal("slow stream peer blocked the shared TUN reader")
	}
}

func TestStreamClientHandshakeWriteHasDefaultTimeout(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close() // peer never reads the client hello
	cli := NewStreamClient(nil, func(context.Context) (net.Conn, error) { return a, nil }, probeCfg())
	done := make(chan error, 1)
	go func() { _, err := cli.connect(context.Background()); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("silent peer completed handshake")
		}
	case <-time.After(streamHandshakeTimeout + 2*time.Second):
		t.Fatal("handshake write exceeded default timeout")
	}
}

func TestStreamServerHandshakeWriteHasDefaultTimeout(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cfg := probeCfg()
	done := make(chan struct{})
	go func() { NewStreamServer(nil, nil, cfg).serve(context.Background(), a); close(done) }()
	init, err := crypto.NewInitiator(cfg.PSK)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if err := streamconn.New(b, maxDatagram).WriteMsg(hello); err != nil {
		t.Fatal(err)
	}
	// A valid peer that never reads the response cannot occupy a handler forever.
	select {
	case <-done:
	case <-time.After(streamHandshakeTimeout + 2*time.Second):
		t.Fatal("server handshake write exceeded default timeout")
	}
}

func TestMarkIPv4ECN(t *testing.T) {
	ipChecksum := func(h []byte) uint16 {
		var sum uint32
		for i := 0; i < 20; i += 2 {
			if i == 10 {
				continue
			}
			sum += uint32(h[i])<<8 | uint32(h[i+1])
		}
		for (sum >> 16) != 0 {
			sum = (sum & 0xFFFF) + (sum >> 16)
		}
		return ^uint16(sum)
	}
	makeHdr := func(tos byte) []byte {
		h := []byte{
			0x45, tos, 0x05, 0x00, 0x12, 0x34, 0x40, 0x00, 64, 6, 0, 0,
			10, 9, 0, 1, 10, 9, 0, 2,
		}
		cs := ipChecksum(h)
		h[10], h[11] = byte(cs>>8), byte(cs)
		return h
	}
	// Not-ECT packet must not be modified.
	p0 := makeHdr(0x00)
	if markIPv4ECN(p0) {
		t.Fatal("Not-ECT packet should return false")
	}
	if p0[1] != 0x00 {
		t.Fatalf("Not-ECT TOS mutated to 0x%02x", p0[1])
	}
	// ECT(0) -> CE with exact RFC 1624 header checksum.
	p1 := makeHdr(0x02)
	if !markIPv4ECN(p1) {
		t.Fatal("ECT(0) packet should return true")
	}
	if p1[1]&0x03 != 0x03 {
		t.Fatalf("expected CE bits, got 0x%02x", p1[1])
	}
	gotSum := uint16(p1[10])<<8 | uint16(p1[11])
	wantSum := ipChecksum(p1)
	if gotSum != wantSum {
		t.Fatalf("incremental checksum mismatch: got 0x%04x, want 0x%04x", gotSum, wantSum)
	}
	// ECT(1) with DSCP bits preserved -> CE with exact checksum.
	p2 := makeHdr(0x29)
	if !markIPv4ECN(p2) || p2[1] != 0x2B {
		t.Fatalf("ECT(1) mark failed: tos=0x%02x", p2[1])
	}
	if got := uint16(p2[10])<<8 | uint16(p2[11]); got != ipChecksum(p2) {
		t.Fatalf("ECT(1) checksum mismatch: got 0x%04x, want 0x%04x", got, ipChecksum(p2))
	}
}
