// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// tcpEcho is a TCP server that echoes and then half-closes; dials counts the
// connections made to it.
func tcpEcho(ctx context.Context, t testing.TB, dials *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
				_ = c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return ln.Addr().String()
}

// tcpSource is a TCP server that sends n bytes to whoever connects, then
// closes: a download, which the server's sending is not limited by the client
// in, as an echo's is.
func tcpSource(ctx context.Context, t testing.TB, n int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write(make([]byte, n))
			}()
		}
	}()
	return ln.Addr().String()
}

// streamPair runs a server taking streams (its dials all going to the echo
// server, or source.test to a 16 MB download) and a client, the two talking through tap when it is not nil.
// pairUDPIdle, when a test sets it before streamPair, is how long the pair's
// server lets a UDP flow sit idle. Only streamPair reads it, on the test's
// own goroutine: the server's goroutines read their server's field.
var pairUDPIdle time.Duration

func streamPair(ctx context.Context, t testing.TB, streams bool, tapLoss int) (*Client, *atomic.Int32) {
	t.Helper()
	var dials atomic.Int32
	echo := tcpEcho(ctx, t, &dials)
	source := tcpSource(ctx, t, 16<<20)
	cfg := Config{
		PSK:     crypto.DerivePSK("stream relay test pre-shared key, long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		Streams: streams,
		Logger:  testLogger(t),
	}
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	udpEcho := startEcho(ctx, t)
	srv.udpDial = func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", udpEcho.String())
	}
	srv.udpIdle = pairUDPIdle
	srv.streamDial = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "unreachable.test:1" {
			return nil, errors.New("no route")
		}
		var d net.Dialer
		if addr == "source.test:9" {
			return d.DialContext(ctx, "tcp", source)
		}
		return d.DialContext(ctx, "tcp", echo)
	}
	go srv.Run(ctx)
	target := srvConn.LocalAddr().(*net.UDPAddr)
	defer func(srv *Server) { servers[lastClient] = srv }(srv)
	if tapLoss > 0 {
		tc := udpListen(t)
		tap := &lossyTap{conn: tc, server: target, lossPct: tapLoss, rng: rand.New(rand.NewSource(7))}
		go tap.run(ctx)
		target = tc.LocalAddr().(*net.UDPAddr)
	}
	local := udpListen(t)
	t.Cleanup(func() { local.Close() })
	cfg.Streams = false // the client's side needs no setting
	cli := NewClient(local, target, cfg, 5*time.Second)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	lastClient = cli
	return cli, &dials
}

var (
	servers    = map[*Client]*Server{}
	lastClient *Client
)

// echoOver writes n random bytes into a stream and checks they all come back.
func echoOver(t *testing.T, c net.Conn, n int) {
	t.Helper()
	data := make([]byte, n)
	_, _ = crand.Read(data)
	go func() {
		_, _ = c.Write(data)
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read back %d of %d bytes: %v", len(got), n, err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("echo differs: %d bytes back of %d", len(got), n)
	}
}

func TestStreamsCarryTCPThroughALossyTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, dials := streamPair(ctx, t, true, 5)
	if !cli.StreamsAvailable() {
		t.Fatal("the server takes streams, but the session does not say so")
	}
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			c, err := cli.OpenStream("echo.test:7")
			if err != nil {
				t.Error(err)
				return
			}
			echoOver(t, c, (1+i)<<19)
		}(i)
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	if n := dials.Load(); n != 4 {
		t.Fatalf("the server made %d connections for 4 streams", n)
	}
}

func TestStreamsNeedTheServersConsent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, _ := streamPair(ctx, t, false, 0)
	if cli.StreamsAvailable() {
		t.Fatal("a server not set to take streams offered them")
	}
	if _, err := cli.OpenStream("echo.test:7"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("OpenStream on a server without streams: %v", err)
	}
}

// lines keeps what an end logged.
type lines struct {
	mu  sync.Mutex
	got []string
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.got = append(l.got, string(p))
	l.mu.Unlock()
	return len(p), nil
}

func (l *lines) said(what string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.got {
		if strings.Contains(s, what) {
			return true
		}
	}
	return false
}

// An end of 1.0.0-rc.2 and one of this build: the session comes up and
// carries packets, no stream is opened, and this build's end says which
// release its peer is, the client's with an error of its own.
func TestStreamsAreNotOpenedWithAnEndOfTheOldOnes(t *testing.T) {
	for _, oldServer := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		cfg := Config{
			PSK:     crypto.DerivePSK("stream relay test pre-shared key, long"),
			Win:     sizing.Window{Lo: 312, Hi: 532},
			MaxWire: 1452,
			Policy:  sizing.Auto,
			Idle:    30 * time.Second,
		}
		var serverSaid, clientSaid lines
		scfg := cfg
		scfg.Streams, scfg.oldStreams, scfg.Logger = true, oldServer, log.New(&serverSaid, "", 0)
		srvConn := udpListen(t)
		go NewServer(srvConn, startEcho(ctx, t), scfg).Run(ctx)
		ccfg := cfg
		ccfg.oldStreams, ccfg.Logger = !oldServer, log.New(&clientSaid, "", 0)
		local := udpListen(t)
		cli := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), ccfg, 5*time.Second)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("old server %v: client start: %v", oldServer, err)
		}
		if cli.StreamsAvailable() || cli.DatagramsAvailable() {
			t.Errorf("old server %v: streams are offered", oldServer)
		}
		_, err := cli.OpenStream("echo.test:7")
		_, errUDP := cli.OpenUDP("echo.test:7")
		if oldServer {
			if !errors.Is(err, ErrOldStreams) || !errors.Is(errUDP, ErrOldStreams) || !errors.Is(err, ErrNoStreams) {
				t.Errorf("a stream to a server of the old ones: %v, %v", err, errUDP)
			}
			if !clientSaid.said("1.0.0-rc.2") || serverSaid.said("1.0.0-rc.2") {
				t.Errorf("who said that the server is of the old ones: client %v, server %v", clientSaid.said("1.0.0-rc.2"), serverSaid.said("1.0.0-rc.2"))
			}
		} else {
			if !errors.Is(err, ErrNoStreams) || errors.Is(err, ErrOldStreams) {
				t.Errorf("a stream from a client of the old ones: %v", err)
			}
			if !serverSaid.said("1.0.0-rc.2") || clientSaid.said("1.0.0-rc.2") {
				t.Errorf("who said that the client is of the old ones: client %v, server %v", clientSaid.said("1.0.0-rc.2"), serverSaid.said("1.0.0-rc.2"))
			}
		}
		// Packets go on as before.
		app, err := net.DialUDP("udp4", nil, local.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		var n int
		for try := 0; try < 20 && n == 0; try++ {
			_, _ = app.Write([]byte("as a packet"))
			_ = app.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			n, _ = app.Read(buf)
		}
		if string(buf[:n]) != "as a packet" {
			t.Errorf("old server %v: a datagram through the tunnel came back as %q", oldServer, buf[:n])
		}
		app.Close()
		cancel()
		local.Close()
		srvConn.Close()
	}
}

// portsSeen is a server's socket that notes the ports its datagrams come from.
type portsSeen struct {
	*net.UDPConn
	mu    sync.Mutex
	ports map[int]bool
}

func (p *portsSeen) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := p.UDPConn.ReadFromUDP(b)
	if err == nil {
		p.mu.Lock()
		p.ports[addr.Port] = true
		p.mu.Unlock()
	}
	return n, addr, err
}

func (p *portsSeen) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ports)
}

// A client set to hop leaves its session for one from fresh ports every so
// often while it carries something, and what it carries does not notice: the
// streams go on, whole. One that carries nothing stays where it is.
func TestAClientHopsToFreshPortsUnderItsStreams(t *testing.T) {
	pair := func(ctx context.Context) (*Client, *portsSeen) {
		cfg := Config{
			PSK:     crypto.DerivePSK("stream relay test pre-shared key, long"),
			Win:     sizing.Window{Lo: 312, Hi: 532},
			MaxWire: 1452,
			Policy:  sizing.Auto,
			Idle:    30 * time.Second,
			Streams: true,
		}
		var dials atomic.Int32
		echo := tcpEcho(ctx, t, &dials)
		seen := &portsSeen{UDPConn: udpListen(t), ports: map[int]bool{}}
		t.Cleanup(func() { seen.Close() })
		srv := NewServer(seen, startEcho(ctx, t), cfg)
		srv.streamDial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", echo)
		}
		go srv.Run(ctx)
		cfg.Streams, cfg.Hop = false, 100*time.Millisecond // as often as a client will: a handshake under 1.5 s old is left alone
		local := udpListen(t)
		t.Cleanup(func() { local.Close() })
		cli := NewClient(local, seen.LocalAddr().(*net.UDPAddr), cfg, 5*time.Second)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("client start: %v", err)
		}
		return cli, seen
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	idle, idleSeen := pair(ctx)
	busy, busySeen := pair(ctx)
	_ = idle
	c, err := busy.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	long := make(chan struct{})
	go func() { // one stream open all the while, written a little at a time
		defer close(long)
		buf, back := make([]byte, 4096), make([]byte, 4096)
		for i := 0; i < 60; i++ {
			_, _ = crand.Read(buf)
			if _, err := c.Write(buf); err != nil {
				t.Errorf("the long stream, write %d: %v", i, err)
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, back); err != nil || !bytes.Equal(buf, back) {
				t.Errorf("the long stream, round %d: %v", i, err)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); { // and new ones, each whole
		s, err := busy.OpenStream("echo.test:7")
		if err != nil {
			t.Fatal(err)
		}
		echoOver(t, s, 128<<10)
		s.Close()
	}
	<-long
	if n := busySeen.count(); n < 3 {
		t.Errorf("a client set to hop, busy for six seconds, came from %d ports", n)
	}
	if n := idleSeen.count(); n != 1 {
		t.Errorf("a client that carried nothing came from %d ports", n)
	}
	t.Logf("ports the server saw: the busy client's %d, the idle one's %d", busySeen.count(), idleSeen.count())
}

// The machine's way to the server leaves from another address -- the network
// it was on is gone, another has taken its place -- and within a couple of
// seconds, not after five of silence, the client has a new session; a stream
// open across it goes on.
func TestAClientWhoseWayOutMovedHasANewSessionAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK:     crypto.DerivePSK("stream relay test pre-shared key, long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		Streams: true,
	}
	var dials atomic.Int32
	echo := tcpEcho(ctx, t, &dials)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	srv.streamDial = func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", echo)
	}
	go srv.Run(ctx)
	var moved atomic.Bool
	cfg.Streams = false
	cfg.wayOutOf = func(*net.UDPAddr) (net.IP, error) {
		if moved.Load() {
			return net.IPv4(192, 0, 2, 2), nil
		}
		return net.IPv4(192, 0, 2, 1), nil
	}
	local := udpListen(t)
	t.Cleanup(func() { local.Close() })
	cli := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), cfg, 5*time.Second)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	session := func() uint32 {
		cli.mu.Lock()
		defer cli.mu.Unlock()
		return cli.link.ID()
	}
	c, err := cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	round := func(what string) {
		t.Helper()
		buf, back := make([]byte, 8192), make([]byte, 8192)
		_, _ = crand.Read(buf)
		if _, err := c.Write(buf); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, back); err != nil || !bytes.Equal(buf, back) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	round("before the way out moved")
	first := session()
	time.Sleep(2200 * time.Millisecond) // the way out stays, and so does the session
	if session() != first {
		t.Fatal("a new session was made with the way out where it was")
	}
	moved.Store(true)
	began := time.Now()
	for session() == first && time.Since(began) < 4*time.Second {
		time.Sleep(20 * time.Millisecond)
	}
	if session() == first {
		t.Fatal("four seconds after the way out moved the session is the old one")
	}
	t.Logf("a new session %v after the way out moved", time.Since(began).Round(10*time.Millisecond))
	round("after the way out moved")
	second := session()
	time.Sleep(2200 * time.Millisecond) // and it is not made again for the same move
	if session() != second {
		t.Fatal("another session was made though the way out had not moved again")
	}
}

// A target the server cannot reach resets the stream.
func TestStreamToAnUnreachableTargetIsReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, _ := streamPair(ctx, t, true, 0)
	c, err := cli.OpenStream("unreachable.test:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read from a stream whose target was unreachable: %v", err)
	}
}

// A re-handshake to the same server keeps the streams open: the stream
// connection outlives the session.
func TestStreamsSurviveARehandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, dials := streamPair(ctx, t, true, 0)
	c, err := cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 64<<10)
	_, _ = crand.Read(first)
	if _, err := c.Write(first); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(first))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, first) {
		t.Fatalf("before the re-handshake: %v", err)
	}
	cli.mu.Lock()
	before := cli.link.ID()
	cli.mu.Unlock()
	cli.hsMu.Lock()
	err = cli.handshake()
	cli.hsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	cli.mu.Lock()
	after := cli.link.ID()
	cli.mu.Unlock()
	if after == before {
		t.Fatal("the handshake kept the session")
	}
	time.Sleep(2500 * time.Millisecond) // the old session's grace is over: only the new one carries anything
	defer func() {
		if t.Failed() {
			t.Logf("client: %s", cli.streams.conn.Dump())
			srv := servers[cli]
			srv.streamMu.Lock()
			for _, st := range srv.streamConns {
				t.Logf("server (session %d): %s", st.cur.Load().link.ID(), st.conn.Dump())
			}
			srv.streamMu.Unlock()
		}
	}()
	echoOver(t, c, 256<<10)
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d connections to the target: the stream was opened again", n)
	}
}

// testLogger logs to t for as long as the test runs. What goroutines it
// started log after it has finished -- a stream connection at a server whose
// sockets the test has closed, saying its sends failed -- is dropped: a test
// that has completed takes no more of it (the race detector caught one).
func testLogger(t testing.TB) *log.Logger {
	w := &testWriter{t: t}
	t.Cleanup(func() {
		w.mu.Lock()
		w.done = true
		w.mu.Unlock()
	})
	return log.New(w, "", log.Lmicroseconds)
}

type testWriter struct {
	t    testing.TB
	mu   sync.Mutex
	done bool
}

func (w *testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.done {
		w.t.Log(string(bytes.TrimRight(p, "\n")))
	}
	return len(p), nil
}

func TestStreamTargetsRefuseTheServersOwnAddresses(t *testing.T) {
	for _, a := range []string{"127.0.0.1:80", "[::1]:22", "0.0.0.0:80", "169.254.1.1:80", "[fe80::1]:80", "224.0.0.1:80", "[::ffff:127.0.0.1]:80"} {
		if err := refuseLocalTarget("tcp", a, nil); err == nil {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"10.1.2.3:443", "192.168.1.1:80", "8.8.8.8:53", "[2001:db8::1]:443"} {
		if err := refuseLocalTarget("tcp", a, nil); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := (&Server{}).dialTarget("tcp")(context.Background(), ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("the default dialer connected to the server's loopback")
	}
	// A dialer the server is given is asked in its place, for what was asked.
	theirs := errors.New("the answer of the dialer given")
	given := &Server{cfg: Config{Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "udp" || addr != "192.0.2.80:53" {
			return nil, fmt.Errorf("asked for %s %s", network, addr)
		}
		return nil, theirs
	}}}
	if c, err := given.dialTarget("udp")(context.Background(), "192.0.2.80:53"); err != theirs {
		t.Fatalf("a server given a dialer: %v, %v; want that dialer's answer", c, err)
	}
}

// Right after a re-handshake the new session's datagrams are read at once, not
// after the read still waiting on the old wire gives up.
func TestNewSessionIsReadAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, _ := streamPair(ctx, t, true, 0)
	c, err := cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	ping := func() time.Duration {
		start := time.Now()
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	ping()
	for i := 0; i < 5; i++ {
		ping() // the last datagram has just arrived: the next read waits its full deadline
		cli.hsMu.Lock()
		err := cli.handshake()
		cli.hsMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if d := ping(); d > 500*time.Millisecond {
			t.Fatalf("round %d: the first echo after a re-handshake took %v", i, d)
		}
	}
}

// A client that comes back (a new stream connection from the same address)
// finds the server remembering its path: the new connection starts from it.
func TestStreamsResumeFromTheRememberedPath(t *testing.T) {
	old := pathMemoryEvery
	const every = 1500 * time.Millisecond
	pathMemoryEvery = every
	defer func() { pathMemoryEvery = old }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, _ := streamPair(ctx, t, true, 0)
	srv := servers[cli]
	opened := time.Now()
	c, err := cli.OpenStream("source.test:9")
	if err != nil {
		t.Fatal(err)
	}
	// A download, enough for the server's sending to measure the path: an
	// echo's server sends only as fast as the client does, and on a Linux
	// loopback never saw its pipe full.
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	if n, err := io.Copy(io.Discard, c); err != nil || n != 16<<20 {
		t.Fatalf("downloaded %d bytes: %v", n, err)
	}
	// The measures are kept at the first tick after the download, as they are
	// then: not a tick later, as they were at the tick before.
	ticks := time.Since(opened)/every + 1
	time.Sleep(time.Until(opened.Add(ticks*every + 400*time.Millisecond)))
	srv.streamMu.Lock()
	remembered := len(srv.pathMem)
	srv.streamMu.Unlock()
	if remembered != 3 {
		t.Fatalf("%d paths remembered at the first tick after a transfer (%d ticks of %v after the connection opened), want 1 at 3 widths", remembered, ticks, every)
	}

	// The same client address, a new stream connection: what became of the memory.
	cli.closeStreams()
	c2, err := cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	echoOver(t, c2, 2<<20)
	srv.streamMu.Lock()
	var outcomes []string
	for _, st := range srv.streamConns {
		if o := st.conn.Stats().Resume; o != "" {
			outcomes = append(outcomes, o)
		}
	}
	srv.streamMu.Unlock()
	if len(outcomes) == 0 {
		t.Fatal("the new stream connection was not given the remembered path")
	}
	t.Logf("resume: %v", outcomes)
}

// UDP goes as datagrams on a stream: the server keeps a socket to the target
// and what the target sends back comes back; a flow idle for udpFlowIdle is
// closed, and the client reads its end.
func TestUDPGoesAsDatagrams(t *testing.T) {
	pairUDPIdle = 400 * time.Millisecond
	defer func() { pairUDPIdle = 0 }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, _ := streamPair(ctx, t, true, 0)
	if !cli.DatagramsAvailable() {
		t.Fatal("the server takes streams, but the session carries no datagrams")
	}
	f, err := cli.OpenUDP("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := f.SendDatagram([]byte(fmt.Sprintf("datagram %d", i))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	got := map[string]bool{}
	for len(got) < 50 {
		_ = f.SetReadDeadline(time.Now().Add(2 * time.Second))
		p, err := f.ReadDatagram()
		if err != nil {
			t.Fatalf("%d of 50 echoed: %v", len(got), err)
		}
		got[string(p)] = true
	}
	// Idle: the server closes the flow, and this end reads that.
	start := time.Now()
	_ = f.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := f.ReadDatagram(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the flow went idle: %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("an idle flow was closed after %v", took)
	}
}
