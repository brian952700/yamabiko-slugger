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
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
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

func testLogger(t testing.TB) *log.Logger {
	return log.New(testWriter{t}, "", log.Lmicroseconds)
}

type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(bytes.TrimRight(p, "\n")))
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
	if c, err := dialStreamTarget(context.Background(), ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("the default dialer connected to the server's loopback")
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

func TestServerSendBufferDynamicScaling(t *testing.T) {
	// Low-RAM host (GOMEMLIMIT <= 256 MiB): 1-2 -> 4M, 3-4 -> 2M, >=5 -> 1M.
	for _, lim := range []int64{180 << 20, 256 << 20} {
		for _, tc := range []struct{ streams, want int }{
			{1, 4 << 20}, {2, 4 << 20},
			{3, 2 << 20}, {4, 2 << 20},
			{5, 1 << 20}, {16, 1 << 20},
		} {
			if got := serverSendBuffer(lim, tc.streams); got != tc.want {
				t.Errorf("memLimit=%dMiB streams=%d: got %d, want %d", lim>>20, tc.streams, got, tc.want)
			}
		}
	}
	// High-RAM / unlimited host: 1-4 -> 6M, >=5 -> 4M.
	for _, lim := range []int64{-1, 0, 512 << 20, 768 << 20} {
		for _, tc := range []struct{ streams, want int }{
			{1, 6 << 20}, {4, 6 << 20},
			{5, 4 << 20}, {16, 4 << 20},
		} {
			if got := serverSendBuffer(lim, tc.streams); got != tc.want {
				t.Errorf("memLimit=%d streams=%d: got %d, want %d", lim, tc.streams, got, tc.want)
			}
		}
	}
}

// Two stream tokens arriving on different UDP paths (path 0 and path 1) of one
// multipath session receive their server replies pinned back to those exact paths.
func TestServerPinsStreamRepliesToInboundPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dials atomic.Int32
	echo := tcpEcho(ctx, t, &dials)
	cfg := Config{
		PSK:     crypto.DerivePSK("path-pinned-stream-test-key-long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		Streams: true,
		NoPQ:    true,
		Logger:  testLogger(t),
	}
	srvConn := udpListen(t)
	defer srvConn.Close()
	srv := NewServer(srvConn, startEcho(ctx, t), cfg)
	srv.streamDial = func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", echo)
	}
	go srv.Run(ctx)

	srvAddr := srvConn.LocalAddr().(*net.UDPAddr)
	c0, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c0.Close()
	c1, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	init, err := cfg.newInitiator()
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c0.Write(hello); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxDatagram)
	_ = c0.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c0.Read(buf)
	if err != nil {
		t.Fatalf("handshake read: %v", err)
	}
	sess, err := init.Finish(buf[:n])
	if err != nil {
		t.Fatalf("handshake finish: %v", err)
	}
	cl, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	cl.OpenPaths(2)

	const tok0, tok1 uint32 = 0x1001, 0x2002
	var tok0On0, tok0On1, tok1On0, tok1On1 atomic.Int64

	sc0 := rstream.New(rstream.Config{
		Client:    true,
		MaxPacket: cl.MaxStreamPayload,
		Send: func(p []byte) error {
			w, err := cl.EncodeStreamOn(0, tok0, p)
			if err != nil {
				return err
			}
			_, err = c0.Write(w)
			return err
		},
	})
	defer sc0.Close()
	sc1 := rstream.New(rstream.Config{
		Client:    true,
		MaxPacket: cl.MaxStreamPayload,
		Send: func(p []byte) error {
			w, err := cl.EncodeStreamOn(1, tok1, p)
			if err != nil {
				return err
			}
			_, err = c1.Write(w)
			return err
		},
	})
	defer sc1.Close()

	readLoop := func(sock *net.UDPConn, sockIdx uint8) {
		rb := make([]byte, maxDatagram)
		for {
			_ = sock.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			rn, err := sock.Read(rb)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			evs, path, err := cl.DecodeOn(rb[:rn])
			if err != nil {
				continue
			}
			for _, ev := range evs {
				if ev.Type != link.EventStream {
					continue
				}
				switch ev.Token {
				case tok0:
					if sockIdx == 0 && path == 0 {
						tok0On0.Add(1)
					} else {
						tok0On1.Add(1)
					}
					sc0.Receive(ev.Data)
				case tok1:
					if sockIdx == 1 && path == 1 {
						tok1On1.Add(1)
					} else {
						tok1On0.Add(1)
					}
					sc1.Receive(ev.Data)
				}
			}
		}
	}
	go readLoop(c0, 0)
	go readLoop(c1, 1)

	s0, err := sc0.Open("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	s1, err := sc1.Open("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{}, 2)
	go func() { echoOver(t, s0, 256<<10); done <- struct{}{} }()
	go func() { echoOver(t, s1, 256<<10); done <- struct{}{} }()
	<-done
	<-done

	if tok0On0.Load() == 0 || tok0On1.Load() != 0 {
		t.Fatalf("token0 replies: on path0=%d, wrong=%d (want >0, 0)", tok0On0.Load(), tok0On1.Load())
	}
	if tok1On1.Load() == 0 || tok1On0.Load() != 0 {
		t.Fatalf("token1 replies: on path1=%d, wrong=%d (want >0, 0)", tok1On1.Load(), tok1On0.Load())
	}
}
