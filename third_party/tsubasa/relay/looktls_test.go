// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// fakeTCPSite is a TCP server standing for the look's real site: once a
// connection has sent something it answers "site:", and then every byte it is
// sent, in whatever pieces they come.
func fakeTCPSite(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				greeted := false
				for {
					n, err := c.Read(buf)
					if n > 0 {
						out := buf[:n]
						if !greeted {
							greeted, out = true, append([]byte("site:"), out...)
						}
						if _, werr := c.Write(out); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func lookStreamConfig(psk []byte, look string) Config {
	return Config{PSK: psk, Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second, Look: look}
}

// A stream under the look carries a tunnel: the session comes of the look's
// handshake, with its post-quantum keys, and datagrams of every size cross and
// come back. Either name of the look gives a stream the TLS one, since a server
// named "quic" for its UDP port takes TCP connections too.
func TestStreamUnderTheTLSLook(t *testing.T) {
	psk := crypto.DerivePSK("tls look stream test pre-shared key, long enough")
	for _, tc := range []struct{ server, client string }{{"quic", "tls"}, {"tls", "quic"}} {
		ctx, cancel := context.WithCancel(context.Background())
		echo := startEcho(ctx, t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		scfg := lookStreamConfig(psk, tc.server)
		scfg.LookTarget = fakeTCPSite(t)
		go NewStreamServer(ln, echo, scfg).Run(ctx)

		ccfg := lookStreamConfig(psk, tc.client)
		ccfg.LookName = "www.example.org"
		app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
		cli := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), ccfg)
		// What connect returns is the session Start runs: it has its post-quantum
		// keys from the look's handshake, with no exchange after.
		sess, err := cli.connect(ctx)
		if err != nil || !sess.link.Secured() {
			t.Fatalf("server %q, client %q: %v, post-quantum keys %v", tc.server, tc.client, err, err == nil && sess.link.Secured())
		}
		sess.conn.Close()
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("server %q, client %q: %v", tc.server, tc.client, err)
		}
		for _, n := range []int{1, 500, 533, 1500, 8000} {
			msg := bytes.Repeat([]byte{byte(n)}, n)
			app.in <- msg
			select {
			case got := <-app.out:
				if !bytes.Equal(got, msg) {
					t.Fatalf("%d bytes came back as %d other bytes", n, len(got))
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("%d bytes did not come back", n)
			}
		}
		cancel()
		ln.Close()
	}
}

// What the client puts on the wire under the look is TLS records and nothing
// else: a hello, then a ChangeCipherSpec, then application data, each record's
// length matching what follows.
func TestStreamUnderTheTLSLookSendsOnlyRecords(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := crypto.DerivePSK("tls look records test pre-shared key, long enough")
	echo := startEcho(ctx, t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go NewStreamServer(ln, echo, lookStreamConfig(psk, "quic")).Run(ctx)

	// A tap between the client and the server that keeps what the client sends.
	tap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Close()
	sent := make(chan []byte, 256)
	go func() {
		c, err := tap.Accept()
		if err != nil {
			return
		}
		s, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(c, s) }()
		buf := make([]byte, 32<<10)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				sent <- append([]byte(nil), buf[:n]...)
				if _, werr := s.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	ccfg := lookStreamConfig(psk, "tls")
	ccfg.LookName = "www.example.org"
	app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	cli := NewStreamClient(app, StreamDialer(tap.Addr().String(), nil), ccfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		app.in <- bytes.Repeat([]byte{0}, 700) // zeroes: anything that left them readable would show
		select {
		case <-app.out:
		case <-time.After(3 * time.Second):
			t.Fatal("no echo")
		}
	}
	var wire []byte
	for done := false; !done; {
		select {
		case b := <-sent:
			wire = append(wire, b...)
		case <-time.After(200 * time.Millisecond):
			done = true
		}
	}
	var types []byte
	for at := 0; at < len(wire); {
		if len(wire)-at < 5 || wire[at+1] != 3 {
			t.Fatalf("at byte %d of %d the client's bytes are not a record", at, len(wire))
		}
		n := int(wire[at+3])<<8 | int(wire[at+4])
		if at+5+n > len(wire) {
			t.Fatalf("a record of %d bytes at %d runs past the %d sent", n, at, len(wire))
		}
		if wire[at] == 23 && n >= 64 && bytes.Contains(wire[at+5:at+5+n], make([]byte, 16)) {
			t.Fatal("sixteen zero bytes in a row inside an application-data record")
		}
		types = append(types, wire[at])
		at += 5 + n
	}
	if len(types) < 6 || types[0] != 22 || types[1] != 20 || strings.Trim(string(types[2:]), "\x17") != "" {
		t.Fatalf("record types %v; want a hello, a ChangeCipherSpec, then application data only", types)
	}
}

// Whoever opens a connection any other way talks to the site: a stranger, a
// client with another password, and a client whose key the server refuses.
// None of them takes the single-client server's one place, and a client of the
// server's own still gets in while they are connected.
func TestStreamUnderTheTLSLookCarriesStrangersToTheSite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	good := crypto.DerivePSK("tls look strangers test pre-shared key, long enough")
	refused := crypto.DerivePSK("tls look refused test pre-shared key, long enough")
	echo := startEcho(ctx, t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	scfg := lookStreamConfig(good, "quic")
	scfg.LookTarget = fakeTCPSite(t)
	scfg.Peers = []Peer{{Name: "gone", PSK: refused, Refuse: "revoked"}}
	srv := NewStreamServer(ln, echo, scfg)
	srv.single = make(chan struct{}, 1)
	go srv.Run(ctx)

	// A stranger that sends something which is no TLS, and stays connected.
	stranger, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	_ = stranger.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := stranger.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("site:GET / HTTP/1.1\r\n\r\n"))
	if _, err := io.ReadFull(stranger, got); err != nil || string(got) != "site:GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("the stranger read %q, %v; want the site's answer to all it sent", got, err)
	}

	// Clients that are not served see the site's answer where the server's
	// would be, which is no handshake of ours: they fail, and get no session.
	for name, psk := range map[string][]byte{"another password": crypto.DerivePSK("tls look wrong test pre-shared key, long enough"), "a refused key": refused} {
		ccfg := lookStreamConfig(psk, "tls")
		ccfg.LookName = "www.example.org"
		cctx, ccancel := context.WithTimeout(ctx, 3*time.Second)
		cli := NewStreamClient(&chanApp{in: make(chan []byte, 1), out: make(chan []byte, 1)}, StreamDialer(ln.Addr().String(), nil), ccfg)
		err := cli.Start(cctx)
		ccancel()
		if err == nil {
			t.Fatalf("%s: a session", name)
		}
	}

	// With the stranger still connected, the server's own client is served.
	ccfg := lookStreamConfig(good, "tls")
	ccfg.LookName = "www.example.org"
	app := &chanApp{in: make(chan []byte, 1), out: make(chan []byte, 1)}
	cli := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), ccfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("the server's own client, with a stranger connected: %v", err)
	}
	app.in <- []byte("through")
	select {
	case got := <-app.out:
		if string(got) != "through" {
			t.Fatalf("echo %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no echo")
	}
}

// A datagram end has no TLS look: it says so instead of running bare.
func TestDatagramEndsRefuseTheTLSLook(t *testing.T) {
	cfg := lookStreamConfig(crypto.DerivePSK("tls look datagram test pre-shared key, long enough"), "tls")
	cfg.LookName = "www.example.org"
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := NewServer(conn, conn.LocalAddr().(*net.UDPAddr), cfg).Run(ctx); err != errLookNeedsStream {
		t.Fatalf("a UDP server with the TLS look: %v", err)
	}
	cli := NewPacketClient(&chanApp{in: make(chan []byte, 1), out: make(chan []byte, 1)}, []*net.UDPAddr{conn.LocalAddr().(*net.UDPAddr)}, cfg, 0)
	if err := cli.Start(ctx); err != errLookNeedsStream {
		t.Fatalf("a UDP client with the TLS look: %v", err)
	}
}

// tlsSite is a real TLS server, this language's own, standing for the look's
// site. It offers the hybrid key exchange, or only the classical one.
func tlsSite(t *testing.T, hybrid bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	curves := []tls.CurveID{tls.X25519}
	if hybrid {
		curves = []tls.CurveID{tls.X25519MLKEM768}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, CurvePreferences: curves})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return net.JoinHostPort("localhost", port)
}

// logSink keeps what a server logs.
type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(p))
	return len(p), nil
}

func (l *logSink) has(part string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, part) {
			return true
		}
	}
	return false
}

// A server asks its look's site what it answers a browser's hello. From a site
// that answers with the hybrid key exchange it takes the shape of its own
// answers, record for record; and a tunnel through such an answer works, the
// junk that fills its last records being discarded. Of a site that does not
// answer with that exchange it warns, since its own answers cannot resemble it.
func TestStreamServerTakesItsSitesShape(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := crypto.DerivePSK("tls look site test pre-shared key, long enough")
	echo := startEcho(ctx, t)

	site := tlsSite(t, true)
	var logs logSink
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	scfg := lookStreamConfig(psk, "quic")
	scfg.LookTarget, scfg.Logger = site, log.New(&logs, "", 0)
	go NewStreamServer(ln, echo, scfg).Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for !logs.has("this server's answers take that shape") {
		if time.Now().After(deadline) {
			t.Fatalf("the server never said it had its site's shape; it logged %q", logs.lines)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// What the site itself answers, asked the way the server asks.
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := net.Dial("tcp", site)
	if err != nil {
		t.Fatal(err)
	}
	want, err := mimic.ProbeSiteTLS(sc, tmpl, "localhost", 300*time.Millisecond)
	sc.Close()
	if err != nil || !want.Hybrid || len(want.Flight) < 3 {
		t.Fatalf("the site: %+v, %v", want, err)
	}

	// A client's session through a tap: the server's first records are the site's.
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	tap := &readTap{Conn: raw}
	if _, _, err := mimic.TLSClientHandshake(tap, tmpl, psk, "localhost"); err != nil {
		t.Fatal(err)
	}
	need := 5 + want.Hello + 6 // the ServerHello and the ChangeCipherSpec
	for _, n := range want.Flight {
		need += 5 + n + 4 // a record of the site's may differ by a byte or two
	}
	_ = raw.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for buf := make([]byte, 4096); len(tap.read) < need; {
		if _, err := tap.Read(buf); err != nil {
			break
		}
	}
	var sizes []int
	for b := tap.read; len(b) >= 5 && 5+(int(b[3])<<8|int(b[4])) <= len(b) && len(sizes) < 2+len(want.Flight); {
		n := int(b[3])<<8 | int(b[4])
		sizes = append(sizes, n)
		b = b[5+n:]
	}
	if len(sizes) != 2+len(want.Flight) || sizes[0] != want.Hello || sizes[1] != 1 {
		t.Fatalf("the server's records %v; the site's ServerHello %d and flight %v", sizes, want.Hello, want.Flight)
	}
	for i, n := range want.Flight {
		if d := sizes[2+i] - n; d < -4 || d > 4 {
			t.Fatalf("the server's records %v; the site's flight %v", sizes[2:], want.Flight)
		}
	}

	// And a tunnel under such an answer carries datagrams.
	ccfg := lookStreamConfig(psk, "tls")
	ccfg.LookName = "localhost"
	app := &chanApp{in: make(chan []byte, 1), out: make(chan []byte, 1)}
	if err := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), ccfg).Start(ctx); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 700, 3000} {
		app.in <- bytes.Repeat([]byte{byte(n)}, n)
		select {
		case got := <-app.out:
			if len(got) != n {
				t.Fatalf("%d bytes came back as %d", n, len(got))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%d bytes did not come back", n)
		}
	}

	// A site without the hybrid exchange: the server says its answers cannot
	// resemble that site's.
	var logs2 logSink
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	scfg2 := lookStreamConfig(psk, "quic")
	scfg2.LookTarget, scfg2.Logger = tlsSite(t, false), log.New(&logs2, "", 0)
	go NewStreamServer(ln2, echo, scfg2).Run(ctx)
	deadline = time.Now().Add(5 * time.Second)
	for !logs2.has("does not answer with the post-quantum key exchange") {
		if time.Now().After(deadline) {
			t.Fatalf("no warning about a site without the hybrid exchange; the server logged %q", logs2.lines)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if logs2.has("take that shape") {
		t.Fatal("the server took the shape of a site it cannot resemble")
	}
}

// readTap keeps what is read from a connection.
type readTap struct {
	net.Conn
	read []byte
}

func (c *readTap) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read = append(c.read, p[:n]...)
	return n, err
}

// Junk for a record of any size is whole messages in the stream's framing, to
// the byte: a reader takes them one by one and is left with nothing over.
func TestStreamJunkIsWholeMessages(t *testing.T) {
	if streamJunk(0) != nil || streamJunk(1) != nil {
		t.Fatal("junk for a record no message fits")
	}
	for n := 2; n <= 6000; n++ {
		b := streamJunk(n)
		if len(b) != n {
			t.Fatalf("junk for %d bytes is %d", n, len(b))
		}
		for at := 0; at < n; {
			if n-at < 2 {
				t.Fatalf("junk for %d bytes ends with %d bytes that are no message", n, n-at)
			}
			m := int(b[at])<<8 | int(b[at+1])
			if m > maxDatagram || at+2+m > n {
				t.Fatalf("junk for %d bytes: a message of %d at %d", n, m, at)
			}
			at += 2 + m
		}
	}
}
