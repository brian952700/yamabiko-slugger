// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// tcpPair is the two ends of a TCP connection over the loopback.
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("no connection accepted")
	}
	deadline := time.Now().Add(10 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func tlsTemplate(t *testing.T) *Template {
	t.Helper()
	tm, err := ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

type tlsAccepted struct {
	conn *TLSConn
	sess *crypto.Session
	key  int
	seen []byte
	err  error
}

func acceptTLS(srv *Server, conn net.Conn) <-chan tlsAccepted {
	ch := make(chan tlsAccepted, 1)
	go func() {
		var a tlsAccepted
		a.conn, a.sess, a.key, a.seen, a.err = srv.AcceptTLS(conn, nil, nil)
		ch <- a
	}()
	return ch
}

// The two ends open a session over TCP, under the second of a server's two
// passwords, and the stream each then writes is what the other reads, through
// records of every size up to more than one record holds.
func TestTLSLookOpensASessionAndCarriesAStream(t *testing.T) {
	pskA, pskB := testPSK(1), testPSK(2)
	srv := NewServer([][]byte{pskA, pskB}, DefaultShape)
	cc, sc := tcpPair(t)
	accepted := acceptTLS(srv, sc)
	client, csess, err := TLSClientHandshake(cc, tlsTemplate(t), pskB, "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	a := <-accepted
	if a.err != nil || a.key != 1 || len(a.seen) != 0 {
		t.Fatalf("the server: %v, key %d, %d bytes handed back", a.err, a.key, len(a.seen))
	}
	if !csess.Upgraded() || !a.sess.Upgraded() || csess.ID() != a.sess.ID() {
		t.Fatalf("sessions %d (upgraded %v) and %d (upgraded %v)", csess.ID(), csess.Upgraded(), a.sess.ID(), a.sess.Upgraded())
	}
	// A packet sealed at one end opens at the other.
	if got, err := a.sess.Open(csess.Seal([]byte("over the look"))); err != nil || string(got) != "over the look" {
		t.Fatalf("a sealed packet: %q, %v", got, err)
	}
	for _, n := range []int{1, 53, 1400, recMaxPlain, recMaxPlain + 1, 3*recMaxPlain + 77} {
		for _, dir := range []struct{ from, to *TLSConn }{{client, a.conn}, {a.conn, client}} {
			msg := make([]byte, n)
			for i := range msg {
				msg[i] = byte(i*7 + n)
			}
			go func() { _, _ = dir.from.Write(msg) }()
			got := make([]byte, n)
			if _, err := io.ReadFull(dir.to, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("%d bytes: %v, equal %v", n, err, bytes.Equal(got, msg))
			}
		}
	}
}

// selfSigned is a certificate for a test server.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.example.org"}, DNSNames: []string{"www.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A real TLS server, this language's own, reads the client's hello as a TLS 1.3
// hello for the name it asks for, and answers it with the hybrid group: what it
// sends back is, record for record, what the look's own server sends (a
// ServerHello, a ChangeCipherSpec, application data). The client then finds that
// the reply does not authenticate, which is how it knows a server that is not
// ours, or has not its password.
func TestARealTLSServerTakesTheHello(t *testing.T) {
	cc, sc := tcpPair(t)
	asked := make(chan *tls.ClientHelloInfo, 1)
	go func() {
		s := tls.Server(sc, &tls.Config{
			Certificates:     []tls.Certificate{selfSigned(t)},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				asked <- h
				return nil, nil
			},
		})
		_ = s.Handshake() // fails when the client goes away; what matters is what was asked and answered
	}()
	_ = cc.SetDeadline(time.Now().Add(time.Second)) // the server's flight comes at once; then it waits for a Finished
	_, _, err := TLSClientHandshake(cc, tlsTemplate(t), testPSK(1), "www.example.org")
	if !errors.Is(err, crypto.ErrAuth) {
		t.Fatalf("the handshake with a real server: %v; want the reply not to authenticate", err)
	}
	select {
	case h := <-asked:
		has13, hasHybrid := false, false
		for _, v := range h.SupportedVersions {
			has13 = has13 || v == tls.VersionTLS13
		}
		for _, g := range h.SupportedCurves {
			hasHybrid = hasHybrid || g == tls.X25519MLKEM768
		}
		if h.ServerName != "www.example.org" || !has13 || !hasHybrid || len(h.SupportedProtos) != 2 {
			t.Fatalf("the server read name %q, TLS 1.3 %v, the hybrid group %v, protocols %v", h.ServerName, has13, hasHybrid, h.SupportedProtos)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the server never read a hello")
	}
}

// What is not a hello of ours is handed back whole and unanswered, for the
// caller to carry to the real site: a real TLS client's hello, a hello under
// another password, a hello played a second time, and bytes that are no TLS.
func TestTLSLookHandsBackWhatIsNotOurs(t *testing.T) {
	srv := NewServer([][]byte{testPSK(1)}, DefaultShape)
	silent := func(t *testing.T, c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if n, _ := c.Read(make([]byte, 1)); n != 0 {
			t.Fatal("the server wrote to a connection that is not ours")
		}
	}
	t.Run("a real TLS client", func(t *testing.T) {
		cc, sc := tcpPair(t)
		accepted := acceptTLS(srv, sc)
		go func() {
			_ = tls.Client(cc, &tls.Config{ServerName: "www.example.org"}).Handshake()
		}()
		a := <-accepted
		if !errors.Is(a.err, ErrNotOurs) || len(a.seen) < 100 || a.seen[0] != recHandshake {
			t.Fatalf("%v, %d bytes handed back", a.err, len(a.seen))
		}
	})
	t.Run("another password, then the same hello again", func(t *testing.T) {
		// Record a client's hello by letting it talk to nobody.
		record := func(psk []byte) []byte {
			cc, sc := tcpPair(t)
			go func() { _, _, _ = TLSClientHandshake(cc, tlsTemplate(t), psk, "www.example.org") }()
			var seen []byte
			if _, _, err := readRecord(sc, recMaxCipher, &seen); err != nil {
				t.Fatal(err)
			}
			return seen
		}
		offer := func(hello []byte) tlsAccepted {
			cc, sc := tcpPair(t)
			accepted := acceptTLS(srv, sc)
			if _, err := cc.Write(hello); err != nil {
				t.Fatal(err)
			}
			a := <-accepted
			if a.err != nil {
				silent(t, cc)
			}
			return a
		}
		if a := offer(record(testPSK(9))); !errors.Is(a.err, ErrNotOurs) || len(a.seen) < 1900 {
			t.Fatalf("a hello under another password: %v, %d bytes handed back", a.err, len(a.seen))
		}
		ours := record(testPSK(1))
		if a := offer(ours); a.err != nil {
			t.Fatalf("a hello under the server's password: %v", a.err)
		}
		if a := offer(ours); !errors.Is(a.err, ErrNotOurs) || !bytes.Equal(a.seen, ours) {
			t.Fatalf("the same hello a second time: %v, handed back whole %v", a.err, bytes.Equal(a.seen, ours))
		}
	})
	t.Run("not TLS", func(t *testing.T) {
		cc, sc := tcpPair(t)
		accepted := acceptTLS(srv, sc)
		req := []byte("GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n")
		if _, err := cc.Write(req); err != nil {
			t.Fatal(err)
		}
		a := <-accepted
		if !errors.Is(a.err, ErrNotOurs) || !bytes.Equal(a.seen, req[:recHeaderLen]) {
			t.Fatalf("%v, handed back %q", a.err, a.seen)
		}
		silent(t, cc)
	})
}

// SpliceTCP carries what was read, and everything after, both ways, and ends
// when the ends do.
func TestSpliceTCPCarriesAConnectionToTheSite(t *testing.T) {
	cc, sc := tcpPair(t) // the stranger and the server's end of its connection
	siteNear, siteFar := tcpPair(t)
	done := make(chan struct{})
	go func() {
		SpliceTCP(sc, []byte("already "), siteNear, 5*time.Second)
		close(done)
	}()
	if _, err := cc.Write([]byte("read")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 12)
	if _, err := io.ReadFull(siteFar, got); err != nil || string(got) != "already read" {
		t.Fatalf("the site read %q, %v", got, err)
	}
	if _, err := siteFar.Write([]byte("the site's answer")); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, 17)
	if _, err := io.ReadFull(cc, got); err != nil || string(got) != "the site's answer" {
		t.Fatalf("the stranger read %q, %v", got, err)
	}
	siteFar.Close()
	if n, err := cc.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatal("the stranger's connection stayed open after the site closed")
	}
	cc.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the splice did not end")
	}
}

// testPSK is a key of the right size: these tests need keys that differ, not
// keys derived from a password.
func testPSK(n byte) []byte { return bytes.Repeat([]byte{n}, crypto.PSKSize) }

// The two directions of a connection run under different keystreams, and two
// connections under different ones again: were they the same, the two halves of
// a connection XORed together would show the structure the cipher is there to
// hide.
func TestTLSLookStreamsDiffer(t *testing.T) {
	psk, ephC, ephS := testPSK(1), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	keystream := func(psk, c, s []byte) (up, down []byte) {
		c2s, s2c, err := tlsStreams(psk, c, s)
		if err != nil {
			t.Fatal(err)
		}
		up, down = make([]byte, 64), make([]byte, 64)
		c2s.XORKeyStream(up, up)
		s2c.XORKeyStream(down, down)
		return up, down
	}
	up, down := keystream(psk, ephC, ephS)
	if bytes.Equal(up, down) {
		t.Fatal("the two directions share a keystream")
	}
	for name, other := range map[string][3][]byte{
		"another password":   {testPSK(9), ephC, ephS},
		"another client key": {psk, bytes.Repeat([]byte{4}, 32), ephS},
		"another server key": {psk, ephC, bytes.Repeat([]byte{5}, 32)},
	} {
		if u, d := keystream(other[0], other[1], other[2]); bytes.Equal(u, up) || bytes.Equal(d, down) {
			t.Fatalf("%s gives the same keystream", name)
		}
	}
}

// tapConn keeps what is read from a connection.
type tapConn struct {
	net.Conn
	mu   sync.Mutex
	read []byte
}

func (c *tapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.read = append(c.read, p[:n]...)
	c.mu.Unlock()
	return n, err
}

// seen is a copy of what has been read so far.
func (c *tapConn) seen() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.read...)
}

// wholeRecords are the types and sizes of the whole records b begins with.
func wholeRecords(b []byte) (types []byte, sizes []int) {
	for len(b) >= recHeaderLen {
		n := int(b[3])<<8 | int(b[4])
		if recHeaderLen+n > len(b) {
			break
		}
		types, sizes = append(types, b[0]), append(sizes, n)
		b = b[recHeaderLen+n:]
	}
	return types, sizes
}

// A server asks a real site what it answers a browser's hello, and its own
// answers then measure what that site's do: the same cipher suite, a ServerHello
// of the same size, and after it records of the same sizes, the reply in the
// first that can hold it and the stream beginning in those after. The site here
// is this language's own TLS server, which sends its flight in several records,
// the first too small for the reply.
func TestTLSLookAnswersInItsSitesShape(t *testing.T) {
	siteConn, probe := tcpPair(t)
	go func() {
		s := tls.Server(siteConn, &tls.Config{
			Certificates:     []tls.Certificate{selfSigned(t)},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			CipherSuites:     nil,
		})
		_ = s.Handshake()
	}()
	site, err := ProbeSiteTLS(probe, tlsTemplate(t), "www.example.org", 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(site.Flight, func(n int) bool { return n >= tlsReplyMin })
	if !site.Hybrid || site.HelloRetry || site.Group != GroupX25519MLKEM768 || at < 1 || at+1 >= len(site.Flight) {
		t.Fatalf("the site: %+v; want records before and after the first that can hold a reply", site)
	}

	srv := NewServer([][]byte{testPSK(1)}, DefaultShape)
	srv.SetTLSFlights([]TLSFlight{{Suite: site.Suite, Records: site.Flight}})
	cc, sc := tcpPair(t)
	tap := &tapConn{Conn: cc}
	junk := func(n int) []byte { return bytes.Repeat([]byte{0}, n) } // zeroes: were they sent as they are, it would show
	accepted := make(chan tlsAccepted, 1)
	go func() {
		var a tlsAccepted
		a.conn, a.sess, a.key, a.seen, a.err = srv.AcceptTLS(sc, nil, junk)
		accepted <- a
	}()
	client, csess, err := TLSClientHandshake(tap, tlsTemplate(t), testPSK(1), "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	a := <-accepted
	if a.err != nil || csess.ID() != a.sess.ID() {
		t.Fatalf("the server: %v", a.err)
	}
	// The records after the reply are the stream's first bytes: what the junk
	// function gave, which the client reads as it reads anything else.
	trailing := 0
	for _, n := range site.Flight[at+1:] {
		trailing += n
	}
	got := make([]byte, trailing)
	if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, make([]byte, trailing)) {
		t.Fatalf("the %d bytes of stream in the flight's last records: %v", trailing, err)
	}
	// And then the stream proper, both ways.
	go func() { _, _ = a.conn.Write([]byte("from the server")) }()
	msg := make([]byte, 15)
	if _, err := io.ReadFull(client, msg); err != nil || string(msg) != "from the server" {
		t.Fatalf("%q, %v", msg, err)
	}
	// On the wire the answer was a ServerHello of the site's size, a
	// ChangeCipherSpec, and records of the site's sizes; and nothing of the zeroes.
	wire := tap.seen()
	types, sizes := wholeRecords(wire)
	want := append(append([]int{site.Hello, 1}, site.Flight...), 15)
	if string(types) != "\x16\x14"+strings.Repeat("\x17", len(site.Flight)+1) || !slices.Equal(sizes, want) {
		t.Fatalf("the answer's records: types %v sizes %v; the site's, and the message after: %v", types, sizes, want)
	}
	if bytes.Contains(wire, make([]byte, 16)) {
		t.Fatal("sixteen zero bytes in a row in what the server sent")
	}
	sh, _, err := ParseServerHello(wire[recHeaderLen : recHeaderLen+site.Hello])
	if err != nil || sh.Suite != site.Suite {
		t.Fatalf("the ServerHello's suite %#04x, the site's %#04x (%v)", sh.Suite, site.Suite, err)
	}
}

// The cipher suite is the site's too, when the client offers it: the ServerHello
// names it, and the client's Finished is the size a Finished has under it.
func TestTLSLookNamesItsSitesCipherSuite(t *testing.T) {
	for _, tc := range []struct {
		suite    uint16
		named    uint16
		finished int
	}{
		{SuiteAES256GCMSHA384, SuiteAES256GCMSHA384, 69},
		{SuiteAES128GCMSHA256, SuiteAES128GCMSHA256, 53},
		{0x00ff, SuiteAES128GCMSHA256, 53}, // not a TLS 1.3 suite: the server's own choice stands
	} {
		srv := NewServer([][]byte{testPSK(1)}, DefaultShape)
		srv.SetTLSFlights([]TLSFlight{{Suite: tc.suite, Records: []int{36, 3000, 96, 60}}})
		cc, sc := tcpPair(t)
		fromClient, fromServer := &tapConn{Conn: sc}, &tapConn{Conn: cc}
		accepted := acceptTLS(srv, fromClient)
		if _, _, err := TLSClientHandshake(fromServer, tlsTemplate(t), testPSK(1), "www.example.org"); err != nil {
			t.Fatal(err)
		}
		a := <-accepted
		if a.err != nil {
			t.Fatal(a.err)
		}
		answer := fromServer.seen()
		sh, _, err := ParseServerHello(answer[recHeaderLen : recHeaderLen+int(answer[3])<<8+int(answer[4])])
		if err != nil || sh.Suite != tc.named {
			t.Fatalf("site's suite %#04x: the ServerHello names %#04x (%v)", tc.suite, sh.Suite, err)
		}
		// The server reads the client's ChangeCipherSpec and Finished when it
		// first reads the stream.
		go func() { _, _ = a.conn.Read(make([]byte, 1)) }()
		deadline := time.Now().Add(3 * time.Second)
		var types []byte
		var sizes []int
		for len(sizes) < 3 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			types, sizes = wholeRecords(fromClient.seen())
		}
		if len(sizes) < 3 || types[1] != recChangeCipherSpec || types[2] != recApplicationData || sizes[2] != tc.finished {
			t.Fatalf("site's suite %#04x: the client sent records of types %v and sizes %v; want a Finished of %d", tc.suite, types, sizes, tc.finished)
		}
	}
}

// gateConn holds every Write until the gate is opened, and keeps the sizes of
// what is written.
type gateConn struct {
	net.Conn
	open  chan struct{}
	mu    sync.Mutex
	sizes []int
}

func (c *gateConn) Write(p []byte) (int, error) {
	<-c.open
	c.mu.Lock()
	c.sizes = append(c.sizes, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// While the network is taking a record, what is written waits, and goes out
// together in the next: a hundred messages of a packet's size written while the
// network is held up leave in a few records of up to a record's limit, not in a
// hundred, and arrive as written. A writer is held back once a record's worth
// is waiting, and an error from the network reaches the Write after it.
func TestTLSConnSendsWhatWaitsInOneRecord(t *testing.T) {
	srv := NewServer([][]byte{testPSK(1)}, DefaultShape)
	cc, sc := tcpPair(t)
	accepted := acceptTLS(srv, sc)
	gate := &gateConn{Conn: cc, open: make(chan struct{})}
	close(gate.open) // open for the handshake
	client, _, err := TLSClientHandshake(gate, tlsTemplate(t), testPSK(1), "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	a := <-accepted
	if a.err != nil {
		t.Fatal(a.err)
	}
	gate.mu.Lock()
	gate.open, gate.sizes = make(chan struct{}), nil
	gate.mu.Unlock()

	const messages, size = 100, 1000
	want := make([]byte, 0, messages*size)
	written := make(chan int, 1)
	go func() {
		n := 0
		for i := 0; i < messages; i++ {
			msg := bytes.Repeat([]byte{byte(i + 1)}, size)
			if _, err := client.Write(msg); err != nil {
				break
			}
			n++
		}
		written <- n
	}()
	for i := 0; i < messages; i++ {
		want = append(want, bytes.Repeat([]byte{byte(i + 1)}, size)...)
	}
	// With the network holding the first record, the writer gets as far as two
	// records' worth waiting and no further.
	time.Sleep(200 * time.Millisecond)
	select {
	case n := <-written:
		t.Fatalf("all %d messages were taken with the network holding the first record", n)
	default:
	}
	client.wmu.Lock()
	waiting := len(client.pend) - client.poff
	client.wmu.Unlock()
	if waiting < tlsPendMax || waiting > tlsPendMax+size {
		t.Fatalf("%d bytes waiting with the network held; want about %d", waiting, tlsPendMax)
	}
	close(gate.open)
	got := make([]byte, messages*size)
	if _, err := io.ReadFull(a.conn, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("what arrived: %v, as written %v", err, bytes.Equal(got, want))
	}
	if n := <-written; n != messages {
		t.Fatalf("%d of %d messages written", n, messages)
	}
	if err := client.Flush(); err != nil {
		t.Fatal(err)
	}
	gate.mu.Lock()
	sizes := append([]int(nil), gate.sizes...)
	gate.mu.Unlock()
	total := 0
	for _, n := range sizes {
		if n > recHeaderLen+recMaxPlain {
			t.Fatalf("a record of %d bytes", n-recHeaderLen)
		}
		total += n - recHeaderLen
	}
	if total != messages*size || len(sizes) > messages/4 {
		t.Fatalf("%d bytes in %d records of %v; want a hundred messages in a quarter as many records at the most", total, len(sizes), sizes)
	}

	// The network gone: the Write that strikes it may not know, the next does.
	cc.Close()
	_, _ = client.Write([]byte("into the void"))
	if err := client.Flush(); err == nil {
		t.Fatal("no error from a closed connection")
	}
	if _, err := client.Write([]byte("again")); err == nil {
		t.Fatal("a Write after the network failed returned no error")
	}
}
