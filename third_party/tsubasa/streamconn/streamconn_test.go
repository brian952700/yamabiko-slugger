// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package streamconn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

var testMsgs = [][]byte{
	{},
	[]byte("hello"),
	bytes.Repeat([]byte("x"), 1452), // a typical MTU-sized wire datagram
	bytes.Repeat([]byte("Z"), maxMsg),
}

// roundTrip writes each message on a and reads it back on b, asserting equality.
func roundTrip(t *testing.T, a, b *Conn) {
	t.Helper()
	go func() {
		for _, m := range testMsgs {
			if err := a.WriteMsg(m); err != nil {
				t.Errorf("WriteMsg: %v", err)
				return
			}
		}
	}()
	buf := make([]byte, maxMsg)
	for i, want := range testMsgs {
		n, err := b.ReadMsg(buf)
		if err != nil {
			t.Fatalf("msg %d ReadMsg: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Errorf("msg %d = %d bytes, want %d", i, n, len(want))
		}
	}
}

func TestRoundTripPipe(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	roundTrip(t, New(c1, maxMsg), New(c2, maxMsg))
}

func TestWriteMsgsCoalesced(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	a, b := New(c1, maxMsg), New(c2, maxMsg)
	// 120 packets x 1300B > 64 KiB chunk boundary, plus edge sizes (0B, 1B, 5B)
	msgs := make([][]byte, 0, 123)
	msgs = append(msgs, []byte{}, []byte{0x42}, []byte("hello"))
	for i := 0; i < 120; i++ {
		m := bytes.Repeat([]byte{byte(i)}, 1300)
		msgs = append(msgs, m)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- a.WriteMsgs(msgs)
	}()
	buf := make([]byte, maxMsg)
	for i, want := range msgs {
		n, err := b.ReadMsg(buf)
		if err != nil {
			t.Fatalf("msg %d ReadMsg: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("msg %d mismatch: got %d bytes, want %d", i, n, len(want))
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMsgs: %v", err)
	}
}

func TestRoundTripTCP(t *testing.T) {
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
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()
	roundTrip(t, New(client, maxMsg), New(server, maxMsg))
}

func TestRoundTripTLS(t *testing.T) {
	certPEM, keyPEM := selfSigned(t)
	sc, err := ServerTLSConfig(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", sc)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Dial concurrently: tls.Dial blocks on the handshake, which only completes
	// once the server side does I/O — so kick the server handshake too.
	type res struct {
		c   net.Conn
		err error
	}
	clientCh := make(chan res, 1)
	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), ClientTLSConfig("test.local", true))
		clientCh <- res{c, err}
	}()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.(*tls.Conn).Handshake() }()
	cr := <-clientCh
	if cr.err != nil {
		t.Fatal(cr.err)
	}
	defer cr.c.Close()
	roundTrip(t, New(cr.c, maxMsg), New(server, maxMsg))
}

func TestWriteTooBig(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s := New(c1, 100)
	if err := s.WriteMsg(make([]byte, 101)); err == nil {
		t.Error("WriteMsg over max should error")
	}
}

func TestWriteMsgHandlesShortWrites(t *testing.T) {
	raw := &shortWriteConn{chunk: 2}
	s := New(raw, maxMsg)
	if err := s.WriteMsg([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(raw.buf.Bytes(), want) {
		t.Fatalf("written frame = %v, want %v", raw.buf.Bytes(), want)
	}
}

func TestReadBufferTooSmallStaysAligned(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	w, r := New(c1, maxMsg), New(c2, maxMsg)
	go func() {
		_ = w.WriteMsg(bytes.Repeat([]byte("a"), 50))
		_ = w.WriteMsg([]byte("next"))
	}()
	// First read with an undersized buffer must fail but drain the message...
	if _, err := r.ReadMsg(make([]byte, 10)); err == nil {
		t.Error("undersized buffer should error")
	}
	// ...so the next message is still framed correctly.
	buf := make([]byte, 100)
	n, err := r.ReadMsg(buf)
	if err != nil || string(buf[:n]) != "next" {
		t.Errorf("after drain got %q err=%v, want \"next\"", buf[:n], err)
	}
}

func TestPartialReadReassembles(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	r := New(c2, maxMsg)
	// Write the framed message in three separate chunks on the raw conn.
	go func() {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], 6)
		_, _ = c1.Write(hdr[:])        // length prefix alone
		_, _ = c1.Write([]byte("foo")) // first half of body
		_, _ = c1.Write([]byte("bar")) // second half
	}()
	buf := make([]byte, 16)
	n, err := r.ReadMsg(buf)
	if err != nil || string(buf[:n]) != "foobar" {
		t.Errorf("reassembled = %q err=%v, want foobar", buf[:n], err)
	}
}

func TestReadDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	_ = c1
	r := New(c2, maxMsg)
	if err := r.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadMsg(make([]byte, 16)); err == nil {
		t.Error("ReadMsg past the deadline should error")
	}
}

type shortWriteConn struct {
	buf   bytes.Buffer
	chunk int
}

func (c *shortWriteConn) Read([]byte) (int, error) { return 0, net.ErrClosed }
func (c *shortWriteConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := c.chunk
	if n <= 0 || n > len(p) {
		n = len(p)
	}
	c.buf.Write(p[:n])
	return n, nil
}
func (c *shortWriteConn) Close() error                     { return nil }
func (c *shortWriteConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *shortWriteConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *shortWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *shortWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *shortWriteConn) SetWriteDeadline(time.Time) error { return nil }

type testAddr string

func (a testAddr) Network() string { return "test" }
func (a testAddr) String() string  { return string(a) }

func selfSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"test.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
