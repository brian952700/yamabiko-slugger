// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// Stream-oriented Chrome 158 TLS 1.3 mimicry over a real TCP connection,
// carried forward as a Yamabiko overlay for mobile/non-root TCP fallback where
// raw Fake-TCP sockets are unavailable.

const (
	recMaxPlain      = 1 << 14
	tlsFlightRecords = 8
	tlsPendMax       = recMaxPlain
)

// tlsStreams are the two directions' stream ciphers of a connection.
func tlsStreams(psk, ephC, ephS []byte) (c2s, s2c cipher.Stream, err error) {
	one := func(label string) (cipher.Stream, error) {
		k, err := hkdf.Expand(sha256.New, psk, label+string(ephC)+string(ephS), 32)
		if err != nil {
			return nil, err
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		return cipher.NewCTR(b, make([]byte, aes.BlockSize)), nil
	}
	if c2s, err = one("tsubasa tls stream c2s|"); err != nil {
		return nil, nil, err
	}
	s2c, err = one("tsubasa tls stream s2c|")
	return c2s, s2c, err
}

// TLSConn is a connection after the handshake: what is written to it goes out
// as application-data records and what is read comes from them. One reader and
// one writer may use it at the same time.
type TLSConn struct {
	net.Conn
	rmu    sync.Mutex
	in     cipher.Stream
	remain int // bytes of the record being read that have not been read yet
	skip   int // application-data records still to discard: a client's Finished

	wmu      sync.Mutex
	wwake    *sync.Cond
	out      cipher.Stream
	pend     []byte
	poff     int
	flushing bool
	werr     error
	wbuf     []byte
}

func newTLSConn(conn net.Conn, in, out cipher.Stream, skip int) *TLSConn {
	c := &TLSConn{Conn: conn, in: in, out: out, skip: skip}
	c.wwake = sync.NewCond(&c.wmu)
	return c
}

// readRecordSeen reads one record's header and body from r, appending every
// byte read to *seen when seen is not nil.
func readRecordSeen(r io.Reader, limit int, seen *[]byte) (typ byte, body []byte, err error) {
	var hdr [recHeaderLen]byte
	n, err := io.ReadFull(r, hdr[:])
	if seen != nil {
		*seen = append(*seen, hdr[:n]...)
	}
	if err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[1] != 3 || size == 0 || size > limit {
		return 0, nil, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
	}
	body = make([]byte, size)
	n, err = io.ReadFull(r, body)
	if seen != nil {
		*seen = append(*seen, body[:n]...)
	}
	return hdr[0], body, err
}

func (c *TLSConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for c.remain == 0 {
		var hdr [recHeaderLen]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[1] != 3 || size == 0 {
			return 0, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
		}
		switch {
		case hdr[0] == recChangeCipherSpec, hdr[0] == recApplicationData && c.skip > 0:
			if hdr[0] == recApplicationData {
				c.skip--
			}
			if _, err := io.CopyN(io.Discard, c.Conn, int64(size)); err != nil {
				return 0, err
			}
		case hdr[0] != recApplicationData:
			return 0, fmt.Errorf("mimic: a record of type %d after the handshake", hdr[0])
		default:
			c.remain = size
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remain)])
	c.in.XORKeyStream(p[:n], p[:n])
	c.remain -= n
	if n > 0 {
		err = nil
	}
	return n, err
}

func (c *TLSConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && len(c.pend)-c.poff >= tlsPendMax {
		c.wwake.Wait()
	}
	if c.werr != nil {
		return 0, c.werr
	}
	if c.poff > 0 && len(c.pend)+len(p) > cap(c.pend) {
		c.pend = c.pend[:copy(c.pend, c.pend[c.poff:])]
		c.poff = 0
	}
	c.pend = append(c.pend, p...)
	if !c.flushing {
		c.flushing = true
		go c.flush()
	}
	return len(p), nil
}

func (c *TLSConn) flush() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && c.poff < len(c.pend) {
		chunk := c.pend[c.poff:min(len(c.pend), c.poff+recMaxPlain)]
		c.wbuf = append(c.wbuf[:0], recApplicationData, 3, 3, byte(len(chunk)>>8), byte(len(chunk)))
		c.wbuf = append(c.wbuf, chunk...)
		c.out.XORKeyStream(c.wbuf[recHeaderLen:], c.wbuf[recHeaderLen:])
		if c.poff += len(chunk); c.poff == len(c.pend) {
			c.pend, c.poff = c.pend[:0], 0
		}
		c.wwake.Broadcast()
		c.wmu.Unlock()
		_, err := c.Conn.Write(c.wbuf)
		c.wmu.Lock()
		if err != nil {
			c.werr = err
		}
		c.wwake.Broadcast()
	}
	c.flushing = false
	c.wwake.Broadcast()
}

// Flush waits until everything written has been handed to the network, or fails.
func (c *TLSConn) Flush() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && (c.flushing || c.poff < len(c.pend)) {
		c.wwake.Wait()
	}
	return c.werr
}

// TLSClientHandshake opens a session over conn for psk, as a browser opens a
// TLS 1.3 connection to serverName.
func TLSClientHandshake(conn net.Conn, tmpl *Template, psk []byte, serverName string) (*TLSConn, *crypto.Session, error) {
	hi, err := crypto.NewHybridInitiator(psk)
	if err != nil {
		return nil, nil, err
	}
	init, err := hi.Init(echPayloadLens[mrand.IntN(len(echPayloadLens))] - echNonceLen)
	if err != nil {
		return nil, nil, err
	}
	var random [32]byte
	sessionID, enc, cfg := make([]byte, 32), make([]byte, 32), make([]byte, 1)
	for _, b := range [][]byte{random[:], sessionID, enc, cfg} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
	}
	hello, err := tmpl.Build(Fill{
		Random:     random,
		SessionID:  sessionID,
		ServerName: serverName,
		HybridKey:  append(append([]byte(nil), init.KEMKey...), init.X25519...),
		X25519Key:  init.X25519,
		ECHPayload: echBody(cfg[0], enc, append(append([]byte(nil), init.Nonce...), init.Sealed...)),
	})
	if err != nil {
		return nil, nil, err
	}
	ch, _, err := ParseClientHello(hello)
	if err != nil {
		return nil, nil, err
	}
	if _, err := conn.Write(appendRecord(nil, recHandshake, 0x0301, hello)); err != nil {
		return nil, nil, err
	}

	typ, body, err := readRecordSeen(conn, recMaxCipher, nil)
	if err != nil {
		return nil, nil, err
	}
	if typ != recHandshake {
		return nil, nil, fmt.Errorf("mimic: the server's first record is of type %d", typ)
	}
	sh, n, err := ParseServerHello(body)
	if err != nil || n != len(body) {
		return nil, nil, errors.New("mimic: the server's first record is not a ServerHello")
	}
	if err := CheckServerHello(ch, sh); err != nil {
		return nil, nil, err
	}
	ks, ok := sh.ServerKeyShare()
	if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
		return nil, nil, errors.New("mimic: the ServerHello has no hybrid key share")
	}
	ct, ephS := ks.Key[:crypto.HybridKEMCipherSize], ks.Key[crypto.HybridKEMCipherSize:]
	var sess *crypto.Session
	for seen := 0; sess == nil; {
		if typ, body, err = readRecordSeen(conn, recMaxCipher, nil); err != nil {
			if seen > 0 {
				return nil, nil, fmt.Errorf("%w: no reply among the server's %d records (%v)", crypto.ErrAuth, seen, err)
			}
			return nil, nil, err
		}
		if typ == recChangeCipherSpec {
			continue
		}
		if seen++; typ != recApplicationData || seen > tlsFlightRecords {
			return nil, nil, fmt.Errorf("%w: no reply among the server's first records", crypto.ErrAuth)
		}
		if len(body) < tlsReplyMin {
			continue
		}
		sess, err = hi.Finish(&crypto.HybridReply{X25519: ephS, KEMCipher: ct, Nonce: body[:echNonceLen], Sealed: body[echNonceLen:]})
		if err != nil && !errors.Is(err, crypto.ErrAuth) {
			return nil, nil, err
		}
	}
	c2s, s2c, err := tlsStreams(psk, init.X25519, ephS)
	if err != nil {
		return nil, nil, err
	}
	fin := make([]byte, tlsFinishedLen(sh.Suite))
	if _, err := rand.Read(fin); err != nil {
		return nil, nil, err
	}
	out := appendRecord(nil, recChangeCipherSpec, 0x0303, []byte{1})
	if _, err := conn.Write(appendRecord(out, recApplicationData, 0x0303, fin)); err != nil {
		return nil, nil, err
	}
	return newTLSConn(conn, s2c, c2s, 0), sess, nil
}

// AcceptTLS reads the opening of a TCP connection and, if it is a ClientHello
// carrying a valid hybrid init under one of the server's passwords, answers it
// and returns the TLSConn, session, and key index.
func (s *Server) AcceptTLS(conn net.Conn, refuse func(key int) bool, junk func(n int) []byte) (tc *TLSConn, sess *crypto.Session, key int, seen []byte, err error) {
	notOurs := func(why any) (*TLSConn, *crypto.Session, int, []byte, error) {
		return nil, nil, 0, seen, fmt.Errorf("%w: %v", ErrNotOurs, why)
	}
	typ, body, err := readRecordSeen(conn, recHeaderLen+maxHello, &seen)
	if err != nil {
		return notOurs(err)
	}
	if typ != recHandshake || len(body) < 4 || body[0] != 1 || 4+(int(body[1])<<16|int(body[2])<<8|int(body[3])) != len(body) {
		return notOurs("the first record is not one ClientHello")
	}
	ch, _, err := ParseClientHello(body)
	if err != nil {
		return notOurs(err)
	}
	init, suite, ok := hybridInitOf(ch)
	if !ok || len(ch.SessionID) != 32 {
		return notOurs("no hybrid init in the hello")
	}
	sizes, at := []int{tlsFlightMin + mrand.IntN(tlsFlightMax-tlsFlightMin+1)}, 0
	if shape, ok := s.tlsFlight(ch.ServerName()); ok {
		if isTLS13Suite(shape.Suite) && slices.Contains(ch.CipherSuites, shape.Suite) {
			suite = shape.Suite
		}
		if i := slices.IndexFunc(shape.Records, func(n int) bool { return n >= tlsReplyMin && n <= recMaxCipher }); i >= 0 {
			sizes, at = shape.Records, i
		}
	}
	reply, sess, key, err := s.resp.AcceptHybrid(init, -1, sizes[at]-echNonceLen)
	if reply == nil {
		return notOurs(err)
	}
	if refuse != nil && refuse(key) {
		return nil, nil, key, seen, ErrRefusedKey
	}
	refusal := err

	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, 0, nil, err
	}
	sh, err := BuildServerHello(ServerHelloFill{
		Random:      random,
		SessionID:   ch.SessionID,
		Suite:       suite,
		Group:       GroupX25519MLKEM768,
		KeyExchange: append(append([]byte(nil), reply.KEMCipher...), reply.X25519...),
	})
	if err != nil {
		return nil, nil, 0, nil, err
	}
	out := appendRecord(nil, recHandshake, 0x0303, sh)
	out = appendRecord(out, recChangeCipherSpec, 0x0303, []byte{1})
	for _, n := range sizes[:at] {
		filler := make([]byte, n)
		if _, err := rand.Read(filler); err != nil {
			return nil, nil, 0, nil, err
		}
		out = appendRecord(out, recApplicationData, 0x0303, filler)
	}
	out = appendRecord(out, recApplicationData, 0x0303, append(append([]byte(nil), reply.Nonce...), reply.Sealed...))
	if refusal != nil {
		_, _ = conn.Write(out)
		return nil, nil, key, nil, refusal
	}
	c2s, s2c, err := tlsStreams(s.key(key), init.X25519, reply.X25519)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	for _, n := range sizes[at+1:] {
		if junk == nil {
			break
		}
		body := junk(n)
		if len(body) != n || n > recMaxPlain {
			break
		}
		s2c.XORKeyStream(body, body)
		out = appendRecord(out, recApplicationData, 0x0303, body)
	}
	if _, err := conn.Write(out); err != nil {
		return nil, nil, 0, nil, err
	}
	return newTLSConn(conn, c2s, s2c, 1), sess, key, nil, nil
}

// SpliceTCP carries a connection that is not ours to the real site: head, the
// bytes already read from conn, then everything either end sends, until one of
// them closes or neither has sent anything for idle.
func SpliceTCP(conn net.Conn, head []byte, site net.Conn, idle time.Duration) {
	defer conn.Close()
	defer site.Close()
	if len(head) > 0 {
		_ = site.SetWriteDeadline(time.Now().Add(idle))
		if _, err := site.Write(head); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(site, conn)
	go pipe(conn, site)
	<-done
	<-done
}
