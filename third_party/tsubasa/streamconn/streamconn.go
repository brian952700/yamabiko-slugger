// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package streamconn carries tsubasa's datagrams over a reliable byte stream
// (TCP, optionally wrapped in TLS) by length-delimiting them. It is the
// foundation of the TCP/TLS fallback transport: when a path does not carry UDP,
// or carries it badly, the same sealed frames ride a stream instead, usually on
// :443 behind TLS.
//
// Over a reliable, ordered stream the UDP-era machinery (FEC, the drop-window
// padding, delay-based pacing) is meaningless or harmful, so the fallback path
// disables it; this package only frames and de-frames messages.
package streamconn

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// maxMsg is the largest message the 2-byte length prefix can describe.
const maxMsg = 0xFFFF

// Conn turns a stream into a message conn: each WriteMsg emits one
// length-prefixed message and each ReadMsg returns exactly one. A single reader
// and a single writer may run concurrently (each path has its own lock); it is
// not safe to have two concurrent readers or two concurrent writers.
type Conn struct {
	c    net.Conn
	max  int
	rmu  sync.Mutex
	hdr  [2]byte
	wmu  sync.Mutex
	wbuf []byte
}

// New wraps c. max bounds an acceptable message length (clamped to [1,65535]);
// a peer claiming more is rejected rather than allocated.
func New(c net.Conn, max int) *Conn {
	if max <= 0 || max > maxMsg {
		max = maxMsg
	}
	return &Conn{c: c, max: max}
}

// ReadMsg reads one whole message into buf and returns its length. If buf is too
// small the message is drained (so the stream stays framed) and an error is
// returned. Read errors (including the underlying conn's deadline) propagate.
func (s *Conn) ReadMsg(buf []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if _, err := io.ReadFull(s.c, s.hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(s.hdr[:]))
	if n > s.max {
		return 0, fmt.Errorf("streamconn: message %d exceeds max %d", n, s.max)
	}
	if n > len(buf) {
		// Keep the stream aligned for the next ReadMsg, then report the error.
		if _, err := io.CopyN(io.Discard, s.c, int64(n)); err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("streamconn: buffer %d too small for message %d", len(buf), n)
	}
	if _, err := io.ReadFull(s.c, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// WriteMsg writes one length-prefixed message in a single underlying Write (so
// the header and body never split into separate segments).
func (s *Conn) WriteMsg(p []byte) error {
	if len(p) > s.max {
		return fmt.Errorf("streamconn: message %d exceeds max %d", len(p), s.max)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	need := 2 + len(p)
	if cap(s.wbuf) < need {
		s.wbuf = make([]byte, need)
	}
	b := s.wbuf[:need]
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	return s.writeAllLocked(b)
}

// WriteMsgs writes multiple length-prefixed messages coalesced into contiguous
// underlying writes (up to 64 KiB per write). This is wire-identical to calling
// WriteMsg for each message, while slashing TLS record overhead and syscalls
// under multi-stream high-throughput traffic.
func (s *Conn) WriteMsgs(msgs [][]byte) error {
	if len(msgs) == 0 {
		return nil
	}
	if len(msgs) == 1 {
		return s.WriteMsg(msgs[0])
	}
	for _, p := range msgs {
		if len(p) > s.max {
			return fmt.Errorf("streamconn: message %d exceeds max %d", len(p), s.max)
		}
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	const maxChunk = 64 * 1024
	buf := s.wbuf[:0]
	for _, p := range msgs {
		need := 2 + len(p)
		if len(buf) > 0 && len(buf)+need > maxChunk {
			if err := s.writeAllLocked(buf); err != nil {
				s.wbuf = buf[:0]
				return err
			}
			buf = buf[:0]
		}
		off := len(buf)
		if cap(buf) < off+need {
			grown := make([]byte, off+need, max(off+need, maxChunk))
			copy(grown, buf)
			buf = grown
		} else {
			buf = buf[:off+need]
		}
		binary.BigEndian.PutUint16(buf[off:], uint16(len(p)))
		copy(buf[off+2:], p)
	}
	s.wbuf = buf[:0]
	if len(buf) > 0 {
		return s.writeAllLocked(buf)
	}
	return nil
}

func (s *Conn) writeAllLocked(b []byte) error {
	for len(b) > 0 {
		n, err := s.c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *Conn) SetReadDeadline(t time.Time) error  { return s.c.SetReadDeadline(t) }
func (s *Conn) SetWriteDeadline(t time.Time) error { return s.c.SetWriteDeadline(t) }
func (s *Conn) RemoteAddr() net.Addr               { return s.c.RemoteAddr() }
func (s *Conn) LocalAddr() net.Addr                { return s.c.LocalAddr() }
func (s *Conn) Close() error                       { return s.c.Close() }

// ClientTLSConfig builds a client TLS config presenting sni as the server name.
// insecure skips certificate verification (for a self-signed fallback server);
// with a host name of the server's own and a valid certificate, leave it off.
func ClientTLSConfig(sni string, insecure bool) *tls.Config {
	return &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecure, //nolint:gosec // opt-in for self-signed fallback
		MinVersion:         tls.VersionTLS12,
	}
}

// ServerTLSConfig builds a server TLS config from a PEM cert/key pair.
func ServerTLSConfig(certPEM, keyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

// ServerTLSConfigFiles builds a server TLS config from cert/key file paths that
// automatically hot-reloads whenever the certificate file's mtime changes (e.g.
// when Hysteria2 / Certbot / acme.sh renews a Let's Encrypt certificate).
func ServerTLSConfigFiles(certFile, keyFile string) (*tls.Config, error) {
	initial, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	var initMod time.Time
	if fi, serr := os.Stat(certFile); serr == nil {
		initMod = fi.ModTime()
	}
	var (
		mu       sync.RWMutex
		cur      = &initial
		lastMod  = initMod
		lastStat = time.Now()
	)
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.RLock()
		c := cur
		stale := time.Since(lastStat) >= time.Minute
		mu.RUnlock()
		if !stale {
			return c, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(lastStat) < time.Minute {
			return cur, nil
		}
		lastStat = time.Now()
		fi, err := os.Stat(certFile)
		if err == nil && !fi.ModTime().Equal(lastMod) {
			if fresh, lerr := tls.LoadX509KeyPair(certFile, keyFile); lerr == nil {
				cur = &fresh
				lastMod = fi.ModTime()
			}
		}
		return cur, nil
	}
	return &tls.Config{
		GetCertificate: getCert,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
	}, nil
}
