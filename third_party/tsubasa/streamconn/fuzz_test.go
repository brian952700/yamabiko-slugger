// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package streamconn

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// fakeConn feeds ReadMsg arbitrary stream bytes (Reads from a buffer; everything
// else is a no-op), so the framing parser can be fuzzed without a socket.
type fakeConn struct{ r *bytes.Reader }

func (c fakeConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (fakeConn) Write(p []byte) (int, error)      { return len(p), nil }
func (fakeConn) Close() error                     { return nil }
func (fakeConn) LocalAddr() net.Addr              { return nil }
func (fakeConn) RemoteAddr() net.Addr             { return nil }
func (fakeConn) SetDeadline(time.Time) error      { return nil }
func (fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (fakeConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzReadMsg throws arbitrary stream bytes at the length-delimited framing
// reader (attacker-controlled over TCP). It must never panic, never
// over-allocate (a huge length prefix is rejected, not allocated), and always
// terminate.
func FuzzReadMsg(f *testing.F) {
	f.Add([]byte{0, 5, 'h', 'e', 'l', 'l', 'o'})
	f.Add([]byte{0xff, 0xff}) // max length claim, no body -> EOF
	f.Add([]byte{0, 0})       // zero-length message
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		s := New(fakeConn{bytes.NewReader(data)}, maxMsg)
		buf := make([]byte, 4096)
		for i := 0; i < 4096; i++ { // bound: must make progress / terminate
			if _, err := s.ReadMsg(buf); err != nil {
				break
			}
		}
	})
}
