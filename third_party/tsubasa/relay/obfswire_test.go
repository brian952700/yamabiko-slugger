// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/obfs"
)

// wrapReadConn is a wireConn whose Read returns a freshly obfuscated datagram.
type wrapReadConn struct{ wrap func() []byte }

func (c *wrapReadConn) Read(p []byte) (int, error)        { return copy(p, c.wrap()), nil }
func (c *wrapReadConn) Write(p []byte) (int, error)       { return len(p), nil }
func (c *wrapReadConn) SetReadDeadline(t time.Time) error { return nil }
func (c *wrapReadConn) Close() error                      { return nil }

// TestObfsWireConcurrentRead exercises two+ goroutines reading one obfsWire at
// once — the make-before-break re-handshake case where pumpWire and drainOld both
// read the old wire. With a shared read buffer this races (and `go test -race`
// flags it); with the per-read pool buffer each goroutine is independent.
func TestObfsWireConcurrentRead(t *testing.T) {
	o := obfs.New([]byte("0123456789abcdef0123456789abcdef"), obfs.ModePlain)
	payload := []byte("hello-inner-payload-data")
	w := &obfsWire{c: &wrapReadConn{wrap: func() []byte { return o.Wrap(payload) }}, o: o}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 2048)
			for i := 0; i < 300; i++ {
				n, err := w.Read(buf)
				if err != nil {
					t.Errorf("read: %v", err)
					return
				}
				if !bytes.Equal(buf[:n], payload) {
					t.Errorf("got %q, want %q", buf[:n], payload)
					return
				}
			}
		}()
	}
	wg.Wait()
}
