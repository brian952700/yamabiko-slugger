// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"sync/atomic"
	"testing"
	"time"
)

// loopTurns counts the turns a connection's loop takes over d: each turn
// asks for the packet size at least once.
func loopTurns(calls *atomic.Int64, d time.Duration) int64 {
	before := calls.Load()
	time.Sleep(d)
	return calls.Load() - before
}

// A connection with nothing to do sleeps. With a keepalive set and no stream
// open, no ping is due -- pings are for open streams -- and the loop must
// not wake for one: it woke at once, over and over, a processor's worth for
// each such connection from the keepalive's time after its last stream
// closed until the idle timeout closed it.
func TestAConnectionWithNoStreamsSleeps(t *testing.T) {
	var calls, pings atomic.Int64
	cl, sv, up, _ := pair(t, pathSpec{delay: 5 * time.Millisecond}, func(c *Config) {
		c.Keepalive = 20 * time.Millisecond
		if c.Client {
			c.MaxPacket = func() int { calls.Add(1); return 1300 }
		}
	})
	up.mu.Lock()
	up.drop = func(p []byte) bool { // drops nothing: it counts the pings that go
		if _, fs, err := parsePacket(p); err == nil {
			for _, f := range fs {
				if f.typ == fPing {
					pings.Add(1)
				}
			}
		}
		return false
	}
	up.mu.Unlock()
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte("hello"))
	ss := accept(t, sv, 2*time.Second)
	buf := make([]byte, 16)
	if _, err := ss.Read(buf); err != nil {
		t.Fatal(err)
	}
	// With the stream open and nothing said on it, the pings go: one each
	// keepalive, about.
	time.Sleep(400 * time.Millisecond)
	if n := pings.Load(); n < 5 || n > 25 {
		t.Fatalf("%d pings in 400 ms from a connection with a stream open and a keepalive of 20 ms", n)
	}
	_ = s.Close()
	_ = ss.Close()
	for until := time.Now().Add(2 * time.Second); cl.Stats().Streams != 0 || sv.Stats().Streams != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("the stream was not forgotten: %d and %d kept", cl.Stats().Streams, sv.Stats().Streams)
		}
	}
	time.Sleep(100 * time.Millisecond) // past the keepalive's time
	before := pings.Load()
	if turns := loopTurns(&calls, 300*time.Millisecond); turns > 40 {
		t.Fatalf("the loop of a connection with no stream open asked for the packet size %d times in 300 ms", turns)
	}
	if n := pings.Load() - before; n != 0 {
		t.Fatalf("%d pings in 300 ms with no stream open", n)
	}
}

// While no packet can be sent -- the tunnel under the connection is between
// links, and says so with a packet size of nothing -- what waits to go does
// not keep the loop awake; and it goes when a packet can.
func TestAConnectionThatCannotSendWaits(t *testing.T) {
	var calls, sent atomic.Int64
	var size atomic.Int64
	c := New(Config{Client: true, Send: func([]byte) error { sent.Add(1); return nil },
		MaxPacket: func() int { calls.Add(1); return int(size.Load()) }})
	defer c.Close()
	s, _ := c.Open("x:1")
	_, _ = s.Write([]byte("waiting for a link"))
	time.Sleep(20 * time.Millisecond)
	if turns := loopTurns(&calls, 300*time.Millisecond); turns > 200 {
		t.Fatalf("the loop of a connection that cannot send asked for the packet size %d times in 300 ms", turns)
	}
	if sent.Load() != 0 {
		t.Fatal("a packet went with no packet size")
	}
	size.Store(1300)
	deadline := time.Now().Add(time.Second)
	for sent.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sent.Load() == 0 {
		t.Fatal("nothing went within a second of a packet size being there")
	}
}
