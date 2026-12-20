// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"context"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"
)

// An end's windows are its own: what it can hold. One whose windows are not
// the usual says so, and its peer, set otherwise, sends by them -- held back
// when the reader does not read, not reset, and delivering everything once
// it does.
func TestAnEndHoldsItsPeerToItsOwnWindows(t *testing.T) {
	const size = 512 << 10
	path := pathSpec{rate: 100e6 / 8, delay: 10 * time.Millisecond, queueLimit: 50 * time.Millisecond}
	for _, tc := range []struct {
		name         string
		client       bool   // the end with the windows that are not the usual
		stream, conn uint64 // those windows
		hold         uint64 // the most it may come to hold unread
	}{
		// The client speaks first: the server knows its windows before it sends anything.
		{"a client with a small stream window", true, 64 << 10, 0, 64 << 10},
		{"a client with a small connection window", true, 0, 128 << 10, 128 << 10},
		// The server is spoken to first, by a peer that takes its windows
		// for the usual ones: it takes the first flight, more than its
		// window, and holds the peer to the window from its answer on.
		{"a server with a window smaller than a first flight", false, 4 << 10, 0, 4<<10 + initCwndPackets*1300},
	} {
		cl, sv, _, _ := pair(t, path, func(c *Config) {
			if c.Client == tc.client {
				c.StreamWindow, c.ConnWindow = tc.stream, tc.conn
			}
		})
		// The other end sends; the one with the small windows does not read.
		s, _ := cl.Open("x:1")
		var from, to *Stream
		if tc.client {
			_, _ = s.Write([]byte("hello"))
			from, to = accept(t, sv, 2*time.Second), s
			if _, err := io.ReadFull(from, make([]byte, 5)); err != nil {
				t.Fatalf("%s: the greeting: %v", tc.name, err)
			}
			go func() { _, _ = from.Write(randomBytes(size)); _ = from.CloseWrite() }()
		} else {
			// with its first packets, before it has heard anything
			from = s
			go func() { _, _ = from.Write(randomBytes(size)); _ = from.CloseWrite() }()
			to = accept(t, sv, 2*time.Second)
		}
		time.Sleep(time.Second)
		to.mu.Lock()
		held, failed := to.recvHigh-to.consumed, to.err
		to.mu.Unlock()
		from.mu.Lock()
		sent := from.sendNext
		from.mu.Unlock()
		if failed != nil || held > tc.hold || held == 0 || sent > tc.hold+5 {
			t.Fatalf("%s: holds %d bytes unread where %d is the most (error %v); its peer has sent %d", tc.name, held, tc.hold, failed, sent)
		}
		got, err := io.ReadAll(to)
		if err != nil || len(got) != size {
			t.Fatalf("%s: once it reads: %d of %d bytes, %v", tc.name, len(got), size, err)
		}
		cl.Close()
		sv.Close()
	}
}

// An end whose windows are not the usual says so when it has nothing else
// to send: the peer may be waiting on it.
func TestWindowsAreSaidWithNothingElseToSend(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 100e6 / 8, delay: 10 * time.Millisecond, queueLimit: 50 * time.Millisecond}, func(c *Config) {
		if !c.Client {
			c.StreamWindow = 16 << 10
		}
	})
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte("hello"))
	_ = accept(t, sv, 2*time.Second) // which the server neither reads nor answers
	time.Sleep(300 * time.Millisecond)
	cl.mu.Lock()
	heard := cl.peerWindow
	cl.mu.Unlock()
	if heard != 16<<10 {
		t.Fatalf("the client takes the server's stream window to be %d, want the %d the server has", heard, 16<<10)
	}
}

// Ends with the usual windows say nothing of them.
func TestTheUsualWindowsAreNotSaid(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(3000))
	for i := 0; i < 3; i++ {
		h.trip(nil, nil)
	}
	for _, p := range h.sent {
		if has(p, fWindows) {
			t.Fatal("an end with the usual windows said what they are")
		}
	}
	if h.a.windowsDue || h.b.windowsDue {
		t.Fatal("an end with the usual windows still means to say them")
	}
}

// A stream's window follows its reader. Four streams that were read for a
// while and then left -- downloads paused -- hold a round trip or two of
// what each was taking, not a whole window each, which between them was all
// the connection's: a stream opened after them is carried.
func TestStreamsLeftUnreadDoNotStopTheRest(t *testing.T) {
	const window, each, read = 512 << 10, 4 << 20, 1 << 20 // each stream has more to send than is ever read
	cl, sv, _, _ := pair(t, pathSpec{rate: 20e6 / 8, delay: 10 * time.Millisecond, queueLimit: 50 * time.Millisecond},
		func(c *Config) { c.StreamWindow, c.ConnWindow = window, 4*window })
	var left []*Stream
	for i := 0; i < 4; i++ {
		s, _ := cl.Open("x:1")
		go func() { _, _ = s.Write(randomBytes(each)) }()
		left = append(left, accept(t, sv, 2*time.Second))
	}
	done := make(chan error, len(left))
	for _, ss := range left {
		go func() { _, err := io.ReadFull(ss, make([]byte, read)); done <- err }()
	}
	for range left {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1500 * time.Millisecond) // and then nobody reads them: time enough to fill four windows
	var held uint64
	for _, ss := range left {
		ss.mu.Lock()
		held += ss.recvHigh - ss.consumed
		ss.mu.Unlock()
	}
	if held >= 2*window {
		t.Fatalf("four streams left unread hold %d bytes between them, of the %d the connection lets its peer send ahead", held, 4*window)
	}
	s, _ := cl.Open("x:2")
	go func() { _, _ = s.Write(randomBytes(256 << 10)); _ = s.CloseWrite() }()
	got := make(chan int, 1)
	go func() {
		b, _ := io.ReadAll(accept(t, sv, 5*time.Second))
		got <- len(b)
	}()
	select {
	case n := <-got:
		if n != 256<<10 {
			t.Fatalf("the stream opened after them delivered %d of %d bytes", n, 256<<10)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the stream opened after them delivered nothing in 5 s: four streams left unread hold %d bytes", held)
	}
	// One of the four is read again, and is sent the rest.
	go func() { _, err := io.ReadFull(left[0], make([]byte, each-read)); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stream read again after it was left was not sent the rest in 10 s")
	}
}

// The window by the reader's pace: the whole of it before any round trip of
// reading is counted; then four times what the reader takes in a round
// trip, and a step; a first flight at the least, when the reader has
// stopped.
func TestAStreamsWindowIsFourTimesWhatItsReaderTakes(t *testing.T) {
	c := newConn(Config{Client: true, Send: func([]byte) error { return nil }, MaxPacket: func() int { return 1300 }})
	s := newStream(c, 1, "", true)
	now, rtt := time.Now(), 100*time.Millisecond
	trip := func(read uint64) uint64 {
		now = now.Add(rtt)
		s.consumed += read
		s.readerPace(now, rtt)
		return s.window()
	}
	if w := s.window(); w != 8<<20 {
		t.Fatalf("a window of %d before any reading was counted, want the 8 MB it is set to", w)
	}
	s.readerPace(now, rtt)
	var w uint64
	for i := 0; i < 8; i++ {
		w = trip(1 << 20)
	}
	if want := uint64(4<<20 + 4<<20/7); w != want {
		t.Fatalf("a reader taking 1 MB each round trip has a window of %d, want %d: four times that and a step", w, want)
	}
	if w = trip(8 << 20); w != 8<<20 {
		t.Fatalf("a reader taking 8 MB in a round trip has a window of %d, want the 8 MB that is the most", w)
	}
	for i := 0; i < 40; i++ {
		w = trip(0)
	}
	if w != initCwndPackets*1300 {
		t.Fatalf("a reader that has stopped has a window of %d, want a first flight's %d", w, initCwndPackets*1300)
	}
	if w = trip(100 << 10); w != 400<<10+400<<10/7 {
		t.Fatalf("a reader that takes 100 kB again has a window of %d, want %d", w, 400<<10+400<<10/7)
	}
	if s.readerPace(now.Add(rtt), 0); s.window() != w {
		t.Fatal("with no round trip known the window moved")
	}
}

// Streams reset with data on the way to them, as a speed test drops the
// connections it is done with, give the connection's window back: it is not
// worn away until nothing more is sent on any stream. (The loss puts some of
// that data behind the reset, rebuilt after the stream is forgotten.)
func TestResetStreamsDoNotWearTheConnectionsWindowAway(t *testing.T) {
	timed(t, 1, func() string {
		cl, sv, _, _ := pair(t, pathSpec{rate: 100e6 / 8, delay: 50 * time.Millisecond, loss: 0.05, queueLimit: 500 * time.Millisecond}, func(c *Config) {
			c.ConnWindow = 8 << 20
		})
		go func() {
			for {
				ss, err := sv.Accept(context.Background())
				if err != nil {
					return
				}
				go func() {
					_, _ = ss.Read(make([]byte, 2))
					for buf := make([]byte, 64<<10); ; {
						if _, err := ss.Write(buf); err != nil {
							return
						}
					}
				}()
			}
		}()
		read := func(d time.Duration, most int64) int64 {
			s, err := cl.Open("x:1")
			if err != nil {
				return 0
			}
			defer s.Close()
			_, _ = s.Write([]byte("go"))
			_ = s.SetReadDeadline(time.Now().Add(d))
			n, _ := io.CopyN(io.Discard, s, most)
			s.Reset(1)
			return n
		}
		for round := 1; round <= 6; round++ {
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() { defer wg.Done(); read(time.Second, 1<<40) }()
			}
			wg.Wait()
			if n := read(3*time.Second, 64<<10); n < 64<<10 {
				return fmt.Sprintf("after %d rounds of reset streams a new stream read %d bytes in 3 s", round, n)
			}
		}
		return ""
	})
}

// What arrives for a stream already forgotten, past what had arrived of it, is
// taken as read: data reordered behind a reset still counts for the window.
func TestLateDataForAForgottenStreamIsTakenAsRead(t *testing.T) {
	c := New(Config{Send: func([]byte) error { return nil }, MaxPacket: func() int { return 1300 }})
	defer c.Close()
	c.forgotten[4] = goneStream{time.Now(), 1000}
	for _, x := range []struct{ end, want uint64 }{{900, 0}, {1500, 500}, {1500, 500}, {1600, 600}} {
		c.lateData(4, x.end)
		if c.connConsumedBase != x.want {
			t.Fatalf("after data to %d: %d taken as read, want %d", x.end, c.connConsumedBase, x.want)
		}
	}
	c.lateData(6, 5000) // a stream this end never had
	if c.connConsumedBase != 600 {
		t.Fatalf("data for an unknown stream was taken as read: %d", c.connConsumedBase)
	}
}
