// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"io"
	"testing"
	"time"
)

// A sender's loop turns for a quantum's worth of packets, not for each: a
// turn is a sleep and a wake, and with one to a packet a quarter of a
// sender's processor time went on those. Nor does the application's writing
// turn it while there is already something to send.
func TestTheLoopTurnsForAQuantumsPacketsNotForEach(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 100e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	s, _ := cl.Open("x:1")
	const size = 24 << 20
	go func() { _, _ = s.Write(make([]byte, size)); _ = s.CloseWrite() }()
	n, _ := io.Copy(io.Discard, accept(t, sv, 2*time.Second))
	st := cl.Stats()
	turns := st.Turns[0] + st.Turns[1] + st.Turns[2]
	if n != size || 3*turns > st.SentPackets || 50*st.Turns[2] > st.SentPackets {
		t.Fatalf("%d of %d bytes; the sender's loop turned %d times for %d packets (%d for packets, %d for its timer, %d for the writer and the rest): want a third as many turns as packets at most, and one in fifty for the writer",
			n, size, turns, st.SentPackets, st.Turns[0], st.Turns[1], st.Turns[2])
	}
}

// The pacing by itself: each wake sends a quantum's worth, the wakes are a
// quantum apart, and no packet goes later than a quantum before it is due,
// which is when it went by itself.
func TestAPacingWakeSendsAQuantumsWorth(t *testing.T) {
	c := newConn(Config{Client: true, Send: func([]byte) error { return nil }})
	const gap = 50 * time.Microsecond // between packets at the pacing rate: twenty to a quantum
	now := time.Unix(1_700_000_000, 0)
	c.nextSend = now
	for wake := 0; wake < 6; wake++ {
		n := 0
		for c.paceMaySend(now) {
			if due := c.nextSend; now.After(due.Add(-pacingQuantum)) && wake > 0 {
				t.Fatalf("wake %d: a packet due at %v went at %v, later than a quantum before", wake, due.Sub(time.Unix(1_700_000_000, 0)), now.Sub(time.Unix(1_700_000_000, 0)))
			}
			c.nextSend = c.nextSend.Add(gap) // as sending one moves it on
			n++
		}
		sleep := c.paceWake().Sub(now)
		if wake > 0 && (n < 18 || n > 22) {
			t.Fatalf("wake %d sent %d packets, want the twenty of a quantum", wake, n)
		}
		if sleep < pacingQuantum*9/10 || sleep > pacingQuantum*11/10 {
			t.Fatalf("after wake %d the loop sleeps %v, want a quantum", wake, sleep)
		}
		now = now.Add(sleep)
	}
}

// A writer waiting for room is woken when the turn that took bytes ends, not
// by each packet that takes some.
func TestAWriterIsWokenOnceATurn(t *testing.T) {
	c := newConn(Config{Client: true, SendBuffer: 4096, Send: func([]byte) error { return nil }, MaxPacket: func() int { return 1300 }})
	s, _ := c.Open("x:1")
	go func() { _, _ = s.Write(make([]byte, 3*4096)) }()
	waiting := func() int {
		time.Sleep(30 * time.Millisecond)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.sendQ.len()
	}
	if n := waiting(); n != 4096 {
		t.Fatalf("%d bytes wait to be sent, want the 4096 the buffer holds", n)
	}
	for i := 0; i < 3; i++ { // three packets of a turn take their bytes
		s.mu.Lock()
		s.takeBytes(nil, 1000)
		s.mu.Unlock()
	}
	if n := waiting(); n != 1096 {
		t.Fatalf("%d bytes wait to be sent before the turn ended, want 1096: the writer was let on by a packet", n)
	}
	c.wakeWriters()
	if n := waiting(); n != 4096 {
		t.Fatalf("%d bytes wait to be sent after the turn ended, want 4096: the writer was not woken", n)
	}
}
