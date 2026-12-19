// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// datagramFlow opens a stream for datagrams and returns both ends of it.
func datagramFlow(t *testing.T, cl, sv *Conn) (*Stream, *Stream) {
	t.Helper()
	s, err := cl.Open("udp:x:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SendDatagram([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	ss := accept(t, sv, 3*time.Second)
	if ss.Addr() != "udp:x:1" {
		t.Fatalf("accepted %q", ss.Addr())
	}
	_ = ss.SetReadDeadline(time.Now().Add(3 * time.Second))
	if p, err := ss.ReadDatagram(); err != nil || string(p) != "hello" {
		t.Fatalf("first datagram %q, %v", p, err)
	}
	return s, ss
}

// sendNumbered sends n datagrams of size bytes, numbered, every gap.
func sendNumbered(t *testing.T, s *Stream, n, size int, gap time.Duration) {
	t.Helper()
	for i := 0; i < n; i++ {
		p := make([]byte, size)
		binary.BigEndian.PutUint32(p, uint32(i))
		if err := s.SendDatagram(p); err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		time.Sleep(gap)
	}
}

// readNumbered reads datagrams, from now on, until quiet for wait once the
// returned func is called, which says which numbers came and how often each.
func readNumbered(ss *Stream, wait time.Duration) func() map[uint32]int {
	got := map[uint32]int{}
	done := make(chan struct{})
	sending := make(chan struct{})
	go func() {
		defer close(done)
		for {
			d := time.Hour
			select {
			case <-sending:
				d = wait
			default:
			}
			_ = ss.SetReadDeadline(time.Now().Add(d))
			p, err := ss.ReadDatagram()
			if err != nil {
				select {
				case <-sending:
					return
				default:
					continue
				}
			}
			if len(p) >= 4 {
				got[binary.BigEndian.Uint32(p)]++
			}
		}
	}()
	return func() map[uint32]int {
		close(sending)
		_ = ss.SetReadDeadline(time.Now().Add(wait))
		<-done
		return got
	}
}

// Datagrams arrive once each, as sent, on a path that loses none; and the
// first one, which went before the stream's opening had been read, is there
// for whoever accepts it.
func TestDatagramsArrive(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	s, ss := datagramFlow(t, cl, sv)
	read := readNumbered(ss, 300*time.Millisecond)
	sendNumbered(t, s, 200, 1000, time.Millisecond)
	got := read()
	if len(got) != 200 {
		c, v := cl.Stats(), sv.Stats()
		t.Fatalf("%d of 200 datagrams arrived; sender: sent %d, dropped %d (too old or queue full), lost %d packets; receiver: received %d, overrun %d",
			len(got), c.DatagramsSent, c.DatagramsDropped, c.Lost, v.DatagramsRecv, v.DatagramsOverrun)
	}
	for i, n := range got {
		if n != 1 {
			t.Fatalf("datagram %d arrived %d times", i, n)
		}
	}
}

// Lost, a datagram is not sent again: on a path losing a fifth of its packets
// about a fifth do not arrive, and none arrives twice. With tail repairs, some
// of the packets at the ends of bursts are rebuilt.
func TestLostDatagramsAreNotSentAgain(t *testing.T) {
	for _, repair := range []bool{false, true} {
		cl, sv, up, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 20 * time.Millisecond, loss: 0.2, queueLimit: 50 * time.Millisecond},
			func(c *Config) { c.TailRepair = repair })
		s, ss := datagramFlow(t, cl, sv)
		read := readNumbered(ss, 300*time.Millisecond)
		// Bursts of five, 30 ms apart: each burst's end is a tail.
		for b := 0; b < 60; b++ {
			for i := 0; i < 5; i++ {
				p := make([]byte, 600)
				binary.BigEndian.PutUint32(p, uint32(b*5+i))
				_ = s.SendDatagram(p)
			}
			time.Sleep(30 * time.Millisecond)
		}
		got := read()
		for i, n := range got {
			if n != 1 {
				t.Fatalf("repair %v: datagram %d arrived %d times", repair, i, n)
			}
		}
		up.mu.Lock()
		sent := up.sent
		up.mu.Unlock()
		st := cl.Stats()
		t.Logf("repair %v: %d of 300 datagrams arrived; %d packets sent, %d found lost, %d rebuilt at the far end",
			repair, len(got), sent, st.Lost, sv.Stats().Rebuilt)
		if !repair && (len(got) < 200 || len(got) > 270) {
			t.Fatalf("%d of 300 arrived on a path losing a fifth, nothing sent again", len(got))
		}
		// The loss estimate is still rising this early, and the repairs are
		// sized by it: some are rebuilt, not all.
		if rebuilt := sv.Stats().Rebuilt; repair && rebuilt == 0 {
			t.Fatalf("with tail repairs, nothing rebuilt (%d of 300 arrived)", len(got))
		}
	}
}

// Datagrams wait a short while only: sent far faster than the path takes them,
// most are dropped before they go -- what a router's short queue would do --
// and those that arrive came soon after they were sent.
func TestDatagramsDoNotQueue(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 2e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	s, ss := datagramFlow(t, cl, sv)
	read := readNumbered(ss, 300*time.Millisecond)
	start := time.Now()
	sendNumbered(t, s, 2000, 1000, 0) // 2 MB at once into 2 Mbit/s
	got := read()
	took := time.Since(start)
	st := cl.Stats()
	t.Logf("2000 sent at once into 2 Mbit/s: %d arrived over %v, %d dropped", len(got), took.Round(time.Millisecond), st.DatagramsDropped)
	if st.DatagramsDropped < 1000 || len(got) > 1000 {
		t.Fatalf("%d dropped, %d arrived: datagrams queued", st.DatagramsDropped, len(got))
	}
	if took > 2*time.Second {
		t.Fatalf("what was sent at once took %v to arrive", took)
	}
}

// A datagram no packet can hold is refused at once.
func TestDatagramTooLarge(t *testing.T) {
	cl, _, _, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 5 * time.Millisecond}, nil)
	s, _ := cl.Open("udp:x:1")
	if err := s.SendDatagram(make([]byte, cl.MaxDatagram()+1)); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("err %v", err)
	}
	if err := s.SendDatagram(make([]byte, cl.MaxDatagram())); err != nil {
		t.Fatalf("the largest datagram allowed: %v", err)
	}
}

// A datagram of the largest size fills a packet. An acknowledgement that is
// due goes first, by itself, and the datagram in the next packet; one that
// was only riding along waits. Neither costs the datagram its place.
func TestADatagramThatFillsAPacketIsNotHeldBackByAnAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		now     bool // the acknowledgement is due now, not riding
		packets int
		acked   bool // and it went
	}{
		{"an acknowledgement due now", true, 2, true},
		{"an acknowledgement riding along", false, 1, false},
	} {
		var sent [][]byte
		c := newConn(Config{Client: true, MaxPacket: func() int { return 1300 },
			Send: func(p []byte) error { sent = append(sent, append([]byte(nil), p...)); return nil }})
		s, err := c.Open("udp:x:1")
		if err != nil {
			t.Fatal(err)
		}
		s.openSent, s.openAcked = true, true
		now := time.Now()
		for i := 0; i < 32; i++ { // thirty-two stripes to speak of: a report that does not fit beside the datagram
			c.setOf(uint64(1 + 2*i)).got = 1
			c.arr.add(uint64(1+2*i), 100, now, true)
		}
		if err := s.SendDatagram(make([]byte, c.MaxDatagram())); err != nil {
			t.Fatal(err)
		}
		c.ackNow = tc.now
		if !tc.now {
			c.ackDue = now.Add(10 * time.Millisecond)
		}
		c.sendAll(now)
		c.sendAll(now) // the loop's next turn, which comes at once while there is something to send
		c.publish()
		st := c.Stats()
		if len(sent) != tc.packets || st.DatagramsSent != 1 || st.DatagramsDropped != 0 || c.ackDue.IsZero() == !tc.acked {
			t.Errorf("%s and a datagram of the largest size: %d packets (want %d), %d datagrams sent, %d dropped, acknowledgement still due %v",
				tc.name, len(sent), tc.packets, st.DatagramsSent, st.DatagramsDropped, !c.ackDue.IsZero())
		}
	}
}
