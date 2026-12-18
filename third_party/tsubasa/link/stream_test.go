// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Every stream packet size up to MaxStreamPayload goes out as one datagram of
// a legal size and comes back as itself, with FEC on or off.
func TestStreamPacketsRoundTripAtEverySize(t *testing.T) {
	for _, fecOn := range []bool{false, true} {
		cli, srv := pair(t)
		if fecOn {
			cli.EnableFEC(8, 2)
			srv.EnableFEC(8, 2)
		}
		max := cli.MaxStreamPayload()
		if max < 1300 {
			t.Fatalf("fec %v: MaxStreamPayload %d: a 1452-byte path should carry far more", fecOn, max)
		}
		for n := 0; n <= max; n++ {
			pkt := bytes.Repeat([]byte{byte(n)}, n)
			w, err := cli.EncodeStream(77, pkt)
			if err != nil {
				t.Fatalf("fec %v: encode %d: %v", fecOn, n, err)
			}
			assertLegal(t, [][]byte{w})
			evs, err := srv.Decode(w)
			ev := one(t, evs, err)
			if ev.Type != EventStream || ev.Token != 77 || !bytes.Equal(ev.Data, pkt) {
				t.Fatalf("fec %v: size %d came back as %v token %d len %d", fecOn, n, ev.Type, ev.Token, len(ev.Data))
			}
		}
		if _, err := cli.EncodeStream(77, make([]byte, max+1)); err == nil {
			t.Fatalf("fec %v: a packet over MaxStreamPayload was accepted", fecOn)
		}
	}
}

// With the window reaching the MTU, stream packets stay below it.
func TestStreamPacketsStayUnderAWindowThatReachesTheMTU(t *testing.T) {
	cli, srv := pair(t)
	win := sizing.Window{Lo: 900, Hi: 1500}
	if err := cli.SetWindow(win, 1452); err != nil {
		t.Fatal(err)
	}
	max := cli.MaxStreamPayload()
	for n := 0; n <= max; n++ {
		w, err := cli.EncodeStream(1, make([]byte, n))
		if err != nil {
			t.Fatalf("encode %d: %v", n, err)
		}
		if len(w) >= win.Lo {
			t.Fatalf("size %d went out as %d bytes, inside the window", n, len(w))
		}
		evs, err := srv.Decode(w)
		if ev := one(t, evs, err); ev.Type != EventStream || len(ev.Data) != n {
			t.Fatalf("size %d decoded as %v/%d", n, ev.Type, len(ev.Data))
		}
	}
	if _, err := cli.EncodeStream(1, make([]byte, max+1)); err == nil {
		t.Fatal("a packet over MaxStreamPayload was accepted")
	}
}

// EncodeStreamOn pins stream packets to an open, live path and falls back to
// pickSteady when the requested path is unopened or dead.
func TestEncodeStreamOnPinsPathAndFallsBackWhenDead(t *testing.T) {
	cli, srv := pair(t)
	cli.OpenPaths(4)
	payload := []byte("sharded-stream-packet")

	// Open live path 2 stays pinned on path 2.
	w2, err := cli.EncodeStreamOn(2, 1002, payload)
	if err != nil {
		t.Fatalf("EncodeStreamOn(2): %v", err)
	}
	if p := pathOf(w2); p != 2 {
		t.Fatalf("EncodeStreamOn(2) went on path %d, want 2", p)
	}
	evs, gotPath, err := srv.DecodeOn(w2)
	if err != nil || gotPath != 2 || len(evs) != 1 || evs[0].Token != 1002 {
		t.Fatalf("DecodeOn: path=%d evs=%v err=%v", gotPath, evs, err)
	}

	// Unopened path 5 falls back to steady (0).
	w5, err := cli.EncodeStreamOn(5, 1005, payload)
	if err != nil {
		t.Fatalf("EncodeStreamOn(5): %v", err)
	}
	if p := pathOf(w5); p != 0 {
		t.Fatalf("unopened path 5 went on path %d, want fallback 0", p)
	}

	// Mark path 2 dead: EncodeStreamOn(2) must fall back to steady (0).
	cli.ps.send[2].sent.Store(deadPackets + 5)
	cli.ps.send[2].ackedSent.Store(0)
	cli.ps.send[2].unackedSince.Store(time.Now().Add(-deadAfter - time.Second).UnixNano())
	wDead, err := cli.EncodeStreamOn(2, 1002, payload)
	if err != nil {
		t.Fatalf("EncodeStreamOn(dead 2): %v", err)
	}
	if p := pathOf(wDead); p != 0 {
		t.Fatalf("dead path 2 went on path %d, want fallback 0", p)
	}
}
