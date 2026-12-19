// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"reflect"
	"testing"
	"time"
)

func TestEncodeStreamOnPinsPathAndFallsBackWhenDead(t *testing.T) {
	c, _ := pair(t)
	c.OpenPaths(4)

	for want := uint8(0); want < 4; want++ {
		w, err := c.EncodeStreamOn(want, 0x1000+uint32(want), []byte("stripe-stream-pkt"))
		if err != nil {
			t.Fatalf("EncodeStreamOn(%d): %v", want, err)
		}
		if got := pathOf(w); got != want {
			t.Fatalf("EncodeStreamOn(%d) sealed on path %d", want, got)
		}
	}

	// Mark path 2 dead (25 unacked packets older than deadAfter) -> falls back to steady (0).
	old := time.Now().Add(-2 * deadAfter).UnixNano()
	c.ps.send[2].ackedSent.Store(0)
	c.ps.send[2].sent.Store(deadPackets + 5)
	c.ps.send[2].unackedSince.Store(old)

	w, err := c.EncodeStreamOn(2, 0x2002, []byte("fallback-pkt"))
	if err != nil {
		t.Fatal(err)
	}
	if got := pathOf(w); got != c.ps.pickSteady() {
		t.Fatalf("dead path 2 did not fall back to steady (%d): got %d", c.ps.pickSteady(), got)
	}
}

func TestSteadyCooldownPreventsPingPong(t *testing.T) {
	var ps pathSet
	ps.init()
	t0 := time.Unix(1_700_000_000, 0)
	cands := []candidate{
		{id: 0, loss: 0.04, known: true, rtt: 40 * time.Millisecond},
		{id: 1, loss: 0.02, known: true, rtt: 40 * time.Millisecond},
	}
	ps.steady.Store(9)
	ps.steadyLockedAt(cands, []uint8{0}, t0)
	if ps.pickSteady() != 0 {
		t.Fatalf("initial steady = %d, want 0", ps.pickSteady())
	}

	// 2s later path 0 temporarily drops out of active while still alive -> cooldown holds path 0.
	ps.steadyLockedAt(cands, []uint8{1}, t0.Add(2*time.Second))
	if ps.pickSteady() != 0 {
		t.Fatalf("steady switched within cooldown while path 0 was alive: got %d", ps.pickSteady())
	}

	// Past steadyCooldown -> switches to path 1.
	ps.steadyLockedAt(cands, []uint8{1}, t0.Add(steadyCooldown+time.Second))
	if ps.pickSteady() != 1 {
		t.Fatalf("steady did not switch after cooldown: got %d, want 1", ps.pickSteady())
	}

	// If path 1 dies within cooldown -> leaves immediately without waiting 10s.
	cands[1].dead = true
	ps.steadyLockedAt(cands, []uint8{0}, t0.Add(steadyCooldown+2*time.Second))
	if ps.pickSteady() != 0 {
		t.Fatalf("steady stayed on dead path 1: got %d, want 0", ps.pickSteady())
	}
}

func TestKeepaliveOnlyPathDoesNotEvictDataPath(t *testing.T) {
	cands := []candidate{
		// Path 0 carries real data under a shaper (6% loss, 75ms), while path 1 only sends tiny keepalives (0% loss, 40ms).
		{id: 0, loss: 0.06, n: 2000, known: true, rtt: 75 * time.Millisecond, hasData: true},
		{id: 1, loss: 0.00, n: 200, known: true, rtt: 40 * time.Millisecond, hasData: false},
	}
	got := choose(cands, []uint8{0}, 0, 0)
	if !reflect.DeepEqual(got, []uint8{0, 1}) {
		t.Fatalf("idle keepalive-only path evicted active data path: got %v, want [0 1]", got)
	}
}
