// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"
)

func TestAutoWireStaysOnHealthyUDP(t *testing.T) {
	a := newAutoWire()
	now := time.Unix(0, 0)
	// low loss, recent RX -> nothing to do
	if act := a.step(now, 0.0, 200*time.Millisecond, 50*time.Millisecond, false); act != actNone {
		t.Fatalf("healthy UDP should be left alone, got action %d", act)
	}
	if a.State() != wireUDP {
		t.Fatalf("state should stay wireUDP, got %d", a.State())
	}
}

func TestAutoWireProbesOnHighLoss(t *testing.T) {
	a := newAutoWire()
	now := time.Unix(0, 0)
	if act := a.step(now, 0.30, 100*time.Millisecond, 10*time.Millisecond, false); act != actStartProbe {
		t.Fatalf("high loss should start a probe, got %d", act)
	}
	if a.State() != wireProbing {
		t.Fatalf("state should be wireProbing")
	}
}

func TestAutoWireProbesOnSilentWhileActive(t *testing.T) {
	a := newAutoWire()
	now := time.Unix(0, 0)
	// no loss signal, but inbound silent 5s while we sent 100ms ago = scrubbed
	if act := a.step(now, 0.0, 5*time.Second, 100*time.Millisecond, false); act != actStartProbe {
		t.Fatalf("silent-while-active should start a probe, got %d", act)
	}
}

func TestAutoWireIdleLinkNotProbed(t *testing.T) {
	a := newAutoWire()
	now := time.Unix(0, 0)
	// inbound silent 5s AND we haven't sent in 5s either = idle, not scrubbed
	if act := a.step(now, 0.0, 5*time.Second, 5*time.Second, false); act != actNone {
		t.Fatalf("an idle link must not be probed, got %d", act)
	}
}

func TestAutoWireSwitchesWhenProbeUp(t *testing.T) {
	a := newAutoWire()
	t0 := time.Unix(0, 0)
	a.step(t0, 0.30, 100*time.Millisecond, 10*time.Millisecond, false) // -> probing
	if act := a.step(t0.Add(time.Second), 0.30, time.Second, 10*time.Millisecond, true); act != actSwitchFakeTCP {
		t.Fatalf("probe up should switch to fake-TCP, got %d", act)
	}
	if a.State() != wireFakeTCP {
		t.Fatalf("state should be wireFakeTCP")
	}
	// committed: further steps are no-ops
	if act := a.step(t0.Add(2*time.Second), 0.0, 10*time.Millisecond, 10*time.Millisecond, false); act != actNone {
		t.Fatalf("committed fake-TCP should be steady, got %d", act)
	}
}

func TestAutoWireReturnsToUDPIfItRecovers(t *testing.T) {
	a := newAutoWire()
	t0 := time.Unix(0, 0)
	a.step(t0, 0.30, 100*time.Millisecond, 10*time.Millisecond, false) // -> probing
	// UDP recovers (loss gone, RX recent) before the probe lands
	if act := a.step(t0.Add(time.Second), 0.0, 100*time.Millisecond, 10*time.Millisecond, false); act != actStopProbe {
		t.Fatalf("UDP recovery should stop the probe, got %d", act)
	}
	if a.State() != wireUDP {
		t.Fatalf("state should return to wireUDP")
	}
}

func TestAutoWireGivesUpWhenProbeTimesOut(t *testing.T) {
	a := newAutoWire()
	t0 := time.Unix(0, 0)
	a.step(t0, 0.30, 100*time.Millisecond, 10*time.Millisecond, false) // -> probing
	// still scrubbed, probe never came up, past probeWait -> give up (UDP is no worse)
	if act := a.step(t0.Add(4*time.Second), 0.30, 4*time.Second, 10*time.Millisecond, false); act != actStopProbe {
		t.Fatalf("probe timeout should stop the probe, got %d", act)
	}
	if a.State() != wireUDP {
		t.Fatalf("state should return to wireUDP after a failed probe")
	}
}

// transport=auto: when a switch to fake-TCP fails, the wire stays UDP, and the next
// scrubbing signal must probe again. The machine used to stay in its fake-TCP
// state, which never acts, so one failed switch ended the fallback for good.
func TestAutoTransportProbesAgainAfterAFailedSwitch(t *testing.T) {
	c := &Client{}
	now := time.Now()
	c.lastRX = now.Add(-10 * time.Second) // hearing nothing while sending: scrubbed
	aw := newAutoWire()
	probes, switches := 0, 0
	startProbe := func() { probes++; c.probeOK.Store(true) } // the probe crosses the path
	switchWire := func() bool { switches++; return false }   // the switch does not complete
	for i := 0; i < 3; i++ {
		now = now.Add(2 * time.Second)
		c.lastTX = now
		c.autoTransportStep(aw, now, startProbe, switchWire)
	}
	if probes != 2 || switches != 1 {
		t.Fatalf("after probe, failed switch, and a tick still scrubbed: %d probes and %d switches, want 2 and 1", probes, switches)
	}
	if aw.State() != wireProbing {
		t.Fatalf("state %v after probing again, want probing", aw.State())
	}
}
