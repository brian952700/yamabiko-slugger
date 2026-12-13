// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "time"

// autoWire is the decision logic for transport=auto with the fake-TCP wire. While
// running on plain UDP it watches for the "UDP is being scrubbed" signature —
// sustained high loss, or hearing nothing back while we are actively sending — and
// on seeing it fires off a fake-TCP probe; if the probe gets through (its handshake
// completes) while UDP stays bad, it switches the session onto the fake-TCP wire.
// This realises the user's "set it to Auto, and when UDP starts getting washed,
// try a few fake-TCP packets and switch over automatically" behaviour.
//
// It is a pure state machine: the client drives it from a ticker, feeding the
// health signals and carrying out the returned action (start/stop a probe, switch
// the wire). Kept here and unit-tested so the policy is correct independent of the
// (Linux, raw-socket) fake-TCP plumbing that executes it.
type wireState int

const (
	wireUDP     wireState = iota // running on plain UDP
	wireProbing                  // UDP looks scrubbed; a fake-TCP probe is in flight
	wireFakeTCP                  // switched onto the fake-TCP wire
)

type wireAction int

const (
	actNone          wireAction = iota
	actStartProbe               // begin sending fake-TCP probe packets
	actSwitchFakeTCP            // re-handshake this session over fake-TCP
	actStopProbe                // UDP recovered, or the probe failed; abandon the probe
)

type autoWire struct {
	st            wireState
	lossTrigger   float64       // UDP loss fraction that flags scrubbing
	silentTrigger time.Duration // inbound silence while actively sending that flags scrubbing
	probeWait     time.Duration // how long to wait for the probe to land before giving up
	probeStart    time.Time
}

func newAutoWire() *autoWire {
	return &autoWire{lossTrigger: 0.15, silentTrigger: 4 * time.Second, probeWait: 3 * time.Second}
}

// scrubbed reports whether the UDP signals look like the path is scrubbing UDP:
// sustained high loss, or we are actively sending yet hearing nothing back (the
// classic blind-UDP-drop signature, distinct from an idle link).
func (a *autoWire) scrubbed(loss float64, sinceRX, sinceTX time.Duration) bool {
	if loss >= a.lossTrigger {
		return true
	}
	return sinceRX >= a.silentTrigger && sinceTX < a.silentTrigger
}

// State reports the current wire choice (for status/metrics).
func (a *autoWire) State() wireState { return a.st }

// switchFailed returns the machine to UDP when a switch it asked for did not
// complete. Left in wireFakeTCP, it would sit on a UDP wire for good: that state
// never acts.
func (a *autoWire) switchFailed() { a.st = wireUDP }

// step advances the decision at time now given current UDP health and whether a
// fake-TCP probe has succeeded, returning the action the caller should take.
func (a *autoWire) step(now time.Time, loss float64, sinceRX, sinceTX time.Duration, probeUp bool) wireAction {
	switch a.st {
	case wireUDP:
		if a.scrubbed(loss, sinceRX, sinceTX) {
			a.st = wireProbing
			a.probeStart = now
			return actStartProbe
		}
	case wireProbing:
		switch {
		case probeUp: // fake-TCP crossed the path while UDP did not — commit to it
			a.st = wireFakeTCP
			return actSwitchFakeTCP
		case !a.scrubbed(loss, sinceRX, sinceTX): // UDP recovered before the probe landed
			a.st = wireUDP
			return actStopProbe
		case now.Sub(a.probeStart) >= a.probeWait: // fake-TCP also blocked; nothing better than UDP
			a.st = wireUDP
			return actStopProbe
		}
	case wireFakeTCP:
		// Committed to fake-TCP. Falling back to UDP if it later recovers is future work.
	}
	return actNone
}
