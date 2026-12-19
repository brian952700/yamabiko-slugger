// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import "sync"

type state int

const (
	stateInit    state = iota // server: awaiting SYN
	stateSynSent              // client: SYN sent, awaiting SYN-ACK
	stateSynRcvd              // server: SYN-ACK sent, awaiting ACK
	stateEstab                // handshake complete; data may flow
	stateClosed               // peer reset
)

// Endpoint is one fake-TCP connection's state (one per peer). It is a pure state
// machine: bytes in (OnPacket) and out (Open / Seal) only, so it is testable by
// pairing two Endpoints in memory. The OS glue (raw_linux.go) does the actual
// send/recv and, for a server, demultiplexes peers and owns one Endpoint each.
// It is goroutine-safe (the relay's send and receive run on different goroutines).
type Endpoint struct {
	localIP, remoteIP     [4]byte
	localPort, remotePort uint16
	isServer              bool

	mu     sync.Mutex
	st     state
	sndSeq uint32 // next sequence number to emit
	rcvSeq uint32 // next expected peer sequence (our ACK value)
	synSeq uint32 // our initial sequence number (for retransmitting the SYN/SYN-ACK)

	// What the segments say of a stack (stack.go).
	peer   offer  // what the peer's SYN asked for
	win    uint32 // the receive window this end offers, in bytes
	unread uint32 // what has arrived since this end last sent
	tuned  uint32 // and since the window last grew
	ipID   uint16 // the IP identification of the last packet
}

// NewEndpoint builds a connection state. isn is our initial sequence number (the
// caller supplies a random one; tests pass a fixed value). isServer=false is the
// dialer (sends SYN); true is the responder (created when a SYN arrives).
func NewEndpoint(localIP [4]byte, localPort uint16, remoteIP [4]byte, remotePort uint16, isn uint32, isServer bool) *Endpoint {
	e := &Endpoint{
		localIP: localIP, localPort: localPort, remoteIP: remoteIP, remotePort: remotePort,
		isServer: isServer, synSeq: isn, sndSeq: isn,
		peer: offer{scale: -1}, ipID: uint16(isn>>16) ^ uint16(isn),
	}
	if isServer {
		e.st = stateInit
	}
	return e
}

func (e *Endpoint) seg(flags uint8, payload []byte) []byte {
	s := segment{
		srcIP: e.localIP, dstIP: e.remoteIP, srcPort: e.localPort, dstPort: e.remotePort,
		seq: e.sndSeq, ack: e.rcvSeq, flags: flags, payload: payload,
		window: e.windowField(flags), id: e.ident(flags), ttl: e.ttl(),
	}
	if flags&flagSYN != 0 {
		s.options = e.synOptions()
	}
	return buildPacket(s)
}

// Open returns the handshake packet the dialer should (re)send to start or retry
// the connection: a SYN while not yet established, else nil. Idempotent.
func (e *Endpoint) Open() []byte {
	if e.isServer {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st == stateEstab || e.st == stateClosed {
		return nil
	}
	e.st = stateSynSent
	e.sndSeq = e.synSeq // SYN sits at the ISN
	return e.seg(flagSYN, nil)
}

// Established reports whether the handshake has completed.
func (e *Endpoint) Established() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st == stateEstab
}

// Seal wraps one datagram as a data segment to put on the wire, advancing our
// sequence by its length (so the flow looks like a real byte stream). Returns nil
// until the connection is established.
func (e *Endpoint) Seal(data []byte) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab || len(data) > maxPayload {
		return nil // not established, or would overflow the IP total-length field
	}
	pkt := e.seg(flagPSH|flagACK, data)
	e.sndSeq += uint32(len(data))
	return pkt
}

// OnPacket processes one received IPv4/TCP packet (already filtered to this peer
// by the caller). It returns any packets to send in reply (handshake responses)
// and any datagram payloads recovered for delivery upward.
func (e *Endpoint) OnPacket(raw []byte) (send [][]byte, deliver [][]byte) {
	s, err := parsePacket(raw)
	if err != nil {
		return nil, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if s.flags&flagRST != 0 {
		return e.onReset(s), nil
	}

	switch {
	case e.isServer && (e.st == stateInit || e.st == stateSynRcvd) && s.flags&flagSYN != 0:
		// SYN (or a retransmit): (re)send SYN-ACK.
		e.peer = parseOffer(s.options)
		e.rcvSeq = s.seq + 1 // the peer's SYN consumes one sequence
		e.sndSeq = e.synSeq
		e.st = stateSynRcvd
		synack := e.seg(flagSYN|flagACK, nil)
		e.sndSeq++ // our SYN-ACK's SYN consumes one
		return [][]byte{synack}, nil

	case !e.isServer && e.st == stateSynSent && s.flags&flagSYN != 0 && s.flags&flagACK != 0:
		// SYN-ACK: complete the handshake with an ACK.
		e.peer = parseOffer(s.options)
		e.rcvSeq = s.seq + 1
		e.sndSeq = e.synSeq + 1 // our SYN consumed one
		e.st = stateEstab
		return [][]byte{e.seg(flagACK, nil)}, nil
	}

	// Established (or the final ACK that establishes the server). Accept data and
	// advance our ACK; ignore pure ACKs/keepalives.
	if e.isServer && e.st == stateSynRcvd && s.flags&flagACK != 0 {
		e.st = stateEstab
	}
	if e.st != stateEstab {
		return nil, nil
	}
	if len(s.payload) > 0 {
		// What is acknowledged is the highest byte seen: it does not go back
		// for a segment that arrives out of its order, as no stack's does.
		if end := s.seq + uint32(len(s.payload)); int32(end-e.rcvSeq) > 0 {
			e.rcvSeq = end
		}
		e.arrived(uint32(len(s.payload)))
		deliver = [][]byte{append([]byte(nil), s.payload...)}
	}
	return nil, deliver
}

// onReset takes a reset as RFC 5961 has stacks do, since anyone on the path
// can send one: at the byte expected next it ends the connection; elsewhere
// in the window it is answered with an ACK, which draws an exact reset from a
// peer that did send it; outside, it is dropped. In the handshake a reset
// counts if it answers our SYN (client) or is at the byte after the peer's
// (server).
func (e *Endpoint) onReset(s segment) [][]byte {
	switch e.st {
	case stateSynSent:
		if s.flags&flagACK != 0 && s.ack == e.synSeq+1 {
			e.st = stateClosed
		}
	case stateSynRcvd:
		if s.seq == e.rcvSeq {
			e.st = stateClosed
		}
	case stateEstab:
		win := e.win
		if win == 0 {
			win = synWindow
		}
		switch d := s.seq - e.rcvSeq; {
		case d == 0:
			e.st = stateClosed
		case d < win:
			return [][]byte{e.seg(flagACK, nil)}
		}
	}
	return nil
}

// Reset returns a RST for this connection (sent on teardown so the peer/middlebox
// sees the flow close cleanly).
func (e *Endpoint) Reset() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seg(flagRST|flagACK, nil)
}
