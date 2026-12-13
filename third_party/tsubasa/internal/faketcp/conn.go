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
}

// NewEndpoint builds a connection state. isn is our initial sequence number (the
// caller supplies a random one; tests pass a fixed value). isServer=false is the
// dialer (sends SYN); true is the responder (created when a SYN arrives).
func NewEndpoint(localIP [4]byte, localPort uint16, remoteIP [4]byte, remotePort uint16, isn uint32, isServer bool) *Endpoint {
	e := &Endpoint{
		localIP: localIP, localPort: localPort, remoteIP: remoteIP, remotePort: remotePort,
		isServer: isServer, synSeq: isn, sndSeq: isn,
	}
	if isServer {
		e.st = stateInit
	}
	return e
}

func (e *Endpoint) seg(flags uint8, payload []byte) []byte {
	return buildPacket(segment{
		srcIP: e.localIP, dstIP: e.remoteIP, srcPort: e.localPort, dstPort: e.remotePort,
		seq: e.sndSeq, ack: e.rcvSeq, flags: flags, payload: payload,
	})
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
		e.st = stateClosed
		return nil, nil
	}

	switch {
	case e.isServer && (e.st == stateInit || e.st == stateSynRcvd) && s.flags&flagSYN != 0:
		// SYN (or a retransmit): (re)send SYN-ACK.
		e.rcvSeq = s.seq + 1 // the peer's SYN consumes one sequence
		e.sndSeq = e.synSeq
		e.st = stateSynRcvd
		synack := e.seg(flagSYN|flagACK, nil)
		e.sndSeq++ // our SYN-ACK's SYN consumes one
		return [][]byte{synack}, nil

	case !e.isServer && e.st == stateSynSent && s.flags&flagSYN != 0 && s.flags&flagACK != 0:
		// SYN-ACK: complete the handshake with an ACK.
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
		e.rcvSeq = s.seq + uint32(len(s.payload)) // track the byte stream for our ACKs
		deliver = [][]byte{append([]byte(nil), s.payload...)}
	}
	return nil, deliver
}

// Reset returns a RST for this connection (sent on teardown so the peer/middlebox
// sees the flow close cleanly).
func (e *Endpoint) Reset() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seg(flagRST|flagACK, nil)
}
