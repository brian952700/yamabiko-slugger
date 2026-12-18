// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package stream carries reliable, ordered byte streams over an unreliable
// datagram channel: the tunnel's encrypted session. It lets one end take an
// application's TCP connection where it starts and the other open its own TCP
// connection to where it was going, so that the long, lossy part of the way is
// covered by this layer instead of by the end-to-end TCP. That matters because
// a TCP sender halves its rate at every loss it sees and is clocked by the
// other end's acknowledgements; here loss is repaired by retransmission alone,
// and the rate comes from bbr, which a path that drops at random does not slow.
//
// Loss detection and the round-trip estimate follow QUIC's (RFC 9002): a packet
// is lost once three later ones are acknowledged, or once it has waited 9/8 of a
// round trip behind an acknowledged one; a probe timeout covers the tail.
package stream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config sets up one end of a connection.
type Config struct {
	// Client opens streams; the other end accepts them. (Stream numbers: odd
	// from the client, even from the server.)
	Client bool
	// Send transmits one packet. It is called from the connection's own
	// goroutine and may block briefly.
	Send func(p []byte) error
	// SendBatch, when set, transmits several packets at once in place of Send:
	// what one turn of the loop sends, in a single call (a system call that
	// sends many datagrams costs about what one that sends one does).
	SendBatch func(pkts [][]byte) error
	// MaxPacket is the largest packet Send can carry, read before each packet.
	MaxPacket func() int
	// StreamWindow and ConnWindow bound what the peer may send ahead of what the
	// application has read, per stream and for the connection.
	StreamWindow uint64
	ConnWindow   uint64
	// SendBuffer bounds the bytes a stream holds that the peer has not yet
	// acknowledged; Write blocks beyond it.
	SendBuffer int
	// SendBufferFunc, when set, dynamically computes the per-stream send buffer
	// bound given the number of currently open streams on this connection.
	// Falls back to SendBuffer when nil or returning <= 0.
	SendBufferFunc func(activeStreams int) int
	// MaxAckDelay is how long a receiver may hold an acknowledgement back.
	MaxAckDelay time.Duration
	// MaxStreams bounds the streams the peer may have open at once.
	MaxStreams int
	// InitialRTT is the round trip assumed until one is measured: the tunnel's
	// own estimate, when it has one (default 300ms).
	InitialRTT time.Duration
	// Resume, when set, is what an earlier connection measured of this path:
	// the connection starts near that rate instead of from the initial window,
	// carefully (resume.go, RFC 9959).
	Resume *Resume
	// TailRepair protects the ends of bursts with repair symbols (tail.go), so
	// that what is lost there is rebuilt on arrival instead of sent again a
	// round trip later. Both ends must have it to use it; either may send them.
	TailRepair bool
	// IdleTimeout closes the connection when nothing has arrived for this long
	// (0: never).
	IdleTimeout time.Duration
	// Keepalive sends a PING after this long without sending, while streams are
	// open, so that an idle stream keeps the far end from timing out (0: never).
	Keepalive time.Duration
	Logf      func(string, ...any)
}

func (c *Config) defaults() {
	if c.StreamWindow == 0 {
		c.StreamWindow = 8 << 20
	}
	if c.ConnWindow == 0 {
		c.ConnWindow = 32 << 20
	}
	if c.SendBuffer == 0 {
		c.SendBuffer = 8 << 20
	}
	if c.MaxAckDelay == 0 {
		c.MaxAckDelay = 5 * time.Millisecond
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 1024
	}
	if c.InitialRTT == 0 {
		c.InitialRTT = 300 * time.Millisecond
	}
	if c.MaxPacket == nil {
		c.MaxPacket = func() int { return 1200 }
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

var (
	// ErrClosed is the connection closed under the stream.
	ErrClosed = errors.New("stream: connection closed")
	// ErrReset is the stream aborted by either end.
	ErrReset = errors.New("stream: reset")
)

const (
	ackEvery      = 8  // acknowledge at once after this many packets that ask for one
	maxAckRanges  = 32 // ranges an ACK reports
	maxRecvRanges = 64 // ranges of received packet numbers remembered
	packetThresh  = 3  // RFC 9002 kPacketThreshold
	inQueue       = 4096
	maxPTOProbes  = 2
	resetStopped  = 4         // reset code: data for a stream closed here
	maxShortBurst = 256 << 10 // a burst after a pause this short goes out within a quarter round trip
	maxBatch      = 64        // packets handed to SendBatch at once, at most
	// pacingQuantum: packets due within this go out together, one wakeup and
	// one batch, rather than one wakeup each (at 40 Mbit/s, about four).
	pacingQuantum  = time.Millisecond
	minPacketBytes = 256
	// noPacketPoll: how often the loop looks again while no packet can go.
	noPacketPoll = 20 * time.Millisecond
)

// Conn is one end of a connection.
type Conn struct {
	cfg Config

	in     chan []byte
	wake   chan struct{}
	done   chan struct{}
	closeO sync.Once
	accept chan *Stream

	mu          sync.Mutex // guards streams, nextID, closed
	streams     map[uint64]*Stream
	streamCount atomic.Int32 // len(streams), mirrored for lock-free SendBufferFunc
	nextID      uint64
	closed      bool

	// Everything below belongs to the connection's goroutine.
	pn       uint64
	unacked  []*sentPacket // ack-eliciting packets in send order, acknowledged or lost ones nil'd
	inflight int

	largestAcked    uint64
	haveAcked       bool
	srtt, rttvar    time.Duration
	latestRTT       time.Duration
	minRTT          time.Duration
	lossTime        time.Time
	ptoCount        int
	lastEliciting   time.Time
	probesDue       int
	delivered       uint64
	deliveredAt     time.Time
	firstSentAt     time.Time
	appLimitedUntil uint64
	cc              *bbr
	nextSend        time.Time

	recvd        rangeSet
	largestRecv  uint64
	largestAt    time.Time
	elicitedNoAk int
	gapAckAt     uint64        // acknowledge at once when this packet arrives: a gap's third later packet
	ackThresh    int           // acknowledge after this many packets that ask for one (the peer's fAckFreq)
	ackDelay     time.Duration // or this long after the first of them
	peerAfSeq    uint64        // the peer's latest fAckFreq
	afSeq        uint64        // ours: the latest sent, and what it asked
	afThresh     int
	afDelay      time.Duration
	ackDue        time.Time
	lastAckAt     time.Time // when an ACK was last sent (throttles jitter gap-ACK storms)
	lastReorderAt time.Time // when a non-duplicate wire packet last arrived out of order
	inTailDecode  bool      // true while re-injecting a Tail-FEC rebuilt packet into onPacket
	ackNow        bool

	connPeerMax  uint64 // the peer lets us send this many new bytes in all
	connSent     uint64
	connRecvMax  uint64 // what we have let the peer send
	connRecvd    uint64 // highest offsets received, summed over streams
	connConsumed uint64
	ctrl         []ctrlFrame

	lastRecv     time.Time // when a packet last arrived
	lastSendAt   time.Time // when an ack-eliciting packet last went out
	pingDue      bool
	pingReq      chan struct{}
	dumpReq      chan chan string
	sentBytes    uint64 // handed to Send, every kind of packet
	sentPackets  uint64
	lostBytes    uint64     // of packets found lost
	trace        [24]string // the latest notable events, for Dump
	traceN       int
	outq         [][]byte  // packets built and waiting for SendBatch
	sendErrAt    time.Time // when a failed Send was last logged
	sendErrCount int

	tail           tailSender
	cr             careful
	reo            reorder
	spurious       uint64        // packets found lost that arrived after all
	copiesSent     uint64        // extra copies of packets carrying data lost more than once
	dgOut          []outDatagram // datagrams queued to go (datagram.go), under mu
	dgSent         uint64        // under mu
	dgDropped      uint64        // under mu
	dgRecv         uint64
	dgOverrun      uint64        // received, and dropped unread: the stream held maxDatagramsIn
	laterCopies    []laterCopy   // copies still to send, by when
	copyCredit     int           // bytes of copies that may yet be sent (copiesFor)
	lossPermille   atomic.Uint32 // tail.lossEWMA as last published, for PacketLoss
	newData        bool          // the packet being built carries data never sent before
	backlog        uint64        // bytes the streams hold unsent, as of the turn's start
	burstLeft      int           // bytes of a short burst after a pause still to send at burstRate
	burstRate      float64       // bytes per second
	tailSets       []*tailSet
	recvRing       [recvRing]sentRecord
	tailRebuilt    uint64          // packets rebuilt from repairs
	rebuiltReports []rebuiltReport // and the reports of them the next ACKs carry
	lostCount      uint64
	ptoTotal       uint64

	snap             Stats                // published by the loop under mu, for Stats
	connConsumedBase uint64               // what streams since forgotten had consumed
	closedPeer       map[uint64]time.Time // peer streams forgotten lately: late packets for them are ignored
}

type ctrlFrame struct {
	typ  byte
	id   uint64
	max  uint64
	off  uint64
	code byte
}

// sentPacket is what a packet carried, to repeat it if lost.
type sentPacket struct {
	pn          uint64
	at          time.Time
	size        int
	frames      []sentFrame
	delivered   uint64
	deliveredAt time.Time
	firstSentAt time.Time
	appLimited  bool
	phase       uint8 // the congestion controller's, when it was sent
	gapSeen     bool  // an acknowledgement has reported it missing
	rebuilt     bool  // the peer rebuilt it from repairs
	copied      bool  // sent in more than one copy (packetCopies)
	lastCopyAt  time.Time
	repairedAt  time.Time // when a round of tail repairs covering it went out
}

type sentFrame struct {
	typ      byte
	id       uint64
	off, len uint64
	fin      bool
	max      uint64
	code     byte
	tries    uint8 // stream data: how many times before it was lost
}

// New starts a connection. Feed it the packets that arrive with Receive.
func New(cfg Config) *Conn {
	c := newConn(cfg)
	go c.run()
	return c
}

// newConn is a connection whose loop is not running: New starts it, and tests
// that drive the loop's parts themselves leave it off.
func newConn(cfg Config) *Conn {
	cfg.defaults()
	c := &Conn{
		cfg:         cfg,
		in:          make(chan []byte, inQueue),
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		accept:      make(chan *Stream, 64),
		streams:     make(map[uint64]*Stream),
		connPeerMax: cfg.ConnWindow,
		connRecvMax: cfg.ConnWindow,
		closedPeer:  make(map[uint64]time.Time),
		pingReq:     make(chan struct{}, 1),
		dumpReq:     make(chan chan string),
		lastRecv:    time.Now(),
	}
	if cfg.Client {
		c.nextID = 1
	} else {
		c.nextID = 2
	}
	mss := cfg.MaxPacket()
	if mss < 1200 {
		mss = 1200 // not known yet: a typical path's
	}
	c.cc = newBBR(mss)
	c.tail.init(mss)
	c.ackThresh, c.ackDelay = ackEvery, cfg.MaxAckDelay
	c.crStart(cfg.Resume)
	return c
}

// Receive hands the connection a packet that arrived, and p with it: the
// caller must not touch p again. It does not block: when the connection is
// this far behind, the packet is dropped, as the path would.
func (c *Conn) Receive(p []byte) {
	select {
	case c.in <- p:
	default:
	}
}

// Close ends the connection; its streams fail with ErrClosed.
func (c *Conn) Close() {
	c.closeO.Do(func() {
		c.mu.Lock()
		c.closed = true
		ss := make([]*Stream, 0, len(c.streams))
		for _, s := range c.streams {
			ss = append(ss, s)
		}
		c.mu.Unlock()
		close(c.done)
		for _, s := range ss {
			s.fail(ErrClosed)
		}
	})
}

// Ping makes the connection send a packet that asks for an acknowledgement:
// after the path under it changes, so that the far end learns the new one.
func (c *Conn) Ping() {
	select {
	case c.pingReq <- struct{}{}:
	default:
	}
}

// Dump describes the connection's state, for diagnosis.
func (c *Conn) Dump() string {
	r := make(chan string, 1)
	select {
	case c.dumpReq <- r:
		return <-r
	case <-c.done:
		return "closed"
	case <-time.After(time.Second):
		return "the connection's loop did not answer"
	}
}

// note records an event for Dump.
func (c *Conn) note(format string, a ...any) {
	c.trace[c.traceN%len(c.trace)] = time.Now().Format("15:04:05.000000 ") + fmt.Sprintf(format, a...)
	c.traceN++
}

func (c *Conn) dump(now time.Time) string {
	var b strings.Builder
	for i := c.traceN - len(c.trace); i < c.traceN; i++ {
		if i >= 0 {
			fmt.Fprintf(&b, "  | %s\n", c.trace[i%len(c.trace)])
		}
	}
	fmt.Fprintf(&b, "bbr round %d filled %v app-limited until %d (delivered %d)\n", c.cc.round, c.cc.filled, c.appLimitedUntil, c.delivered)
	fmt.Fprintf(&b, "pn %d inflight %d cwnd %d unacked %d srtt %v minrtt %v pto#%d probes %d ping %v bbr %d bw %.0f nextSend %v lastRecv %v ago lossTime %v ackDue %v ctrl %d conn sent %d/%d recv %d/%d",
		c.pn, c.inflight, c.cc.cwnd(), len(c.unacked), c.srtt, c.minRTT, c.ptoCount, c.probesDue, c.pingDue, c.cc.mode, c.cc.bw.get(),
		c.nextSend.Sub(now), now.Sub(c.lastRecv), !c.lossTime.IsZero(), !c.ackDue.IsZero(), len(c.ctrl), c.connSent, c.connPeerMax, c.connRecvd, c.connRecvMax)
	c.mu.Lock()
	for id, s := range c.streams {
		s.mu.Lock()
		fmt.Fprintf(&b, "\n  stream %d local %v open %v/%v send base %d next %d buf %d fin %v/%v/%v retx %v peerMax %d | recv next %d high %d max %d fin %v segs %d readBuf %d err %v",
			id, s.local, s.openSent, s.openAcked, s.sendBase, s.sendNext, s.sendQ.len(), s.writeClosed, s.finSent, s.finAcked, s.retx.r, s.peerMax,
			s.recvNext, s.recvHigh, s.recvMax, s.finRecv, len(s.segs), s.readQ.len(), s.err)
		s.mu.Unlock()
	}
	c.mu.Unlock()
	return b.String()
}

// Done is closed when the connection is.
func (c *Conn) Done() <-chan struct{} { return c.done }

// sendBufferLimit returns the current per-stream send buffer limit without
// taking c.mu (safe to call while holding Stream.mu).
func (c *Conn) sendBufferLimit() int {
	if c.cfg.SendBufferFunc != nil {
		if n := c.cfg.SendBufferFunc(int(c.streamCount.Load())); n > 0 {
			return n
		}
	}
	return c.cfg.SendBuffer
}

// Open starts a stream to addr (the far end connects there). Data written to it
// goes out at once, in the same packet as the request when it is there in time:
// nothing waits for the far end to answer.
func (c *Conn) Open(addr string) (*Stream, error) {
	if len(addr) > 255 {
		return nil, errors.New("stream: address too long")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	s := newStream(c, c.nextID, addr, true)
	c.nextID += 2
	c.streams[s.id] = s
	c.streamCount.Store(int32(len(c.streams)))
	c.mu.Unlock()
	c.signal()
	return s, nil
}

// Accept waits for a stream the peer opened.
func (c *Conn) Accept(ctx context.Context) (*Stream, error) {
	select {
	case s := <-c.accept:
		return s, nil
	case <-c.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Stats is a snapshot of the connection's estimates.
type Stats struct {
	SRTT, MinRTT time.Duration
	Bandwidth    float64 // bytes per second
	Cwnd         int
	Inflight     int
	Streams      int
	// TailRepairs counts repair packets sent; TailRebuilt, packets rebuilt
	// from the peer's. TailRounds counts the rounds the repairs went in, and
	// TailEarly those after which the burst went on: sent before it ended.
	TailRepairs, TailRebuilt, TailRounds, TailEarly uint64
	// Lost counts packets found lost (and their data sent again); PTOs, probe
	// timeouts.
	Lost, PTOs uint64
	// Spurious counts packets found lost that were acknowledged after all
	// (reordering taken for loss).
	Spurious uint64
	// Copies counts extra copies sent of packets whose data had been lost
	// more than once.
	Copies uint64
	// Datagrams sent, dropped before they could go (too old, the queue full,
	// too large), received, and received but dropped unread because the
	// reader fell maxDatagramsIn behind.
	DatagramsSent, DatagramsDropped, DatagramsRecv, DatagramsOverrun uint64
	// Filled says startup has seen the pipe full at least once (the bandwidth
	// estimate is the path's, not a guess); Loss is the random loss measured,
	// or -1 when none was.
	Filled bool
	Loss   float64
	// SentBytes and SentPackets count what was handed to Send, every kind of
	// packet; LostBytes, the bytes of packets found lost; DeliveredBytes, of
	// packets acknowledged.
	SentBytes, SentPackets, LostBytes, DeliveredBytes uint64
	// Mode is the rate control's state ("startup", "drain", "probe-bw",
	// "probe-rtt"); PacingRate what it sends at now, bytes per second, the
	// loss it makes up for included; LossFactor that share; LossBelow and
	// LossAt the loss of packets sent below the estimated rate and at it;
	// Overdriven that the second is markedly the higher.
	Mode              string
	PacingRate        float64
	LossFactor        float64
	LossBelow, LossAt float64
	Overdriven        bool
	// PacketLoss is the share of packets lost lately, whatever lost them.
	PacketLoss float64
	// Resume says what became of Config.Resume: "" (there was none),
	// "waiting" (for a round trip and more to send than the initial window),
	// "jumped", "validated", "retreated" or "not used: ...".
	Resume string
}

// Stats reads the estimates as the connection last published them.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snap
}

// publish refreshes what Stats returns; the loop calls it.
func (c *Conn) publish() {
	st := Stats{SRTT: c.srtt, MinRTT: c.minRTT, Bandwidth: c.cc.bw.get(), Cwnd: c.cc.cwnd(), Inflight: c.inflight,
		TailRepairs: c.tail.repairs, TailRebuilt: c.tailRebuilt, TailRounds: c.tail.rounds, TailEarly: c.tail.early,
		Lost: c.lostCount, PTOs: c.ptoTotal,
		Filled: c.cc.filled, Loss: -1, Resume: c.cr.outcome, Spurious: c.spurious, Copies: c.copiesSent,
		DatagramsRecv: c.dgRecv, DatagramsOverrun: c.dgOverrun,
		SentBytes: c.sentBytes, SentPackets: c.sentPackets, LostBytes: c.lostBytes, DeliveredBytes: c.delivered,
		Mode: c.cc.mode.String(), PacingRate: c.cc.pacingRate(c.srtt), LossFactor: c.cc.lossFactor(),
		LossBelow: c.cc.lossDown, LossAt: c.cc.lossUp, Overdriven: c.cc.congested,
		PacketLoss: c.tail.lossEWMA}
	if c.cc.fateRuns > 0 {
		st.Loss = c.cc.lossDown
	}
	c.lossPermille.Store(uint32(c.tail.lossEWMA * 1000))
	c.mu.Lock()
	st.Streams = len(c.streams)
	st.DatagramsSent, st.DatagramsDropped = c.dgSent, c.dgDropped
	c.snap = st
	c.mu.Unlock()
}

// PacketLoss is the share of packets lost lately, as last published. It takes
// no lock: SendBatch may call it.
func (c *Conn) PacketLoss() float64 { return float64(c.lossPermille.Load()) / 1000 }

func (c *Conn) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Conn) run() {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		select {
		case p := <-c.in:
			now := time.Now()
			c.onPacket(p, now)
			for i := 0; i < 64; i++ { // take what else is waiting before replying
				select {
				case p := <-c.in:
					c.onPacket(p, time.Now())
					continue
				default:
				}
				break
			}
		case <-c.wake:
		case <-c.pingReq:
			c.pingDue = true
		case r := <-c.dumpReq:
			r <- c.dump(time.Now())
		case <-t.C:
		case <-c.done:
			return
		}
		now := time.Now()
		c.onTimers(now)
		c.sendAll(now)
		c.reap()
		c.publish()
		t.Reset(c.nextDeadline(time.Now()))
	}
}

// ---- receiving ----

func (c *Conn) onPacket(p []byte, now time.Time) {
	pn, frames, err := parsePacket(p)
	if err != nil {
		return
	}
	c.lastRecv = now
	dup := c.recvd.contains(pn)
	if !dup {
		c.recvRing[pn%recvRing] = sentRecord{pn: pn, b: p} // to decode repairs with
	}
	c.recvd.add(pn, pn+1)
	c.recvd.keepNewest(maxRecvRanges)
	if !dup && len(c.tailSets) > 0 {
		defer c.tailOnData(pn, now)
	}
	eliciting := false
	for _, f := range frames {
		if f.typ != fAck && f.typ != fRepair && f.typ != fRebuilt { // fAckFreq asks for one: it is sent again if lost
			eliciting = true
		}
	}
	if pn > c.largestRecv || c.largestAt.IsZero() {
		if !c.largestAt.IsZero() && pn != c.largestRecv+1 {
			c.wantGapAck(now, false) // 0ms immediate ACK on pure-loss links; throttled under reordering jitter
			// and again once enough later packets are in for its rule to
			// take the missing one for lost, as TCP's duplicate ACKs do
			if m := c.largestRecv + 1; pn < m+packetThresh {
				c.gapAckAt = m + packetThresh
			}
		} else if c.gapAckAt != 0 && pn >= c.gapAckAt {
			c.wantGapAck(now, false)
			c.gapAckAt = 0
		}
		c.largestRecv, c.largestAt = pn, now
	} else {
		reordered := !dup && !c.inTailDecode && pn < c.largestRecv
		if reordered {
			c.lastReorderAt = now
		}
		if eliciting {
			c.wantGapAck(now, reordered) // late or repeated: throttled under reordering jitter
		}
	}
	if eliciting {
		c.elicitedNoAk++
		if c.elicitedNoAk >= c.ackThresh {
			c.ackNow = true
		} else if c.ackDue.IsZero() {
			c.ackDue = now.Add(c.ackDelay)
		}
	}
	if dup {
		return
	}
	for i := range frames {
		f := &frames[i]
		switch f.typ {
		case fAck:
			c.onAck(f, now)
		case fRepair:
			if c.elicitedNoAk > 0 {
				// Repairs go out when a burst has ended: what arrived of it
				// is acknowledged now, not when the ACK timer fires. The
				// sender's probe timeout allows the timer's delay and little
				// more, and an ACK late by the timer's own lateness set it off.
				c.ackNow = true
			}
			c.tailOnRepair(f, now)
		case fRebuilt:
			c.onRebuilt(f.off, f.max)
		case fDatagram:
			if s := c.peerStream(f.id); s != nil {
				if s.pushDatagram(append([]byte(nil), f.data...)) {
					c.dgOverrun++
				}
				c.dgRecv++
			}
		case fAckFreq:
			if f.id > c.peerAfSeq {
				c.peerAfSeq = f.id
				c.ackThresh = int(min(max(f.max, 1), ackEvery))
				c.ackDelay = min(time.Duration(f.off)*time.Microsecond, c.cfg.MaxAckDelay)
			}
		case fStream:
			if s := c.peerStream(f.id); s != nil {
				c.onStreamData(s, f.off, f.data, f.fin)
			}
		case fOpen:
			if s := c.peerStream(f.id); s != nil {
				s.mu.Lock()
				announce := s.addr == "" && !s.accepted
				s.addr = f.addr
				s.accepted = s.accepted || announce
				s.mu.Unlock()
				if announce {
					select {
					case c.accept <- s:
					default:
						c.resetStream(s, 1)
					}
				}
			}
		case fMaxData:
			if f.id == 0 {
				if f.max > c.connPeerMax {
					c.connPeerMax = f.max
				}
			} else if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if f.max > s.peerMax {
					s.peerMax = f.max
				}
				s.mu.Unlock()
			}
		case fReset:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.resetRecv = true
				s.mu.Unlock()
				s.fail(ErrReset)
			}
		}
	}
}

// wantGapAck requests an immediate ACK for a gap or out-of-order packet.
// On ordered pure-loss links it fires immediately (0ms extra delay); when
// packet reordering has been observed recently (within 1s), it throttles
// back-to-back gap ACKs to at most once per 1-2ms or every half ackThresh
// eliciting packets to prevent 1:1 jitter ACK storms.
func (c *Conn) wantGapAck(now time.Time, reordered bool) {
	if !reordered && (c.lastReorderAt.IsZero() || now.Sub(c.lastReorderAt) >= time.Second) {
		c.ackNow = true
		return
	}
	gapMin := min(max(c.ackDelay/2, time.Millisecond), 2*time.Millisecond)
	if c.lastAckAt.IsZero() || now.Sub(c.lastAckAt) >= gapMin || c.elicitedNoAk+1 >= max(2, c.ackThresh/2) {
		c.ackNow = true
		return
	}
	due := c.lastAckAt.Add(gapMin)
	if c.ackDue.IsZero() || due.Before(c.ackDue) {
		c.ackDue = due
	}
}

func (c *Conn) stream(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

// peerStream finds a stream by number, making one when the peer opens it.
func (c *Conn) peerStream(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.streams[id]; s != nil {
		return s
	}
	peerOdd := !c.cfg.Client
	if id == 0 || (id%2 == 1) != peerOdd || c.closed {
		return nil // ours and gone, or not a number the peer may use
	}
	if _, gone := c.closedPeer[id]; gone {
		return nil // finished here; this is a late copy
	}
	n := 0
	for sid := range c.streams {
		if (sid%2 == 1) == peerOdd {
			n++
		}
	}
	if n >= c.cfg.MaxStreams {
		return nil
	}
	s := newStream(c, id, "", false)
	c.streams[id] = s
	c.streamCount.Store(int32(len(c.streams)))
	return s
}

func (c *Conn) onStreamData(s *Stream, off uint64, data []byte, fin bool) {
	end := off + uint64(len(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetRecv || s.resetSent {
		return
	}
	if end > s.recvMax {
		s.mu.Unlock()
		c.resetStream(s, 2) // the peer ignored flow control
		s.mu.Lock()
		return
	}
	if s.readClosed && end > s.recvNext && len(data) > 0 {
		// Closed here, and the peer still sends: as TCP answers data for a
		// closed socket with a reset, so that the far end stops (a download
		// abandoned half way would otherwise go on to its end, unread).
		s.mu.Unlock()
		c.resetStream(s, resetStopped)
		s.mu.Lock()
		return
	}
	if fin {
		s.finRecv, s.recvFinOff = true, end
	}
	if end > s.recvHigh {
		c.connRecvd += end - s.recvHigh
		s.recvHigh = end
	}
	if end > s.recvNext && len(data) > 0 {
		if off > s.recvNext {
			s.keepSegment(off, data) // ahead of a gap
		} else {
			s.deliverLocked(data[s.recvNext-off:])
			// Pull in the kept segments the stream now reaches, in order of
			// offset; retransmissions may cut the bytes differently than the
			// first sending, so they can overlap what is delivered and each other.
			for len(s.segs) > 0 && s.segs[0].off <= s.recvNext {
				sg := s.segs[0]
				s.segs[0] = segment{}
				s.segs = s.segs[1:]
				if e := sg.off + uint64(len(sg.b)); e > s.recvNext {
					s.deliverLocked(sg.b[s.recvNext-sg.off:])
				}
			}
			if len(s.segs) == 0 {
				s.segs = nil
			}
		}
	}
	s.cond.Broadcast()
}

func (c *Conn) onAck(f *frame, now time.Time) {
	if len(f.ranges) == 0 {
		return
	}
	largest := f.ranges[0].hi
	lowest := f.ranges[len(f.ranges)-1].lo
	if sp := c.reo.ackedRecords(f.ranges, now); len(sp) > 0 {
		for _, rec := range sp {
			if rec.size > 0 {
				c.cc.unrecordLoss(rec.phase, rec.size)
				if c.lostBytes >= uint64(rec.size) {
					c.lostBytes -= uint64(rec.size)
				}
			}
			if !rec.copied {
				c.tailOnSpurious()
			}
		}
		c.spurious += uint64(len(sp))
		c.note("%d packet(s) found lost were acknowledged after all: reordering; loss after 9/8 RTT + %d/4 min RTT", len(sp), c.reo.widen)
	}
	var newestAcked *sentPacket
	ackedAny := false
	for i, p := range c.unacked {
		if p == nil || p.pn > largest {
			continue
		}
		if !inRanges(f.ranges, p.pn) {
			if p.pn >= lowest {
				// Reported missing: lost on the way, whether a repair rebuilds it
				// later or it goes again -- what the repairs must be sized for.
				p.gapSeen = true
			}
			continue
		}
		c.unacked[i] = nil
		ackedAny = true
		c.cc.fateOf(p.phase, p.size, false)
		c.crFate(p, false)
		if !p.copied {
			c.tailOnFate((p.gapSeen && !p.repairedAt.IsZero()) || p.rebuilt) // lost on the way, whether rebuilt or not
		}
		c.inflight -= p.size
		c.delivered += uint64(p.size)
		c.deliveredAt = now
		if newestAcked == nil || p.pn > newestAcked.pn {
			newestAcked = p
		}
		c.onFramesAcked(p)
	}
	if !ackedAny {
		return
	}
	if !c.haveAcked || largest > c.largestAcked {
		c.largestAcked, c.haveAcked = largest, true
	}
	var rs rateSample
	if newestAcked != nil {
		if newestAcked.pn == largest {
			sample := now.Sub(newestAcked.at)
			if sample <= 0 {
				// Shorter than the clock can tell (Windows reads it in steps of
				// half a millisecond): a round trip all the same.
				sample = time.Microsecond
			}
			c.updateRTT(sample, time.Duration(f.ackDelay)*time.Microsecond)
			c.crRTT(sample)
			rs.rtt = c.latestRTT
			if c.minRTT > 0 && c.latestRTT > 8*c.minRTT+20*time.Millisecond {
				c.note("rtt sample %v for pn %d (ack delay %dus, min %v)", c.latestRTT, largest, f.ackDelay, c.minRTT)
			}
		}
		c.firstSentAt = newestAcked.at
		interval := newestAcked.at.Sub(newestAcked.firstSentAt)
		if ack := now.Sub(newestAcked.deliveredAt); ack > interval {
			interval = ack
		}
		floor := c.minRTT
		if floor <= 0 {
			floor = time.Millisecond
		}
		if interval >= floor/2 && interval > 0 {
			rs.rate = float64(c.delivered-newestAcked.delivered) / interval.Seconds()
		}
		rs.priorDelivered = newestAcked.delivered
		rs.appLimited = newestAcked.appLimited
	}
	if c.appLimitedUntil > 0 && c.delivered > c.appLimitedUntil {
		c.appLimitedUntil = 0
	}
	c.ptoCount = 0
	c.detectLost(now)
	before := c.cc.bw.get()
	c.cc.onAck(now, c.delivered, rs, c.inflight)
	if after := c.cc.bw.get(); after < before/2 {
		c.note("bw %.0f -> %.0f: sample %.0f app-limited %v round %d", before, after, rs.rate, rs.appLimited, c.cc.round)
	}
	c.compact()
}

func inRanges(rs []ackRange, pn uint64) bool {
	for _, r := range rs {
		if pn >= r.lo && pn <= r.hi {
			return true
		}
	}
	return false
}

func (c *Conn) updateRTT(sample, ackDelay time.Duration) {
	if sample <= 0 {
		return
	}
	c.latestRTT = sample
	if c.minRTT == 0 || sample < c.minRTT {
		c.minRTT = sample
	}
	if ackDelay > c.cfg.MaxAckDelay {
		ackDelay = c.cfg.MaxAckDelay
	}
	adj := sample
	if sample-ackDelay >= c.minRTT {
		adj = sample - ackDelay
	}
	if c.srtt == 0 {
		c.srtt, c.rttvar = adj, adj/2
		return
	}
	d := c.srtt - adj
	if d < 0 {
		d = -d
	}
	c.rttvar = (3*c.rttvar + d) / 4
	c.srtt = (7*c.srtt + adj) / 8
}

func (c *Conn) onFramesAcked(p *sentPacket) {
	for _, f := range p.frames {
		switch f.typ {
		case fStream:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.acked.add(f.off, f.off+f.len)
				s.retx.remove(f.off, f.off+f.len)
				if f.fin {
					s.finAcked = true
				}
				s.releaseAcked()
				s.mu.Unlock()
			}
		case fOpen:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.openAcked = true
				s.mu.Unlock()
			}
		case fReset:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.resetAcked = true
				s.mu.Unlock()
			}
		}
	}
}

// detectLost declares lost what three later packets, or 9/8 of a round trip,
// have overtaken, and sets the timer for the next that might be.
func (c *Conn) detectLost(now time.Time) {
	c.lossTime = time.Time{}
	if !c.haveAcked {
		return
	}
	rtt := c.latestRTT
	if c.srtt > rtt {
		rtt = c.srtt
	}
	delay := rtt*9/8 + c.reo.extra(c.minRTT)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	c.reo.decay(now, c.srtt)
	for i, p := range c.unacked {
		if p == nil {
			continue
		}
		if p.pn > c.largestAcked {
			break
		}
		// A packet that repairs covered may be rebuilt from them: whether it
		// was is known a round trip after they went, not after it did, and
		// later packets acknowledged say nothing of it. Taken for lost
		// before then, its data went again for nothing, and protecting that
		// retransmission with repairs of its own spent the repair budget a
		// response's first round needs -- on a path losing a fifth of its
		// packets, some ten such rounds for each 64 kB response.
		ref, countOK := p.at, c.reo.countRule()
		if at := p.repairedAt; !at.IsZero() {
			// and the receiver's report of what it rebuilt goes in up to
			// rebuiltRepeat ACKs a copy's gap apart: one lost, the next
			// must still be in time.
			ref, countOK = at.Add(rebuiltRepeat*c.copyGap()), false
		}
		if p.lastCopyAt.After(ref) {
			// Its last copy went later, after packets the peer has
			// acknowledged: lost only if that is, a round trip on.
			ref, countOK = p.lastCopyAt, false
		}
		if (countOK && c.largestAcked >= p.pn+packetThresh) || !ref.After(now.Add(-delay)) {
			c.unacked[i] = nil
			c.inflight -= p.size
			c.cc.fateOf(p.phase, p.size, true)
			c.crFate(p, true)
			if !p.copied {
				c.tailOnFate(true)
			}
			c.lostCount++
			c.lostBytes += uint64(p.size)
			c.reo.declaredMeta(p.pn, !p.repairedAt.IsZero(), p.phase, p.size, p.copied)
			c.onLost(p)
			continue
		}
		if c.lossTime.IsZero() || ref.Add(delay).Before(c.lossTime) {
			c.lossTime = ref.Add(delay)
		}
		if ref == p.at {
			break // later packets were sent later, and are further from either rule
		}
	}
}

func (c *Conn) onLost(p *sentPacket) {
	for _, f := range p.frames {
		switch f.typ {
		case fStream:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if !s.resetSent && !s.resetRecv {
					// What the peer has not acknowledged of it is sent again.
					s.retx.add(f.off, f.off+f.len)
					if s.retxTries == nil {
						s.retxTries = make(map[uint64]uint8)
					}
					s.retxTries[f.off] = min(f.tries+1, maxCopies)
					s.retx.trimBelow(s.sendBase)
					// Of what was just added, what the peer has acknowledged
					// since does not go again. Nothing else of what is to go
					// again is acknowledged: an acknowledgement takes its
					// bytes out. (Every acknowledged range was taken from
					// the whole set here, for every packet lost: with a
					// thousand of each, a second of processor per window.)
					for _, a := range s.acked.overlapping(f.off, f.off+f.len) {
						s.retx.remove(a.start, a.end)
					}
					if f.fin && !s.finAcked {
						s.finSent = false
					}
				}
				s.mu.Unlock()
			}
		case fOpen:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if !s.openAcked {
					s.openSent = false
				}
				s.mu.Unlock()
			}
		case fMaxData, fReset:
			c.ctrl = append(c.ctrl, ctrlFrame{typ: f.typ, id: f.id, max: f.max, code: f.code})
		case fAckFreq:
			if f.id == c.afSeq { // not overtaken by a later one
				c.ctrl = append(c.ctrl, ctrlFrame{typ: f.typ, id: f.id, max: f.max, off: f.off})
			}
		}
	}
}

// compact drops what has been acknowledged or lost from the front.
func (c *Conn) compact() {
	i := 0
	for i < len(c.unacked) && c.unacked[i] == nil {
		i++
	}
	if i > 0 {
		c.unacked = c.unacked[i:]
	}
	if len(c.unacked) > 256 && cap(c.unacked) > 4*len(c.unacked) {
		c.unacked = append([]*sentPacket(nil), c.unacked...)
	}
}

// An ACK for every eighth packet, or within 5 ms, keeps a sender with a
// window of hundreds of packets clocked while sparing both ends the cost of
// ACKs; a sender whose window holds a handful -- a path of little delay or
// little rate -- would send them and then wait for the timer, every round
// trip: four packets every 5 ms on a loopback. As
// draft-ietf-quic-ack-frequency has it, the sender says what it needs: an
// ACK for every quarter of its window, at most every eighth packet, and none
// later than a quarter of a round trip (but 1 ms, the timers' grain, at
// least, and the 5 ms the probe timeout allows for, at most).
func (c *Conn) queueAckFrequency() {
	if c.srtt == 0 {
		return
	}
	every := ackEveryFor(c.cc.cwnd(), c.cfg.MaxPacket())
	delay := min(max(c.srtt/4, time.Millisecond), c.cfg.MaxAckDelay)
	if every == c.afThresh && delay > c.afDelay*3/4 && delay < c.afDelay*5/4 {
		return
	}
	c.afSeq++
	c.afThresh, c.afDelay = every, delay
	c.ctrl = append(c.ctrl, ctrlFrame{typ: fAckFreq, id: c.afSeq, max: uint64(every), off: uint64(delay / time.Microsecond)})
}

// ackEveryFor is how many packets a sender whose window is cwnd bytes lets its
// peer receive before an ACK: those of a quarter of the window, one at least
// and ackEvery at most.
func ackEveryFor(cwnd, maxPacket int) int {
	return min(max(cwnd/(4*maxPacket), 1), ackEvery)
}

// ptoFrom is when the wait for an acknowledgement began: the last packet
// that asks for one, or the repairs that followed it, which are what the peer
// acknowledges it on (see fRepair in onPacket) -- up to a quarter of a round
// trip later. Counted from the packet, the timeout went off before an ACK
// that was on its way.
func (c *Conn) ptoFrom() time.Time {
	if c.tail.sentAt.After(c.lastEliciting) {
		return c.tail.sentAt
	}
	return c.lastEliciting
}

func (c *Conn) pto() time.Duration {
	srtt, v := c.srtt, c.rttvar
	if srtt == 0 {
		srtt, v = c.cfg.InitialRTT, c.cfg.InitialRTT/2
	}
	if 4*v < time.Millisecond {
		v = time.Millisecond / 4
	}
	return (srtt + 4*v + c.cfg.MaxAckDelay) << c.ptoCount
}

func (c *Conn) onTimers(now time.Time) {
	if c.cfg.IdleTimeout > 0 && now.Sub(c.lastRecv) > c.cfg.IdleTimeout {
		c.cfg.Logf("stream: nothing heard for %v: closing", c.cfg.IdleTimeout)
		c.Close()
		return
	}
	if c.keepsAlive() && !c.pingDue && now.Sub(c.lastSendAt) >= c.cfg.Keepalive {
		c.pingDue = true
	}
	if !c.lossTime.IsZero() && !now.Before(c.lossTime) {
		c.detectLost(now)
		c.compact()
	}
	if c.inflight > 0 && !c.lastEliciting.IsZero() && !now.Before(c.ptoFrom().Add(c.pto())) {
		// Nothing has been heard for a probe timeout: send probes, which go out
		// whatever the window says, and wait twice as long for the next.
		c.ptoCount++
		c.ptoTotal++
		c.note("probe timeout #%d, inflight %d", c.ptoCount, c.inflight)
		if c.ptoCount > 10 {
			c.ptoCount = 10
		}
		c.probesDue = maxPTOProbes
		c.lastEliciting = now
	}
	if !c.ackDue.IsZero() && !now.Before(c.ackDue) {
		c.ackNow = true
	}
	if mp := c.cfg.MaxPacket(); mp >= minPacketBytes {
		c.tailOnTimer(now, mp)
	}
}

func (c *Conn) nextDeadline(now time.Time) time.Duration {
	next := now.Add(time.Hour)
	consider := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	consider(c.ackDue)
	consider(c.lossTime)
	if c.cfg.IdleTimeout > 0 {
		consider(c.lastRecv.Add(c.cfg.IdleTimeout + time.Millisecond))
	}
	if c.keepsAlive() {
		consider(c.lastSendAt.Add(c.cfg.Keepalive))
	}
	consider(c.tail.due)
	if len(c.laterCopies) > 0 {
		consider(c.laterCopies[0].at)
	}
	if c.inflight > 0 && !c.lastEliciting.IsZero() {
		consider(c.ptoFrom().Add(c.pto()))
	}
	mp := c.cfg.MaxPacket()
	if c.wantSend() && c.inflight+mp <= c.cc.cwnd() {
		consider(c.nextSend.Add(-pacingQuantum))
	}
	d := next.Sub(now)
	if d < 0 {
		d = 0
	}
	if mp < minPacketBytes && d < noPacketPoll {
		// No packet can go: the tunnel under the connection is between
		// links. What is due stays due, and with nothing to send it by the
		// loop came straight back, a processor's worth for as long as that
		// lasted. It looks again a little later instead; nothing tells it
		// when a packet can go.
		d = noPacketPoll
	}
	return d
}

// keepsAlive says whether keepalive pings are in order: with a stream open
// and nothing in flight. The timer that sends them and the deadline that
// wakes the loop for it both ask here. (The deadline did not look at the
// streams: with none open no ping was sent, the deadline stayed in the
// past, and the loop woke at once, over and over -- a processor to each
// connection from the keepalive's time after its last stream closed until
// the idle timeout closed it.)
func (c *Conn) keepsAlive() bool {
	if c.cfg.Keepalive <= 0 || c.inflight != 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.streams) > 0
}

// ---- sending ----

// hasUnsent says whether a stream holds data not yet sent (or to send again),
// whether or not the peer's window lets it go now.
func (c *Conn) hasUnsent() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dgOut) > 0 {
		return true
	}
	for _, s := range c.streams {
		s.mu.Lock()
		u := !s.resetSent && !s.resetRecv && (s.sendNext < s.finOff() || !s.retx.empty())
		s.mu.Unlock()
		if u {
			return true
		}
	}
	return false
}

func (c *Conn) wantSend() bool {
	if len(c.ctrl) > 0 || c.probesDue > 0 || c.pingDue {
		return true
	}
	c.mu.Lock()
	if len(c.dgOut) > 0 {
		c.mu.Unlock()
		return true
	}
	defer c.mu.Unlock()
	for _, s := range c.streams {
		s.mu.Lock()
		w := s.hasSendable(c.connPeerMax > c.connSent)
		s.mu.Unlock()
		if w {
			return true
		}
	}
	return false
}

func (c *Conn) sendAll(now time.Time) {
	c.sendCopies(now)
	c.queueWindowUpdates()
	c.queueAckFrequency()
	defer c.flush(now)
	c.crCheck(now)
	if c.backlog == 0 && c.inflight > 0 {
		// All sent, the window full or not: the burst has ended as far as new
		// data goes, and waiting for room in the window to notice would hold
		// the repairs back a round trip.
		c.tailOnIdle(now)
	}
	if c.inflight == 0 && c.backlog > 0 && c.backlog <= maxShortBurst && c.burstLeft <= 0 {
		srtt := c.srtt
		if srtt == 0 {
			srtt = c.cfg.InitialRTT
		}
		c.burstLeft = int(c.backlog)
		c.burstRate = float64(c.backlog) / (srtt / 4).Seconds()
	}
	if bdp := c.cc.bdp(); (c.cc.bw.get() > 0 && uint64(c.inflight)+c.backlog < uint64(bdp)) ||
		(c.cc.bw.get() == 0 && c.backlog < uint64(c.cfg.MaxPacket()) && c.inflight < c.cc.cwnd()) {
		// What is in flight and waiting cannot fill the pipe: a burst shorter
		// than the path's worth measures how fast it was sent, not how fast
		// the path is, and its rate samples must not lower the estimate.
		// Before there is an estimate, Linux's rule: less than a packet
		// waiting, and room in the window. The first sample otherwise came
		// from a lone datagram or a short request, a few hundred bytes a
		// second, and was taken for a measure of the path.
		c.appLimitedUntil = max(c.appLimitedUntil, c.delivered+uint64(c.inflight)+c.backlog+1)
	}
	for i := 0; i < 1024; i++ {
		mp := c.cfg.MaxPacket()
		if mp < minPacketBytes {
			return
		}
		probe := c.probesDue > 0
		cwndOK := c.inflight+mp <= c.cc.cwnd()
		if !probe && !(cwndOK && c.nextSend.Sub(now) <= pacingQuantum) {
			if c.ackNow {
				c.sendPacket(now, mp, false) // an ACK alone, which neither window nor pacing holds back
			}
			if !c.wantSend() {
				// The last of the data went out just now: nothing will wake the
				// loop for it until acknowledgements return, a round trip on.
				c.tailOnIdle(now)
			}
			return // an ACK, a lost packet, or the pacing timer brings the loop back
		}
		sent, eliciting := c.sendPacket(now, mp, true)
		if !sent {
			if cwndOK && !c.hasUnsent() {
				// Nothing to send with room to send it: rates measured now say
				// little about the path, and a burst may have ended. (Data held
				// back by the peer's window is not this: the sender has data,
				// and the path is what it would measure -- as Linux has it. Taken
				// for application-limited, such pauses kept startup from ever
				// seeing the pipe full on a path losing a fifth of its packets,
				// where holes at the receiver often close its window.)
				c.appLimitedUntil = c.delivered + uint64(c.inflight) + 1
				c.tailOnIdle(now)
			}
			return
		}
		if probe && eliciting {
			c.probesDue--
		}
		if !eliciting {
			return // an ACK went out alone: there was no data
		}
		now = time.Now()
	}
}

// sendPacket builds one packet: the ACK when one is due, then control frames,
// then data to send again, then new data, streams in turn. withData false sends
// only an ACK. It reports whether a packet went out and whether it asked for an ACK.
func (c *Conn) sendPacket(now time.Time, maxPacket int, withData bool) (bool, bool) {
	c.pn++
	pn := c.pn
	c.newData = false
	b := binary.AppendUvarint(make([]byte, 0, maxPacket), pn)
	// An ACK that is due only by its timer rides along with whatever else
	// goes; it does not go alone before then.
	hasAck, ackRides := false, !c.ackNow
	if c.ackNow || (!c.ackDue.IsZero() && withData) {
		if rs := c.ackRanges(); len(rs) > 0 {
			// Reports of rebuilt packets go first, so that the peer reads
			// them before the acknowledgements of the same packets.
			for _, r := range c.rebuiltReports {
				b = appendRebuilt(b, r.first, r.bitmap)
			}
			b = appendAck(b, rs, uint64(now.Sub(c.largestAt)/time.Microsecond))
			hasAck = true
		}
	}
	var frames []sentFrame
	if withData {
		b, frames = c.fill(b, maxPacket, frames)
		if len(frames) == 0 && c.pingDue && c.probesDue == 0 {
			b = append(b, fPing)
			frames = append(frames, sentFrame{typ: fPing})
		}
		if len(frames) == 0 && c.probesDue > 0 {
			if b2, f2 := c.probeData(b, maxPacket); len(f2) > 0 {
				b, frames = b2, f2
			} else {
				b = append(b, fPing)
				frames = append(frames, sentFrame{typ: fPing})
			}
		}
	}
	if len(frames) == 0 && (!hasAck || ackRides) {
		c.pn--
		return false, false
	}
	if hasAck {
		c.ackNow, c.ackDue, c.elicitedNoAk = false, time.Time{}, 0
		c.lastAckAt = now
		c.rebuiltSent()
		if len(c.rebuiltReports) > 0 {
			// Reports of rebuilt packets go in three ACKs, but a response
			// rebuilt at its end is followed by no more: the next ones go by
			// themselves, a copy's gap apart. Lost with the one ACK that told
			// of them, the rebuilt packets were taken for lost and sent again
			// -- a fifth of responses so rebuilt, on a path losing a fifth.
			c.ackDue = now.Add(c.copyGap())
		}
	}
	carriesData := false
	for _, f := range frames {
		if f.typ == fStream || f.typ == fDatagram {
			carriesData = true
			break
		}
	}
	c.emit(now, pn, b)
	copies := c.copiesFor(frames, len(b))
	for i := 1; i <= copies; i++ {
		lc := laterCopy{at: now.Add(time.Duration(i) * c.copyGap()), b: b}
		k := sort.Search(len(c.laterCopies), func(k int) bool { return c.laterCopies[k].at.After(lc.at) })
		c.laterCopies = slices.Insert(c.laterCopies, k, lc)
	}
	c.copiesSent += uint64(copies)
	if len(frames) == 0 {
		return true, false
	}
	c.pingDue = false
	c.lastSendAt = now
	if c.inflight == 0 {
		c.firstSentAt, c.deliveredAt = now, now
	}
	// A packet with no stream data in it (a ping, a probe, a window update) was
	// not sent because there was data to send: what its delivery measures is
	// the sender's pause, not the path's rate. Nor does one sent in ProbeRTT,
	// where the sender holds itself to half the path's worth on purpose.
	limited := c.appLimitedUntil > 0 || !carriesData || c.cc.mode == bbrProbeRTT
	p := &sentPacket{pn: pn, at: now, size: len(b), frames: frames, delivered: c.delivered,
		deliveredAt: c.deliveredAt, firstSentAt: c.firstSentAt, appLimited: limited,
		phase: c.crPhaseNow(limited), copied: copies > 0}
	if copies > 0 {
		p.lastCopyAt = now.Add(time.Duration(copies) * c.copyGap())
	}
	if p.copied {
		// Lost only if every copy is: it says nothing of how often the path
		// loses a packet, and counted so it read a fifth of the loss -- while
		// the peer's window held the sender back, most of what went was
		// data sent again in copies.
		p.phase = phaseUncounted
	}
	if p.phase == crPhase {
		c.cr.sent += float64(p.size)
	}
	if p.deliveredAt.IsZero() {
		p.deliveredAt = now
	}
	c.unacked = append(c.unacked, p)
	c.inflight += len(b)
	c.lastEliciting = now
	if carriesData {
		c.tailOnSent(p, b, c.newData, now)
	}
	srtt := c.srtt
	if srtt == 0 {
		srtt = c.cfg.InitialRTT
	}
	rate := c.cc.pacingRate(srtt)
	if c.burstLeft > 0 {
		// A short burst after a pause goes out within a quarter of the round
		// trip, whatever the estimate: bursts this short cannot measure the
		// path (their samples are too brief to count), so the estimate they
		// leave is low, and pacing them at it would add up to half a round trip
		// to every response.
		rate = max(rate, c.burstRate)
		c.burstLeft -= len(b)
	}
	if rate > 0 {
		gap := time.Duration(float64(len(b)) / rate * float64(time.Second))
		if floor := now.Add(-2 * time.Millisecond); c.nextSend.Before(floor) {
			c.nextSend = floor // a quiet spell earns no more than a short burst
		}
		c.nextSend = c.nextSend.Add(gap)
	}
	return true, true
}

// emit sends a built packet, now or with the turn's batch.
// Data lost again when it went again is sent in more than one copy. On a path
// losing a fifth of its packets, a hole the receiver must wait for takes a
// round trip and more for each time its data is lost, and of the hundreds
// of holes a round trip makes, some take four or five: the stream is read in
// order up to its oldest hole, and on such a path that lagged a second behind
// what had arrived, until the peer's flow-control window ran out and the
// sender stopped. As IEEE 802.1CB sends critical frames down more than one
// path, the data whose loss has already cost two round trips goes twice --
// lost so, a fifth of a fifth of the time -- and thrice after that: some 4 %
// more packets for the first, a hundredth of that for the second.
const maxCopies = 3

// The copies go later than the packet, not with it: a burst of loss takes
// packets sent back to back together -- and so does a queueing discipline
// that drops a segmented run of them whole -- and a copy lost with its
// original is no copy. A sixteenth of a round trip apart (2-20 ms), what
// it costs is that much more wait for data whose loss has already cost two
// round trips.
type laterCopy struct {
	at time.Time
	b  []byte
}

func (c *Conn) copyGap() time.Duration {
	srtt := c.srtt
	if srtt == 0 {
		srtt = c.cfg.InitialRTT
	}
	return min(max(srtt/16, 2*time.Millisecond), 20*time.Millisecond)
}

// sendCopies sends the copies that are due.
func (c *Conn) sendCopies(now time.Time) {
	n := 0
	for _, lc := range c.laterCopies {
		if lc.at.After(now) {
			break
		}
		c.emit(now, 0, lc.b)
		n++
	}
	if n > 0 {
		c.laterCopies = append(c.laterCopies[:0], c.laterCopies[n:]...)
	}
}

// copiesFor is how many copies of a packet of size bytes, just sent, go
// besides itself: what its data has earned by being lost, as far as the
// allowance goes.
//
// Copies are sent besides what the pacing allows, so they have an allowance of
// their own: an eighth of what goes otherwise. Data lost twice is one packet
// in twenty-five on a path that loses a fifth, and one in eleven on one that
// loses three in ten, the most the rate makes up for; where it is most of
// what goes, the losses were not the path's own. Behind a limiter, which
// drops what is sent beyond its rate, startup's overshoot left thousands of
// packets lost twice and thrice; in copies they went at three times the
// pacing rate, were dropped for it and went again, nine in ten lost for
// seconds, and nothing of that reached the rate control, which leaves copied
// packets out of its count of the path's loss.
func (c *Conn) copiesFor(frames []sentFrame, size int) int {
	c.copyCredit = min(c.copyCredit+size/copyShare, copyCreditMax)
	want := packetCopies(frames)
	got := 0
	for got < want && c.copyCredit >= size {
		c.copyCredit -= size
		got++
	}
	return got
}

// Copies may add an eighth to what is sent; what goes unused of that is kept
// up to copyCreditMax bytes, for the copies that come together after a burst
// of loss.
const (
	copyShare     = 8
	copyCreditMax = 64 << 10
)

// packetCopies is how many copies of a packet its data has earned.
func packetCopies(frames []sentFrame) int {
	most := uint8(0)
	for _, f := range frames {
		if f.typ == fStream {
			most = max(most, f.tries)
		}
	}
	return max(int(most)-1, 0)
}

func (c *Conn) emit(now time.Time, pn uint64, b []byte) {
	c.sentBytes += uint64(len(b))
	c.sentPackets++
	if c.cfg.SendBatch != nil {
		c.outq = append(c.outq, b)
		if len(c.outq) >= maxBatch {
			c.flush(now)
		}
	} else if err := c.cfg.Send(b); err != nil {
		c.sendFailed(now, 1, err)
	}
}

// flush hands SendBatch what is waiting.
func (c *Conn) flush(now time.Time) {
	if len(c.outq) == 0 {
		return
	}
	if err := c.cfg.SendBatch(c.outq); err != nil {
		c.sendFailed(now, len(c.outq), err)
	}
	clear(c.outq)
	c.outq = c.outq[:0]
}

// sendFailed counts packets that did not go: counted as sent all the same, so
// loss detection repeats what was in them.
func (c *Conn) sendFailed(now time.Time, n int, err error) {
	c.sendErrCount += n
	c.note("%d packet(s) not sent: %v", n, err)
	if now.Sub(c.sendErrAt) >= 10*time.Second {
		c.cfg.Logf("stream: %d send(s) failed, the latest: %v", c.sendErrCount, err)
		c.sendErrAt, c.sendErrCount = now, 0
	}
}

func (c *Conn) ackRanges() []ackRange {
	rs := c.recvd.r
	out := make([]ackRange, 0, maxAckRanges)
	for i := len(rs) - 1; i >= 0 && len(out) < maxAckRanges; i-- {
		out = append(out, ackRange{rs[i].start, rs[i].end - 1})
	}
	return out
}

// queueWindowUpdates raises what the peer may send as the application reads,
// and counts what the streams hold unsent (backlog).
func (c *Conn) queueWindowUpdates() {
	c.backlog = 0
	c.mu.Lock()
	ss := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		ss = append(ss, s)
	}
	c.mu.Unlock()
	var consumed uint64
	var resets []*Stream
	for _, s := range ss {
		s.mu.Lock()
		if s.wantReset && !s.resetSent {
			resets = append(resets, s)
		}
		consumed += s.consumedTotal()
		if !s.resetSent && !s.resetRecv {
			c.backlog += s.finOff() - s.sendNext + s.retx.size()
		}
		if !s.finRecv && !s.resetRecv && !s.resetSent && s.recvMax-s.consumedTotal() < c.cfg.StreamWindow/2 {
			s.recvMax = s.consumedTotal() + c.cfg.StreamWindow
			c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: s.id, max: s.recvMax})
		}
		s.mu.Unlock()
	}
	for _, s := range resets {
		s.mu.Lock()
		code := s.resetCode
		s.mu.Unlock()
		c.resetStream(s, code)
	}
	c.mu.Lock()
	for _, d := range c.dgOut {
		c.backlog += uint64(len(d.b))
	}
	c.mu.Unlock()
	c.connConsumed = c.connConsumedBase + consumed
	if c.connRecvMax-c.connConsumed < c.cfg.ConnWindow/2 {
		c.connRecvMax = c.connConsumed + c.cfg.ConnWindow
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: 0, max: c.connRecvMax})
	}
}

// fill adds control frames, then data, to the packet.
func (c *Conn) fill(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	for len(c.ctrl) > 0 {
		f := c.ctrl[0]
		var nb []byte
		switch f.typ {
		case fMaxData:
			nb = appendMaxData(b, f.id, f.max)
		case fReset:
			nb = appendReset(b, f.id, f.code)
		case fAckFreq:
			nb = appendAckFreq(b, f.id, f.max, f.off)
		}
		if len(nb) > maxPacket {
			break
		}
		b = nb
		frames = append(frames, sentFrame{typ: f.typ, id: f.id, max: f.max, off: f.off, code: f.code})
		c.ctrl = c.ctrl[1:]
	}
	b, frames = c.fillDatagrams(b, maxPacket, frames)
	c.mu.Lock()
	ss := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		ss = append(ss, s)
	}
	c.mu.Unlock()
	// Data to send again first, then new data; streams take turns from where
	// the last packet left off, so one busy stream cannot starve the rest.
	for pass := 0; pass < 2; pass++ {
		n := len(ss)
		for k := 0; k < n; k++ {
			s := ss[(int(c.pn)+k)%n]
			room := maxPacket - len(b) - streamFrameOverhead
			if room <= 0 {
				return b, frames
			}
			b, frames = c.fillStream(s, b, maxPacket, frames, pass == 0)
		}
	}
	return b, frames
}

func (c *Conn) fillStream(s *Stream, b []byte, maxPacket int, frames []sentFrame, retx bool) ([]byte, []sentFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetSent || s.resetRecv {
		return b, frames
	}
	if s.local && !s.openSent {
		if nb := appendOpen(b, s.id, s.addr); len(nb)+streamFrameOverhead < maxPacket {
			b = nb
			frames = append(frames, sentFrame{typ: fOpen, id: s.id})
			s.openSent = true
		} else {
			return b, frames
		}
	}
	for {
		room := maxPacket - len(b) - streamFrameOverhead
		if room <= 0 {
			return b, frames
		}
		var off, n uint64
		var tries uint8
		fin := false
		if retx {
			r, ok := s.retx.first()
			if !ok {
				if s.finQueued() && !s.finSent && s.sendNext == s.finOff() && s.acked.covers(s.sendBase, s.finOff()) {
					// Only the FIN is missing: send it alone.
					off, n, fin = s.finOff(), 0, true
				} else {
					return b, frames
				}
			} else {
				off, n = r.start, r.end-r.start
				tries = s.retxTries[off]
				delete(s.retxTries, off)
				if n > uint64(room) {
					n = uint64(room)
					if tries > 0 {
						s.retxTries[off+n] = tries // the rest, in a later packet
					}
				}
				s.retx.remove(off, off+n)
			}
		} else {
			end := s.finOff()
			limit := s.peerMax
			if cl := s.sendNext + (c.connPeerMax - c.connSent); c.connPeerMax > c.connSent && cl < limit {
				limit = cl
			} else if c.connPeerMax <= c.connSent {
				limit = s.sendNext
			}
			if end > limit {
				end = limit
			}
			if s.sendNext >= end {
				if s.finQueued() && !s.finSent && s.sendNext == s.finOff() {
					off, n, fin = s.sendNext, 0, true
				} else {
					return b, frames
				}
			} else {
				off, n = s.sendNext, end-s.sendNext
				if n > uint64(room) {
					n = uint64(room)
				}
				s.sendNext += n
				c.connSent += n
				c.newData = true
			}
		}
		if s.finQueued() && off+n == s.finOff() && !s.finAcked {
			fin = true
		}
		if !s.has(off, n) {
			continue // acknowledged meanwhile
		}
		b = s.appendBytes(appendStreamHeader(b, s.id, off, n, fin), off, n)
		frames = append(frames, sentFrame{typ: fStream, id: s.id, off: off, len: n, fin: fin, tries: tries})
		if fin {
			s.finSent = true
		}
		if n == 0 {
			return b, frames
		}
	}
}

// probeData repeats the oldest unacknowledged data, or end of a stream, for a
// probe timeout.
func (c *Conn) probeData(b []byte, maxPacket int) ([]byte, []sentFrame) {
	for _, p := range c.unacked {
		if p == nil {
			continue
		}
		var frames []sentFrame
		for _, f := range p.frames {
			if f.typ != fStream {
				continue
			}
			s := c.stream(f.id)
			if s == nil {
				continue
			}
			s.mu.Lock()
			ok := s.has(f.off, f.len) && !s.acked.covers(f.off, f.off+f.len)
			if !ok && f.fin && !s.finAcked {
				// Its bytes are acknowledged, or it had none, and the stream's
				// end is not: the end goes by itself. (No bytes count as
				// acknowledged, so a lost end was probed with a PING, and went
				// again a round trip after the PING's answer.)
				f.off, f.len, ok = f.off+f.len, 0, true
			}
			if ok && !s.resetSent && !s.resetRecv && len(b)+streamFrameOverhead+int(f.len) <= maxPacket {
				b = s.appendBytes(appendStreamHeader(b, f.id, f.off, f.len, f.fin), f.off, f.len)
				// A probe is one more sending of this data, and is counted as
				// one: data that was lost once and whose second sending has now
				// gone a probe timeout unanswered has cost its two round trips,
				// and goes in copies (packetCopies) as it would had that second
				// loss been found from acknowledgements. Uncounted, which of
				// the two found the loss decided whether the third sending was
				// protected: on a busy machine the timeout often came first.
				f.tries = min(f.tries+1, maxCopies)
				frames = append(frames, f)
			}
			s.mu.Unlock()
		}
		if len(frames) > 0 {
			return b, frames
		}
	}
	return b, nil
}

func (c *Conn) resetStream(s *Stream, code byte) {
	s.mu.Lock()
	already := s.resetSent
	s.resetSent = true
	s.mu.Unlock()
	if !already {
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fReset, id: s.id, code: code})
	}
	s.fail(ErrReset)
}

// reap forgets streams that are finished both ways.
func (c *Conn) reap() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, s := range c.streams {
		s.mu.Lock()
		done := s.finished()
		consumed := s.consumedTotal()
		s.mu.Unlock()
		if done {
			c.connConsumedBase += consumed
			delete(c.streams, id)
			c.streamCount.Store(int32(len(c.streams)))
			if !s.local {
				c.closedPeer[id] = time.Now()
			}
		}
	}
	if len(c.closedPeer) > 1024 {
		cut := time.Now().Add(-time.Minute)
		for id, at := range c.closedPeer {
			if at.Before(cut) {
				delete(c.closedPeer, id)
			}
		}
	}
}
