// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package relay is the deployable plumbing: a Server that terminates tsubasa
// sessions and forwards their payloads to an upstream UDP service, and a Client
// that accepts plain UDP locally and tunnels it to the Server. The size-window
// shaping, framing and crypto all live below this layer in package link.
//
//	app  ──udp──▶  Client(:local)  ──tsubasa wire──▶  Server(:wan)  ──udp──▶  upstream
//	     ◀──udp──            ◀──tsubasa wire──                 ◀──udp──
//
// One Client carries one local application (e.g. a WireGuard interface or a
// QUIC application); run several Clients for several peers. The Server tracks
// each peer as its own keyed session and gives each its own upstream socket.
package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/calib"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/internal/lossdiag"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/internal/reorder"
	"github.com/AFK-in-RL/tsubasa/internal/report"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

const maxDatagram = 65535

// Config is shared by Server and Client; both ends must agree on PSK and Policy.
// Win/MaxWire are the *starting* shaping parameters; with Calibrate set, the
// client discovers the real window at runtime and pushes it to the server.
type Config struct {
	PSK             []byte
	Win             sizing.Window
	MaxWire         int
	Policy          sizing.Policy
	Idle            time.Duration      // Server: reap sessions idle this long (0 -> 120s)
	Calibrate       bool               // Client: run self-calibration after handshake
	Calib           calib.Settings     // Client: calibration tuning (MaxWire/Logger filled in if unset)
	FEC             FECConfig          // forward error correction
	Measure         bool               // send periodic ACKs so RTT/bandwidth can be estimated
	CC              bool               // pace egress with the Copa controller (implies Measure)
	CCCompete       bool               // CC: compete with buffer-filling cross-traffic instead of yielding
	Report          time.Duration      // Client: emit a scorecard every interval (0 = off)
	OnReport        func(string)       // Client: sink for rendered scorecards (default: Logger)
	Failover        time.Duration      // Client: fail over to the next server after this much inbound silence (0 -> 5s)
	Workers         int                // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)
	Autotune        time.Duration      // Client: sweep CC/FEC configs by scorecard, re-tune this often (0 = off)
	Obfs            bool               // wrap the wire in the PSK-keyed obfuscation layer (set on both ends)
	ObfsPrefix      string             // obfs prefix: "" / "none" (random), "tls", "quic" (RFC 9000 1-RTT), or "dtls" (DTLS 1.2)
	Transport       string             // datagram wire: "" / "udp" (default), "faketcp", or "auto" (UDP with fake-TCP fallback)
	PortHopLo       int                // Client (UDP): optional port-hopping range low bound (0 = off)
	PortHopHi       int                // Client (UDP): optional port-hopping range high bound
	PortHopInterval time.Duration      // Client (UDP): how often to rotate a path to a fresh hopped port (0 -> 120s)
	TCPMasquerade   string             // Server (TCP/TLS): optional HTTP reverse-proxy target URL for non-tsubasa probes
	Diag            *lossdiag.Recorder // Client: optional receive-path loss diagnosis (nil = off)
	// Control, if set, is run on every socket a client opens to its server,
	// before it is connected (as net.Dialer.Control). A client that routes the
	// host's traffic into its own tunnel binds its wire to the physical
	// interface with it, so that the wire never rides in the tunnel.
	Control      func(network, address string, c syscall.RawConn) error
	Reorder      bool          // resequence the received inner stream (undo path reordering so inner TCP doesn't false-retransmit); receiver-local, no peer agreement needed
	ReorderDepth int           // max out-of-order packets held before skipping a gap (default 256)
	ReorderHold  time.Duration // max hold for a missing packet before treating it as lost (default 40ms; kept above the FEC flush interval so a reconstructed packet fills the gap before it is skipped)
	Logger       *log.Logger
	Paths        int          // Client: sockets to the server, each a path of the session with a source port of its own (0 or 1: one); UDP transport only
	NoPQ         bool         // Client: skip the 28-packet ML-KEM-768 post-quantum burst (1-RTT X25519+PSK handshake, friendly to mobile CGNAT/5GA)
	noPQ         bool         // tests: do not announce the post-quantum exchange
	Router       PacketRouter // Client (VPN): optional per-app router; nil = plain split tunnel (unchanged path)
	// Peers (Server) are clients with a key of their own, each optionally bound
	// to the inner addresses it may use; see Peer. A server with peers may leave
	// PSK empty, and then serves nobody else.
	Peers []Peer
	// BlockIPv6 (Client, VPN) answers every IPv6 packet read from the TUN with an
	// ICMPv6 "no route" instead of tunnelling it. With the host's global IPv6
	// routed into the TUN, IPv6 then fails at once and applications fall back to
	// IPv4, where before it left by the physical interface, outside the tunnel.
	BlockIPv6 bool
	// Streams (Server) takes reliable streams from clients and opens the TCP
	// connections they ask for (crypto.CapStream). Off, the server does not
	// announce it and clients carry TCP inside the tunnel as before.
	Streams bool
	// NoTailRepair turns off the repair symbols that protect the ends of a
	// stream connection's bursts (internal/stream, tail.go) on what this end
	// sends.
	NoTailRepair bool
}

func (c Config) reorderDepth() int {
	if c.ReorderDepth <= 0 {
		return 256
	}
	return c.ReorderDepth
}

func (c Config) reorderHold() time.Duration {
	if c.ReorderHold <= 0 {
		return 40 * time.Millisecond // > FEC flush (25ms) so a reconstruction fills the gap before it is skipped
	}
	return c.ReorderHold
}

func (c Config) workers() int {
	if c.Workers < 1 {
		return 1
	}
	return c.Workers
}

func (c Config) failover() time.Duration {
	if c.Failover <= 0 {
		return 5 * time.Second
	}
	return c.Failover
}

// maxPaceWait caps how long the pacer delays a datagram before shedding it, so
// an unreliable tunnel never builds an unbounded queue.
const maxPaceWait = 50 * time.Millisecond

// ackInterval is how often each side ACKs delivery so the peer can estimate RTT
// and bandwidth. Short enough that the windowed-min RTT stays close to true.
const ackInterval = 20 * time.Millisecond

// pathTick is how often an end looks for keepalives due on its paths, and
// pathAckInterval how often it reports when nothing but the choice of paths
// needs the reports: that needs a loss figure, not a controller's sample rate.
const (
	pathTick        = 10 * time.Millisecond
	pathAckInterval = 250 * time.Millisecond

	// serverQuietIdle is how long after the last application datagram the server
	// stops emitting unsolicited periodic control packets (FECCFG and idle/dead
	// PathProbes) so sleeping mobile clients can enter cellular RRC_IDLE.
	// Client-initiated keepalives are still ACKed once and refresh session liveness.
	serverQuietIdle = 5 * time.Second
)

// ackEvery is how often this end reports what it has received.
func (c Config) ackEvery() time.Duration {
	if c.Measure || c.CC || c.Autotune > 0 {
		return ackInterval
	}
	return pathAckInterval
}

// ackTicks is that in pathTicks.
func (c Config) ackTicks() int { return int(c.ackEvery() / pathTick) }

// paths is how many paths a client opens.
func (c Config) paths() int {
	if c.Paths < 1 || (c.Transport != "" && c.Transport != "udp") {
		return 1
	}
	return min(c.Paths, crypto.MaxPaths)
}

// FECConfig tunes forward error correction. Each side measures the loss on its
// inbound path and tells the peer how much redundancy to add to that direction.
type FECConfig struct {
	Enabled       bool
	MaxGen        int           // source datagrams per generation (default 16)
	FlushInterval time.Duration // emit repairs for a partial generation this often (default 25ms)
	MinRedundancy int           // baseline repairs/generation, keeps loss measurable (default 1)
	MaxRedundancy int           // cap on repairs/generation (default = MaxGen)
	AdaptInterval time.Duration // re-evaluate loss and push a redundancy update (default 2s)
	// ResidualTarget is the fraction of source datagrams the redundancy asked of
	// the peer may leave unrecovered (default 1e-3). Repairs are sized for the
	// tail of the loss distribution rather than its mean, from a confidence bound
	// on the measured loss and the generation size the peer actually sends.
	ResidualTarget float64
	// HARQ has each end ask the other for fresh repairs for generations it still
	// cannot decode, and answer the other's requests. It takes effect only when
	// both ends run it.
	HARQ bool
}

// lateWindow is how long after the reorder buffer skips a gap a datagram from it
// may still be delivered, once. FEC rebuilds a lost datagram only when its
// generation's repair arrives, HARQ only when a fresh repair answers a NACK, and
// the path may simply hold one back; any of them can land after the gap was given
// up on, and for the transport inside, late beats never.
const lateWindow = time.Second

// strayLog counts datagrams that reached a wire without authenticating, and says
// so at most every ten seconds. They change nothing else. A client used to
// re-handshake on one, which let anyone able to put a datagram on the path -- or a
// previous session of the same server still sending to a reused NAT mapping --
// reset the tunnel every second and a half. What does mean a dead session is
// silence while sending, and the failover watch acts on that.
type strayLog struct{ eventLog }

func (s *strayLog) note(cfg Config, who string, now time.Time) {
	if n, due := s.count(now); due {
		cfg.logf("%s: ignored %d datagram(s) that did not authenticate", who, n)
	}
}

type namedRunError struct {
	name string
	err  error
}

// runServerPair runs two sibling listeners under one child context. If either
// listener fails, its sibling is cancelled and the error is surfaced instead
// of leaving a half-dead dual-transport service running silently.
func runServerPair(ctx context.Context, aName string, a func(context.Context) error, bName string, b func(context.Context) error) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan namedRunError, 2)
	go func() { errs <- namedRunError{aName, a(runCtx)} }()
	go func() { errs <- namedRunError{bName, b(runCtx)} }()
	var first namedRunError
	received := 0
	select {
	case <-ctx.Done():
	case first = <-errs:
		received = 1
	}
	cancel()
	// Both runners are context-aware listeners owned by this package. Join them
	// before returning so callers can safely tear down shared devices/resources.
	for received < 2 {
		<-errs
		received++
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if first.err == nil {
		return fmt.Errorf("%s server stopped unexpectedly", first.name)
	}
	return fmt.Errorf("%s server: %w", first.name, first.err)
}

func (f FECConfig) maxGen() int {
	if f.MaxGen <= 0 {
		return 16
	}
	if f.MaxGen > fec.MaxGenK {
		return fec.MaxGenK
	}
	return f.MaxGen
}

func (f FECConfig) flushInterval() time.Duration {
	if f.FlushInterval <= 0 {
		return 25 * time.Millisecond
	}
	return f.FlushInterval
}

func (f FECConfig) adaptInterval() time.Duration {
	if f.AdaptInterval <= 0 {
		return 2 * time.Second
	}
	return f.AdaptInterval
}

func (f FECConfig) minR() int {
	if f.MinRedundancy <= 0 {
		return 1
	}
	return f.MinRedundancy
}

func (f FECConfig) maxR() int {
	if f.MaxRedundancy <= 0 {
		return f.maxGen()
	}
	if f.MaxRedundancy > f.maxGen() {
		return f.maxGen()
	}
	return f.MaxRedundancy
}

// target is the residual-loss budget redundancy is sized for.
func (f FECConfig) target() float64 {
	if f.ResidualTarget <= 0 {
		return 1e-3
	}
	return f.ResidualTarget
}

// generationFor is the generation size to size redundancy for: the size seen on
// the peer's generations once a repair has shown it -- the peer's own -fec-gen
// governs that, and it need not match ours -- else a full generation of ours.
func (f FECConfig) generationFor(k int) int {
	if k < 1 {
		return f.maxGen()
	}
	if k > fec.MaxGenK {
		return fec.MaxGenK
	}
	return k
}

// redundancyFor returns the repairs per generation to ask of the peer: the fewest
// that keep residual loss within target for generations of k sources (see
// generationFor), never below minR -- which the autotuner may raise at runtime --
// nor above the cap.
//
// It sizes for the tail of the loss distribution, not its mean. Covering the
// expected losses in a full generation plus a baseline repair left 1.7-4.5% of
// datagrams unrecovered on paths losing 6-12%, mostly in generations short by a
// single symbol. Nor does it take a thin sample at its word: when symbols > 0 the
// loss is first raised to the top of its one-sided 95% Wilson interval over that
// many symbols; symbols <= 0 takes the loss as given.
func (f FECConfig) redundancyFor(loss float64, symbols, k, minR int) int {
	if minR < 1 {
		minR = 1
	}
	p := loss
	if symbols > 0 {
		p = wilsonUpper(loss, symbols, 1.645)
	}
	return fec.RepairsFor(p, f.generationFor(k), f.target(), minR, f.maxR())
}

// wilsonUpper is the upper end of a one-sided Wilson score interval for a
// proportion p observed over n trials: how bad the loss could plausibly be, given
// how little has been seen.
func wilsonUpper(p float64, n int, z float64) float64 {
	if n <= 0 {
		return p
	}
	if p < 0 {
		p = 0
	} else if p > 1 {
		p = 1
	}
	nf, z2 := float64(n), z*z
	centre := p + z2/(2*nf)
	margin := z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf))
	u := (centre + margin) / (1 + z2/nf)
	if u > 1 {
		u = 1
	}
	return u
}

// fecAdaptLog reports, when a logger is set, what an adaptive FEC loop measured
// and asked of the peer, beside the repairs this end generated per generation on
// its own egress since the last report, so the redundancy asked for can be
// checked against what went out. It reports when the request changes and
// otherwise every tenth round.
type fecAdaptLog struct {
	link                   *link.Link // the link the counters below were read from
	gens, sources, repairs uint64     // its egress counters at the last report
	lastR, rounds          int
}

func (a *fecAdaptLog) report(cfg Config, l *link.Link, who string, loss float64, symbols, k, r int) {
	if cfg.Logger == nil {
		return
	}
	a.rounds++
	if r == a.lastR && a.rounds < 10 {
		return
	}
	a.lastR, a.rounds = r, 0
	if l != a.link { // a new link after a handshake: its counters start at zero
		a.link, a.gens, a.sources, a.repairs = l, 0, 0, 0
	}
	gens, sources, repairs := l.RepairStats()
	dg, ds, dr := gens-a.gens, sources-a.sources, repairs-a.repairs
	a.gens, a.sources, a.repairs = gens, sources, repairs
	per, overhead := 0.0, 0.0
	if dg > 0 {
		per = float64(dr) / float64(dg)
	}
	if ds > 0 {
		overhead = 100 * float64(dr) / float64(ds)
	}
	nacks, answered := l.HARQStats()
	cfg.logf("fec: %s session %d: inbound loss %.2f%% over %d symbols, generations ~%d sources -> asking the peer for %d repairs/gen | egress: %.2f repairs/gen over %d generations of %d sources (%.1f%% repair overhead), peer asks %d | harq: %d NACK entries sent, %d repairs answered",
		who, l.ID(), 100*loss, symbols, k, r, per, dg, ds, overhead, l.Redundancy(), nacks, answered)
}

func (c Config) idle() time.Duration {
	if c.Idle <= 0 {
		return 120 * time.Second
	}
	return c.Idle
}

func (c Config) logf(format string, a ...any) {
	if c.Logger != nil {
		c.Logger.Printf(format, a...)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// errUpTimeout is returned by an upstream's ReadApp when no payload arrived this
// interval; the caller loops (so it can re-check ctx) rather than treating it as
// fatal. Any other error means the upstream is gone.
var errUpTimeout = errors.New("relay: upstream read timeout")

// upConn is where a server session sends decoded downstream payloads, and from
// which it reads payloads to send back downstream. A plain Server forwards to a
// UDP service (udpUpstream); a Middle node forwards to the next tsubasa hop
// (clientSegment), keeping that segment's own sizing / FEC / CC.
type upConn interface {
	WriteApp(app []byte) error // send one decoded downstream payload upstream
	ReadApp() ([]byte, error)  // block for a payload (errUpTimeout if none this interval)
	Close() error
}

// udpUpstream forwards a session's payloads to a plain UDP upstream service.
type udpUpstream struct {
	c   *net.UDPConn
	buf []byte
}

func (u *udpUpstream) WriteApp(app []byte) error { _, err := u.c.Write(app); return err }

func (u *udpUpstream) ReadApp() ([]byte, error) {
	if u.buf == nil {
		u.buf = make([]byte, maxDatagram)
	}
	_ = u.c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := u.c.Read(u.buf)
	if err != nil {
		if isTimeout(err) {
			return nil, errUpTimeout
		}
		return nil, err
	}
	return u.buf[:n], nil
}

func (u *udpUpstream) Close() error { return u.c.Close() }

// ---- Server ---------------------------------------------------------------

// packetWire is the datagram socket a Server reads and writes — the subset of
// *net.UDPConn it uses. *net.UDPConn satisfies it directly (UDP transport); the
// fake-TCP listener is adapted to it for transport=faketcp.
type packetWire interface {
	ReadFromUDP(b []byte) (int, *net.UDPAddr, error)
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
	SetReadDeadline(t time.Time) error
	LocalAddr() net.Addr
	Close() error
}

type Server struct {
	conn     packetWire
	upstream *net.UDPAddr
	cfg      Config
	keys     *keyring // the shared key and the peers'

	// newUpstream builds the upstream for a new session. The default dials the
	// configured UDP upstream; a Middle overrides it to splice in the next hop.
	newUpstream func(ctx context.Context, sid uint32) (upConn, error)

	mu       sync.Mutex
	sessions map[uint32]*serverSession
	// hints remembers, per source address, which key last unwrapped a datagram
	// from it, so a server with several keys and the outer obfuscation on tries
	// the likely key first instead of every key on every datagram.
	hints map[netip.AddrPort]int

	hub         *tunHub // multi-client VPN mode (NewMultiTunServer); nil for all others
	hubExternal bool    // hub.run is driven by an orchestrator (dual UDP+TCP), not this Server
	// single: one client, its sessions sharing one upstream (a TUN without
	// -multi). The upstream has one reader, which sends what it reads to the
	// current session: the last one the client sent data on. A new session
	// replaces the others when it is made, and becomes current with its first
	// datagram -- not before, since until then the server may not yet have
	// the keys to send on it, nor the client be listening.
	single     bool
	current    atomic.Pointer[serverSession]
	singleOnce sync.Once

	streamMu      sync.Mutex
	streamConns   map[streamKey]*serverStreams                             // each client's stream connection (Streams)
	activeStreams atomic.Int32                                             // total open server streams across all StreamConns
	streamDial    func(ctx context.Context, addr string) (net.Conn, error) // tests: in place of dialStreamTarget
	udpDial     func(ctx context.Context, addr string) (net.Conn, error) // tests: in place of dialUDPTarget
	udpIdle     time.Duration                                            // tests: in place of udpFlowIdle
	streamFails eventLog
	pathMem     map[pathKey]pathMemory // each client's path, as its last stream connection measured it
}

// writeTo sends one wire datagram to a session's peer, applying the outer
// obfuscation layer -- keyed as the session's key is -- when enabled. All server
// egress goes through here.
func (s *Server) writeTo(ss *serverSession, b []byte, addr *net.UDPAddr) (int, error) {
	b, addr = s.outbound(ss, b, addr)
	return s.conn.WriteToUDP(b, addr)
}

// outbound is a sealed datagram as it goes on the wire, and where: a packet of
// the session sealed for another path than the first goes to that path's
// address (the client's other socket), and the outer obfuscation wraps it.
func (s *Server) outbound(ss *serverSession, b []byte, addr *net.UDPAddr) ([]byte, *net.UDPAddr) {
	if ss.link != nil && len(b) >= 12 && binary.BigEndian.Uint32(b[0:4]) == ss.link.ID() {
		if path := b[4] & 0x7f; path != 0 && path < crypto.MaxPaths {
			if a := ss.pathAddr(path); a != nil {
				addr = a
			}
		}
	}
	if ss.key != nil && ss.key.obf != nil {
		b = ss.key.obf.Wrap(b)
	}
	return b, addr
}

type serverSession struct {
	link *link.Link
	key  *serverKey // the key the handshake was made under
	up   upConn
	rb   *reorder.Buffer // resequences this client's upload stream (nil if Reorder off)
	rbMu sync.Mutex      // serializes rb Push/Flush + writeUp (recv path vs reorderLoop)
	done chan struct{}   // closed when the session is reaped

	// hub mode: every inner (tun) source address this client has sent from.
	// One address is not enough: a freshly-up TUN emits IPv6 link-local
	// chatter before any IPv4 traffic, so binding the session to whichever
	// address happened to arrive first left the client's real address
	// unrouted and blackholed every reply until it re-handshaked.
	innerAddrs []netip.Addr

	mu    sync.Mutex
	peer  *net.UDPAddr                  // where the session's first path comes from
	paths [crypto.MaxPaths]*net.UDPAddr // and each further one, by path
	last  time.Time
}

// maxInnerAddrs caps the inner addresses one session may claim, so a misbehaving
// peer cannot grow the hub's routing table by spraying source addresses. A real
// client needs a handful at most (IPv4 + IPv6 link-local + IPv6 global).
const maxInnerAddrs = 8

func (ss *serverSession) touch(path uint8, peer *net.UDPAddr) {
	ss.mu.Lock()
	if peer != nil {
		if path == 0 {
			ss.peer = peer
		} else {
			ss.paths[path] = peer
		}
	}
	ss.last = time.Now()
	ss.mu.Unlock()
}

// pathAddr is where a path's datagrams come from, nil if none has yet.
func (ss *serverSession) pathAddr(path uint8) *net.UDPAddr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.paths[path]
}

// addInner records src as one of this session's inner addresses, reporting true
// only the first time it is seen (and while under the cap) so the caller installs
// exactly one hub route per address.
func (ss *serverSession) addInner(src netip.Addr) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if hasAddr(ss.innerAddrs, src) || len(ss.innerAddrs) >= maxInnerAddrs {
		return false
	}
	ss.innerAddrs = append(ss.innerAddrs, src)
	return true
}

// inners returns a copy of the session's registered hub inner addresses under the
// lock, so the reaper reads a value consistent with addInner's writes.
func (ss *serverSession) inners() []netip.Addr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return append([]netip.Addr(nil), ss.innerAddrs...)
}

func (ss *serverSession) snapshot() (*net.UDPAddr, time.Time) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.peer, ss.last
}

// NewServer binds nothing new; it takes an already-listening UDP socket and the
// upstream address to forward decrypted payloads to.
func NewServer(conn packetWire, upstream *net.UDPAddr, cfg Config) *Server {
	s := &Server{
		conn:     conn,
		upstream: upstream,
		cfg:      cfg,
		keys:     newKeyring(cfg),
		sessions: make(map[uint32]*serverSession),
		hints:    make(map[netip.AddrPort]int),
	}
	s.newUpstream = func(_ context.Context, _ uint32) (upConn, error) {
		c, err := net.DialUDP("udp", nil, s.upstream)
		if err != nil {
			return nil, err
		}
		// The service's replies queue here whenever the session falls behind for a
		// moment (a descheduled host, a busy core); at a small host's default buffer
		// a stall of well under a second overflows it.
		setUDPBuffers(c)
		return &udpUpstream{c: c}, nil
	}
	return s
}

// unwrap removes the outer obfuscation from a datagram and reports which key it
// was wrapped under. With one key that is all there is to it. With several, the
// first four inner bytes are read under a candidate key -- the one this source
// address last used, then the rest -- and the key is the one under which they
// name a session of that key, or a handshake-init.
func (s *Server) unwrap(pkt []byte, addr *net.UDPAddr) (inner []byte, key int, ok bool) {
	ks := s.keys.keys
	if len(ks) == 1 {
		inner, err := ks[0].obf.Unwrap(pkt)
		return inner, 0, err == nil
	}
	fits := func(i int) bool {
		sid, ok := ks[i].obf.PeekSID(pkt)
		if !ok {
			return false
		}
		if sid == 0 {
			return true // a handshake-init, if under this key: the handshake decides
		}
		s.mu.Lock()
		ss := s.sessions[sid]
		s.mu.Unlock()
		return ss != nil && ss.key == ks[i]
	}
	from := addr.AddrPort()
	s.mu.Lock()
	hint, hinted := s.hints[from]
	s.mu.Unlock()
	key = -1
	if hinted && hint < len(ks) && fits(hint) {
		key = hint
	} else {
		start := time.Now()
		if !s.keys.gate.open(start) {
			return nil, 0, false // see trialGate
		}
		for i := range ks {
			if !(hinted && i == hint) && fits(i) {
				key = i
				break
			}
		}
		if key < 0 {
			s.keys.gate.spent(time.Since(start), time.Now())
		}
	}
	if key < 0 {
		return nil, 0, false
	}
	if !hinted || hint != key {
		s.mu.Lock()
		if len(s.hints) > 4*len(s.sessions)+1024 {
			clear(s.hints) // addresses come and go; start over rather than grow
		}
		s.hints[from] = key
		s.mu.Unlock()
	}
	inner, err := ks[key].obf.Unwrap(pkt)
	return inner, key, err == nil
}

// sendControl seals a control frame built from a session's link and sends it to
// that session's current downstream peer. Used by a Middle to push STATUS down
// the chain toward the originating client.
func (s *Server) sendControl(sid uint32, build func(*link.Link) []byte) {
	s.mu.Lock()
	ss := s.sessions[sid]
	s.mu.Unlock()
	if ss == nil {
		return
	}
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	if _, err := s.writeTo(ss, build(ss.link), peer); err != nil {
		s.cfg.logf("sendControl sid %d: %v", sid, err)
	}
}

// Run serves until ctx is cancelled. With Config.Workers > 1 on Linux it runs
// several SO_REUSEPORT receive sockets in parallel for multi-core scaling.
// Replies always go out the primary socket, which shares the same address, so
// the peer sees a stable source. An unexpected listener failure stops the whole
// server and is returned to the caller.
func (s *Server) Run(ctx context.Context) error {
	if s.conn == nil {
		return errors.New("relay: server wire is required")
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.reaper(runCtx)
	var hubErr <-chan error
	if s.hub != nil && !s.hubExternal {
		ch := make(chan error, 1)
		hubErr = ch
		go func() { ch <- s.hub.run(runCtx) }() // multi-client: one device reader demuxes replies
	}
	conns := reusePortConns(s.conn, s.cfg.workers())
	if len(conns) > 1 {
		s.cfg.logf("server: %d receive workers (SO_REUSEPORT)", len(conns))
	} else if want := s.cfg.workers(); want > 1 {
		s.cfg.logf("server: %d receive workers requested but only 1 socket opened (wire lacks SO_REUSEPORT or the platform has none)", want)
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(conns))
	for _, c := range conns {
		wg.Add(1)
		go func(c packetWire) {
			defer wg.Done()
			if err := s.recvLoop(runCtx, c); err != nil {
				errs <- err
			}
		}(c)
	}
	var runErr error
	select {
	case <-ctx.Done():
		runErr = ctx.Err()
	case runErr = <-errs:
	case runErr = <-hubErr:
	}
	cancel()
	for _, c := range conns {
		if c != s.conn {
			_ = c.Close() // primary is owned by the caller
		}
	}
	wg.Wait()
	s.closeStreams()
	s.closeAllSessions()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("relay: server listener: %w", runErr)
}

// recvLoop reads datagrams from one socket and dispatches each to handle.
func (s *Server) recvLoop(ctx context.Context, conn packetWire) error {
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		pkt := buf[:n]
		key := -1       // which key the datagram is under, when the wire says
		if s.cfg.Obfs { // de-obfuscate before demux (the session id is inside)
			inner, k, ok := s.unwrap(pkt, addr)
			if !ok {
				continue // stray/garbled datagram
			}
			pkt, key = inner, k
		}
		s.handle(ctx, append([]byte(nil), pkt...), addr, key)
	}
}

// handle takes one wire datagram, outer obfuscation removed. key is the key the
// obfuscation was under, or -1 where there is none to say.
func (s *Server) handle(ctx context.Context, pkt []byte, addr *net.UDPAddr, key int) {
	if crypto.IsInit(pkt) {
		s.accept(ctx, pkt, addr, key)
		return
	}
	if len(pkt) < 4 {
		return
	}
	id := binary.BigEndian.Uint32(pkt[0:4])
	s.mu.Lock()
	ss := s.sessions[id]
	s.mu.Unlock()
	if ss == nil || (key >= 0 && ss.key != s.keys.keys[key]) {
		return
	}
	evs, path, err := ss.link.DecodeOn(pkt)
	if err != nil {
		return
	}
	ss.touch(path, addr) // roaming: trust the source only after the AEAD verified
	for _, ev := range evs {
		switch ev.Type {
		case link.EventData:
			s.deliverUp(ss, ev)
		case link.EventProbeReq:
			s.respondProbeReq(ss, ev.Gen, ev.Specs)
		case link.EventShapeCfg:
			if err := ss.link.SetWindow(ev.Win, ev.MaxWire); err != nil {
				s.cfg.logf("session %d shapecfg rejected: %v", id, err)
			} else {
				s.cfg.logf("session %d egress shaped to wire [%d,%d] mtu %d",
					id, ev.Win.Lo, ev.Win.Hi, ev.MaxWire)
			}
		case link.EventFecCfg:
			ss.link.SetRedundancy(ev.Redundancy) // peer's loss feedback for our egress
			ss.link.SetEgressLoss(ev.LossPPM)
		case link.EventNack:
			s.answerNack(ss, ev.Nacks)
		case link.EventReply: // the post-quantum exchange, answered where it came from
			for _, w := range ev.Reply {
				if _, err := s.writeTo(ss, w, addr); err != nil {
					break
				}
			}
		case link.EventStream:
			s.onStream(ctx, ss, ev, path)
		}
	}
}

// deliverUp writes a decoded inner packet to the session's upstream. With Reorder
// on it first resequences the client->server stream so path reordering doesn't
// reach the upstream (the kernel routing the TUN, or a UDP service) out of order.
// rbMu serializes this with reorderLoop's timed flush so the two never interleave
// the resequenced output (which would reintroduce the reordering rb exists to remove).
func (s *Server) deliverUp(ss *serverSession, ev link.Event) {
	if ss.rb == nil || !ev.Ordered {
		s.writeUp(ss, ev.Data)
		return
	}
	now := time.Now()
	ss.rbMu.Lock()
	defer ss.rbMu.Unlock()
	for _, p := range ss.rb.Push(ev.Seq, ev.Data, now) {
		s.writeUp(ss, p)
	}
	for _, p := range ss.rb.Flush(now) { // release a gap whose missing packet timed out
		s.writeUp(ss, p)
	}
}

// reorderLoop times out reorder-buffer gaps the recv path cannot: deliverUp only
// flushes on arrival, so if a client pauses with a gap still held those packets
// would stall until its next datagram. This releases them after ReorderHold.
func (s *Server) reorderLoop(ctx context.Context, ss *serverSession) {
	if ss.rb == nil {
		return
	}
	t := time.NewTicker(s.cfg.reorderHold())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ss.done:
			return
		case <-t.C:
			now := time.Now()
			ss.rbMu.Lock()
			for _, p := range ss.rb.Flush(now) {
				s.writeUp(ss, p)
			}
			ss.rbMu.Unlock()
		}
	}
}

func (s *Server) writeUp(ss *serverSession, pkt []byte) {
	if s.hub != nil {
		if !s.keys.admit(s.cfg, ss.key, pkt) {
			return // from an inner address this client does not hold
		}
		s.registerHub(ss, pkt)
	}
	if s.single && s.current.Load() != ss {
		select {
		case <-ss.done:
			// Replaced while this datagram was on its way through: it does
			// not make a closed session current again.
		default:
			s.current.Store(ss) // from here on the upstream's packets go to it
		}
	}
	if err := ss.up.WriteApp(pkt); err != nil {
		s.cfg.logf("upstream write (sid %d): %v", ss.link.ID(), err)
	}
}

// answerNack sends the fresh repairs the peer asked for to its current address.
func (s *Server) answerNack(ss *serverSession, nacks []frame.NackEntry) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	for _, w := range ss.link.AnswerNack(nacks) {
		if _, err := s.writeTo(ss, w, peer); err != nil {
			return
		}
	}
}

// respondProbeReq emits the calibration probes the peer asked for, each sealed
// to the requested wire size, to the session's current peer address.
func (s *Server) respondProbeReq(ss *serverSession, gen uint32, specs []frame.ProbeSpec) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	for _, sp := range specs {
		for i := 0; i < int(sp.Count); i++ {
			wire, err := ss.link.EncodeProbe(gen, int(sp.Size))
			if err != nil {
				continue
			}
			if _, err := s.writeTo(ss, wire, peer); err != nil {
				return
			}
		}
	}
}

func (s *Server) accept(ctx context.Context, pkt []byte, addr *net.UDPAddr, only int) {
	from := addr.AddrPort()
	if only < 0 && len(s.keys.keys) > 1 {
		// Without the outer obfuscation nothing has said which key this is under.
		// An address that completed a handshake before is tried under that key
		// first: a peer coming back needs no trial of every key, and is not held
		// up by the budget for those (trialGate).
		s.mu.Lock()
		hint, hinted := s.hints[from]
		s.mu.Unlock()
		if hinted && hint < len(s.keys.keys) {
			only = hint
		}
	}
	resp, sess, key, err := s.keys.accept(s.cfg, pkt, only, addr)
	if err != nil && only >= 0 && errors.Is(err, crypto.ErrAuth) && len(s.keys.keys) > 1 {
		resp, sess, key, err = s.keys.accept(s.cfg, pkt, -1, addr) // not that key after all
	}
	if err != nil {
		// One line for all of them every ten seconds: these arrive at whatever
		// rate a stranger sends them.
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, err)
		}
		if resp != nil { // an answer that says why, for a peer that authenticated
			_, _ = s.writeTo(&serverSession{key: key}, resp, addr)
		}
		return
	}
	if len(s.keys.keys) > 1 {
		for i, k := range s.keys.keys {
			if k == key {
				s.mu.Lock()
				s.hints[from] = i
				s.mu.Unlock()
				break
			}
		}
	}
	cfg := s.cfg.linkConfig()
	l, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)
	if err != nil {
		s.cfg.logf("link: %v", err)
		return
	}
	l.SetQuietIdle(serverQuietIdle)
	if cfg.FEC.Enabled {
		l.EnableFEC(cfg.FEC.maxGen(), cfg.FEC.minR())
		if cfg.FEC.HARQ {
			l.EnableHARQ(link.HARQConfig{})
		}
	}
	if n := cfg.obfsOverhead(); n > 0 {
		l.EnableObfs(n)
	}
	if cfg.CCCompete {
		l.SetCompetitive(true)
	}
	if cfg.Measure || cfg.CC {
		l.EnableAcks()
	}
	up, err := s.newUpstream(ctx, l.ID())
	if err != nil {
		s.cfg.logf("upstream for session %d: %v", l.ID(), err)
		return
	}
	ss := &serverSession{link: l, key: key, up: up, peer: addr, last: time.Now(), done: make(chan struct{})}
	if s.cfg.Reorder {
		ss.rb = reorder.New(0, s.cfg.reorderDepth(), s.cfg.reorderHold())
		ss.rb.AcceptLate(lateWindow)
	}
	s.mu.Lock()
	if _, exists := s.sessions[l.ID()]; exists {
		s.mu.Unlock()
		_ = up.Close()
		s.cfg.logf("session id collision %d; rejecting new handshake", l.ID())
		return
	}
	s.sessions[l.ID()] = ss
	s.mu.Unlock()
	if _, err := s.writeTo(ss, resp, addr); err != nil {
		s.cfg.logf("write resp: %v", err)
		s.mu.Lock()
		if s.sessions[l.ID()] == ss {
			delete(s.sessions, l.ID())
		}
		s.mu.Unlock()
		close(ss.done)
		_ = ss.up.Close()
		return
	}
	if key.name != "" {
		s.cfg.logf("session %d up for %v (%s) -> %v", l.ID(), addr, key.who(), s.upstream)
	} else {
		s.cfg.logf("session %d up for %v -> %v", l.ID(), addr, s.upstream)
	}
	switch {
	case s.single:
		s.replaceOthers(ss)
		s.singleOnce.Do(func() { go s.pumpSingle(ctx, ss.up) })
	case s.hub == nil:
		go s.pumpUpstream(ctx, ss) // hub mode replies via the shared device reader
	}
	if s.cfg.FEC.Enabled {
		go s.fecLoops(ctx, ss)
	}
	go s.ackLoop(ctx, ss)
	if ss.rb != nil {
		go s.reorderLoop(ctx, ss) // release held gaps when the client pauses mid-gap
	}
}

// ackLoop sends what a session owes its client on a timer: reports of what has
// arrived, when the link makes them (a client that measures its sending, or a
// session with several paths), and keepalives on the paths that carry none of
// the traffic, so that they stay measured.
func (s *Server) ackLoop(ctx context.Context, ss *serverSession) {
	// Most sessions have one path and a client that asks for no reports: for
	// those this wakes four times a second to see whether that has changed. A
	// session with several paths, or one whose reports feed a controller, is
	// looked at every pathTick.
	period := func() time.Duration {
		if ss.link.Multipath() || s.cfg.ackEvery() < pathAckInterval {
			return pathTick
		}
		return pathAckInterval
	}
	cur := period()
	t := time.NewTicker(cur)
	defer t.Stop()
	var lastPaths string
	var lastAck, lastLog time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ss.done:
			return
		case now := <-t.C:
			if p := period(); p != cur {
				cur = p
				t.Reset(cur)
			}
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			for _, w := range ss.link.PathProbes() {
				_, _ = s.writeTo(ss, w, peer)
			}
			if now.Sub(lastAck) >= s.cfg.ackEvery() && ss.link.Received() {
				lastAck = now
				for _, w := range ss.link.EncodeAcks() {
					_, _ = s.writeTo(ss, w, peer)
				}
			}
			if ss.link.Multipath() && now.Sub(lastLog) >= pathLogEvery {
				lastLog = now
				if line := describePaths(ss.link.Paths()); line != lastPaths {
					lastPaths = line
					s.cfg.logf("session %d paths (* carries traffic): %s", ss.link.ID(), line)
				}
			}
		}
	}
}

// fecLoops runs the per-session FEC flush timer (emit repairs for partial
// generations) and the loss-feedback timer (tell the peer how much redundancy
// to use for our inbound path).
func (s *Server) fecLoops(ctx context.Context, ss *serverSession) {
	flush := time.NewTicker(s.cfg.FEC.flushInterval())
	adapt := time.NewTicker(s.cfg.FEC.adaptInterval())
	var fecLog fecAdaptLog
	// With HARQ on, the peer asks us for repairs only once our FECCFG says we answer:
	// wait until the post-quantum exchange is confirmed (peer has sent a post-PQ frame)
	// and announce across 3 flush ticks so a startup burst drop cannot silence HARQ.
	announceLeft := 0
	if s.cfg.FEC.HARQ {
		announceLeft = 3
	}
	hasSentAdapt := false
	lastSentR := -1
	lastSentDataNS := int64(0)
	defer flush.Stop()
	defer adapt.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ss.done:
			return
		case <-flush.C:
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			for _, w := range ss.link.Flush() {
				if _, err := s.writeTo(ss, w, peer); err != nil {
					break
				}
			}
			if announceLeft > 0 && !ss.link.PQPending() && ss.link.Received() {
				announceLeft--
				_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(s.cfg.FEC.minR(), 0), peer)
			}
			for _, w := range ss.link.NackScan() {
				if _, err := s.writeTo(ss, w, peer); err != nil {
					break
				}
			}
		case <-adapt.C:
			peer, _ := ss.snapshot()
			if peer == nil || ss.link.PQPending() || !ss.link.Received() {
				continue
			}
			loss, symbols := ss.link.InboundLossSample()
			k := s.cfg.FEC.generationFor(int(ss.link.PeerGenerationSize() + 0.5))
			// Guard against Wilson-upper 12-16x repair explosion on tiny background
			// samples (e.g. 0% loss over 1-3 packets -> asking client for 16 repairs/gen).
			var r int
			if symbols < 8 {
				r = s.cfg.FEC.minR()
			} else if symbols < 32 {
				r = min(s.cfg.FEC.redundancyFor(loss, 0, k, s.cfg.FEC.minR()), min(2, s.cfg.FEC.maxR()))
			} else {
				r = s.cfg.FEC.redundancyFor(loss, symbols, k, s.cfg.FEC.minR())
			}
			lastData := ss.link.LastDataTime()
			now := time.Now()
			idle := lastData.IsZero() || now.Sub(lastData) >= serverQuietIdle
			var lastDataNS int64
			if !lastData.IsZero() {
				lastDataNS = lastData.UnixNano()
			}
			if hasSentAdapt && idle && r == lastSentR && lastDataNS == lastSentDataNS {
				continue
			}
			hasSentAdapt = true
			lastSentR = r
			lastSentDataNS = lastDataNS
			_, _ = s.writeTo(ss, ss.link.EncodeFecCfg(r, int(loss*1e6)), peer)
			fecLog.report(s.cfg, ss.link, "server", loss, symbols, k, r)
		}
	}
}

// pumpUpstream relays upstream replies back over the link to the peer.
func (s *Server) pumpUpstream(ctx context.Context, ss *serverSession) {
	pacer := cc.NewPacer(0)
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ss.done:
			// Closed: stop reading. Closing the upstream does not stop a
			// reader of a device the sessions share (a single-client TUN), so
			// this must.
			return
		default:
		}
		app, err := ss.up.ReadApp()
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			return // upstream closed by reaper, or fatal
		}
		s.sendUp(ss, app, pacer)
	}
}

// pumpSingle is the one reader of a single-client server's upstream: each
// packet goes to the session current when it is read. With a reader per
// session, a session being replaced could be inside a read (up to a second on
// a TUN) and take the next packet with it, to an address nobody listens on.
func (s *Server) pumpSingle(ctx context.Context, up upConn) {
	pacer := cc.NewPacer(0)
	var last *serverSession
	for ctx.Err() == nil {
		app, err := up.ReadApp()
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			return
		}
		cur := s.current.Load()
		if cur == nil {
			continue // no client: dropped, as with no session at all
		}
		if cur != last {
			pacer, last = cc.NewPacer(0), cur
		}
		s.sendUp(cur, app, pacer)
	}
}

// sendUp encodes one packet from the upstream for ss and sends it to ss's
// client.
func (s *Server) sendUp(ss *serverSession, app []byte, pacer *cc.Pacer) {
	ss.touch(0, nil)
	peer, _ := ss.snapshot()
	wires, err := ss.link.Encode(app)
	if err != nil {
		s.cfg.logf("encode: %v", err)
		return
	}
	for _, w := range wires {
		if s.cfg.CC && pacer.Pace(ss.link.PacingRate(), len(w), maxPaceWait) {
			continue // shed: over the paced rate
		}
		if _, err := s.writeTo(ss, w, peer); err != nil {
			s.cfg.logf("write to peer: %v", err)
			return
		}
	}
}

func (s *Server) reaper(ctx context.Context) {
	t := time.NewTicker(s.cfg.idle() / 2)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-s.cfg.idle())
			type expiredSession struct {
				id uint32
				ss *serverSession
			}
			var expired []expiredSession
			s.mu.Lock()
			for id, ss := range s.sessions {
				if _, last := ss.snapshot(); last.Before(cutoff) {
					delete(s.sessions, id)
					expired = append(expired, expiredSession{id, ss})
				}
			}
			s.mu.Unlock()
			for _, item := range expired {
				s.closeSession(item.ss)
				s.cfg.logf("session %d reaped (idle)", item.id)
			}
		}
	}
}

func (s *Server) closeSession(ss *serverSession) {
	close(ss.done)
	_ = ss.up.Close()
	s.current.CompareAndSwap(ss, nil)
	if peer, _ := ss.snapshot(); peer != nil {
		s.mu.Lock()
		delete(s.hints, peer.AddrPort())
		s.mu.Unlock()
	}
	if s.hub != nil {
		for _, ip := range ss.inners() {
			s.hub.unregister(ip, ss)
		}
	}
}

// replaceOthers closes every session but ss: on a server for a single client
// (one TUN, every session reading it), a new session is that client come back
// -- restarted, or reconnected -- and the old one would otherwise go on taking
// replies off the device and sending them to an address nobody listens on.
func (s *Server) replaceOthers(ss *serverSession) {
	s.mu.Lock()
	var old []*serverSession
	for id, o := range s.sessions {
		if o != ss {
			delete(s.sessions, id)
			old = append(old, o)
		}
	}
	s.mu.Unlock()
	for _, o := range old {
		s.cfg.logf("session %d replaced by session %d", o.link.ID(), ss.link.ID())
		s.closeSession(o)
	}
}

func (s *Server) closeAllSessions() {
	s.mu.Lock()
	sessions := make([]*serverSession, 0, len(s.sessions))
	for id, ss := range s.sessions {
		delete(s.sessions, id)
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	for _, ss := range sessions {
		s.closeSession(ss)
	}
}

// ---- Client ---------------------------------------------------------------

// appPort is the Client's application side: the source/sink of plaintext packets.
// A proxy client reads/writes a local UDP socket (udpApp); a VPN client reads/
// writes a TUN device (tunApp, see tun.go). ReadPacket returns errUpTimeout when
// idle so the caller can re-check its context.
type appPort interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	Close() error
}

// PacketRouter optionally diverts/rewrites TUN packets for per-app routing
// (implemented by internal/appengine). It is invoked only in VPN mode and only
// when set on Config; the plain split tunnel passes nil and is untouched.
type PacketRouter interface {
	// RouteOutbound is called for each packet read from the TUN. It returns
	// true if the (possibly rewritten) packet should be tunnelled, or false if
	// the router already handled it out-of-band (e.g. sent it out directly).
	RouteOutbound(pkt []byte) (forward bool)
	// RouteInbound is called for each packet arriving from the tunnel before it
	// is written to the TUN, to undo any outbound rewrite (e.g. DNS steering).
	// It returns false to keep the packet from the TUN: the router has taken
	// it, and writes it itself if and when it is due.
	RouteInbound(pkt []byte) (deliver bool)
}

// Routers chains packet routers. Outbound, each is asked in turn until one
// takes the packet; inbound, in the reverse order, so that a router sees its
// own rewrites undone by the ones after it before it reads a packet.
type Routers []PacketRouter

func (rs Routers) RouteOutbound(pkt []byte) bool {
	for _, r := range rs {
		if !r.RouteOutbound(pkt) {
			return false
		}
	}
	return true
}

func (rs Routers) RouteInbound(pkt []byte) bool {
	for i := len(rs) - 1; i >= 0; i-- {
		if !rs[i].RouteInbound(pkt) {
			return false
		}
	}
	return true
}

// udpApp is the proxy-mode application side: a local UDP socket. It remembers the
// last sender so replies go back to it (one local application per client).
type udpApp struct {
	conn *net.UDPConn
	buf  []byte
	mu   sync.Mutex
	peer *net.UDPAddr
}

func (u *udpApp) ReadPacket() ([]byte, error) {
	if u.buf == nil {
		u.buf = make([]byte, maxDatagram)
	}
	_ = u.conn.SetReadDeadline(time.Now().Add(time.Second))
	n, addr, err := u.conn.ReadFromUDP(u.buf)
	if err != nil {
		if isTimeout(err) {
			return nil, errUpTimeout
		}
		return nil, err
	}
	u.mu.Lock()
	u.peer = addr
	u.mu.Unlock()
	return u.buf[:n], nil
}

func (u *udpApp) WritePacket(pkt []byte) error {
	u.mu.Lock()
	peer := u.peer
	u.mu.Unlock()
	if peer == nil {
		return nil // no local application has spoken yet
	}
	_, err := u.conn.WriteToUDP(pkt, peer)
	return err
}

func (u *udpApp) Close() error { return u.conn.Close() }

type Client struct {
	app       appPort        // application side: a local UDP socket (proxy) or a TUN device (VPN)
	servers   []*net.UDPAddr // one or more server addresses; multi-route fails over between them
	cfg       Config
	keepalive time.Duration
	cal       *calib.Calibrator

	hsMu sync.Mutex // serializes (re)handshakes so failover and auth-recovery don't race

	obf         *obfs.Obfuscator // owned outer obfuscator (nil if Config.Obfs off); reused across re-handshakes so an autotuned shaping mode persists
	autoFecMin  atomic.Int64     // autotuner's FEC redundancy floor (0 = use cfg default)
	useFakeTCP  atomic.Bool      // transport=auto: the wire was switched to fake-TCP after UDP looked scrubbed
	probeOK     atomic.Bool      // transport=auto: the in-flight fake-TCP probe completed its handshake
	started     atomic.Bool      // Start is one-shot; duplicate starts would create competing app readers
	lifecycleMu sync.Mutex
	runDone     chan struct{} // closed after every goroutine from the current Start has stopped

	mu        sync.Mutex
	serverIdx int
	tun       wireConn
	link      *link.Link
	lastHS    time.Time
	lastRX    time.Time // last time any datagram was decoded from the server (health)
	lastTX    time.Time // last time an application datagram was sent (health)
	// last calibration result, replayed onto a fresh link after re-handshake
	haveCalib  bool
	calWin     sizing.Window
	calMaxW    int
	calFakeTCP bool // whether calMaxW was measured while fake-TCP was the active wire
	// link-aware: per-hop chain status from STATUS frames (keyed by absolute hop,
	// 1-based for upstream segments; hop 0 is the client's own segment).
	hops map[int]link.HopStatus

	wireReadMu sync.Mutex // lets drainOld wait out any in-flight pumpWire read on the replaced wire

	strays strayLog // datagrams on the wire that did not authenticate

	streamMu sync.Mutex
	streams  *clientStreams // the stream connection, once a stream was opened

	traffic // the application's bytes in and out
}

// traffic counts the application's bytes through a client.
type traffic struct{ up, down atomic.Uint64 }

// handUp gives a packet that came out of the tunnel to the application.
func (c *Client) handUp(pkt []byte) error {
	c.down.Add(uint64(len(pkt)))
	return c.app.WritePacket(pkt)
}

// NewClient takes an already-listening local UDP socket and the server address.
// keepalive <= 0 disables keepalives.
func NewClient(local *net.UDPConn, server *net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	return &Client{app: &udpApp{conn: local}, servers: cloneServers([]*net.UDPAddr{server}), cfg: cfg, keepalive: keepalive, obf: cfg.newObf()}
}

// NewMultiClient is like NewClient but takes several server addresses (e.g. one
// that reaches the exit over a leased line and one over the public internet). The client uses one at a
// time and fails over to the next when the current path goes silent for
// cfg.Failover. A single end-to-end flow can't split its bytes across two egress
// IPs, so this buys resilience (failover) rather than aggregate bandwidth.
func NewMultiClient(local *net.UDPConn, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	return &Client{app: &udpApp{conn: local}, servers: cloneServers(servers), cfg: cfg, keepalive: keepalive, obf: cfg.newObf()}
}

func cloneServers(servers []*net.UDPAddr) []*net.UDPAddr {
	out := make([]*net.UDPAddr, len(servers))
	for i, addr := range servers {
		if addr != nil {
			cp := *addr
			cp.IP = append(net.IP(nil), addr.IP...)
			out[i] = &cp
		}
	}
	return out
}

// currentServer returns the address the client is presently using.
func (c *Client) currentServer() *net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.servers[c.serverIdx]
}

// rotateServer advances to the next server (no-op with a single address).
func (c *Client) rotateServer() {
	c.mu.Lock()
	c.serverIdx = (c.serverIdx + 1) % len(c.servers)
	c.mu.Unlock()
}

// SwitchTo re-handshakes to server/exit index i, reusing the same local app and
// TUN device so the interface, routes and DNS never drop on a switch — only the
// wire re-handshakes (the new session replays the discovered shaping). This is
// what makes yamabiko's exit switching seamless, unlike a full proxy-config
// reload that tears the interface down.
func (c *Client) SwitchTo(i int) error {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	n := len(c.servers)
	cur := c.serverIdx
	c.mu.Unlock()
	if i < 0 || i >= n {
		return fmt.Errorf("relay: exit index %d out of range [0,%d)", i, n)
	}
	if i == cur {
		return nil // already there
	}
	c.mu.Lock()
	c.serverIdx = i
	c.mu.Unlock()
	if err := c.handshake(); err != nil {
		// dialHandshake is make-before-break: a failed attempt leaves the old
		// wire serving traffic. Keep the advertised active index consistent with
		// that still-live wire instead of claiming that the failed exit is active.
		c.mu.Lock()
		c.serverIdx = cur
		c.mu.Unlock()
		return err
	}
	return nil
}

// ActiveServer returns the index of the server/exit currently in use.
func (c *Client) ActiveServer() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serverIdx
}

// ServerCount returns how many servers/exits the client was configured with.
func (c *Client) ServerCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.servers)
}

// Start performs the initial handshake (retrying until ctx is cancelled or it
// succeeds) and launches the relay goroutines. It returns once the tunnel is up.
func (c *Client) Start(ctx context.Context) error {
	if err := c.validateStart(); err != nil {
		return err
	}
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("relay: client already started")
	}
	done := make(chan struct{})
	c.lifecycleMu.Lock()
	c.runDone = done
	c.lifecycleMu.Unlock()
	started := false
	defer func() {
		if !started {
			c.started.Store(false)
			close(done)
		}
	}()
	backoff := 200 * time.Millisecond
	for {
		if err := c.handshake(); err == nil {
			break
		} else {
			c.cfg.logf("handshake: %v (retrying)", err)
			c.rotateServer() // try the next server (no-op with one)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			if backoff < 3*time.Second {
				backoff *= 2
			}
		}
	}
	if c.cfg.Calibrate {
		cs := c.cfg.Calib
		if cs.MaxWire <= 0 {
			c.mu.Lock()
			l := c.link
			c.mu.Unlock()
			if l != nil {
				cs.MaxWire = l.Params().MaxWire
			} else {
				cs.MaxWire = c.cfg.linkConfig().MaxWire
			}
		}
		if cs.Logger == nil {
			cs.Logger = c.cfg.Logger
		}
		c.cal = calib.New(cs, c.sendProbeReq, c.applyCalibration)
	}
	var workers sync.WaitGroup
	run := func(fn func()) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			fn()
		}()
	}
	run(func() { c.pumpWire(ctx) })
	run(func() { c.pumpLocal(ctx) })
	run(func() { c.failoverLoop(ctx) })
	if c.cfg.Transport == "auto" {
		run(func() { c.autoTransportLoop(ctx) })
	}
	if c.keepalive > 0 {
		run(func() { c.keepaliveLoop(ctx) })
	}
	if c.cal != nil {
		run(func() { c.cal.Run(ctx) })
	}
	if c.cfg.FEC.Enabled {
		run(func() { c.fecLoops(ctx) })
	}
	if c.cfg.Measure || c.cfg.CC || c.cfg.Autotune > 0 || c.cfg.paths() > 1 {
		run(func() { c.ackLoop(ctx) }) // autotune needs measurements to score against; several paths, to choose among them
	}
	if c.cfg.Report > 0 {
		run(func() { c.reportLoop(ctx) })
	}
	if c.cfg.Autotune > 0 {
		run(func() { c.autotuneLoop(ctx) })
	}
	run(func() { c.closeWireOnDone(ctx) })
	go func() {
		workers.Wait()
		close(done)
	}()
	started = true
	return nil
}

func (c *Client) validateStart() error {
	switch app := c.app.(type) {
	case nil:
		return errors.New("relay: client application endpoint is required")
	case *udpApp:
		if app == nil || app.conn == nil {
			return errors.New("relay: client UDP application socket is required")
		}
	case *tunApp:
		if app == nil || app.dev == nil {
			return errors.New("relay: client TUN device is required")
		}
	case *routedApp:
		if app == nil || app.inner == nil || app.inner.dev == nil || app.r == nil {
			return errors.New("relay: routed client application endpoint is invalid")
		}
	}
	if len(c.servers) == 0 {
		return errors.New("relay: at least one server is required")
	}
	if len(c.cfg.PSK) != crypto.PSKSize { // only a server may run on its peers' keys alone
		return fmt.Errorf("relay: client PSK must be %d bytes, got %d", crypto.PSKSize, len(c.cfg.PSK))
	}
	for i, server := range c.servers {
		if server == nil {
			return fmt.Errorf("relay: server %d is nil", i)
		}
	}
	return c.cfg.Validate()
}

// Wait blocks until all goroutines launched by the current Start have stopped.
// It is primarily used by transport fallback so two clients never consume the
// same application/TUN concurrently during a handoff.
func (c *Client) Wait() {
	c.lifecycleMu.Lock()
	done := c.runDone
	c.lifecycleMu.Unlock()
	if done != nil {
		<-done
	}
}

func (c *Client) closeWireOnDone(ctx context.Context) {
	<-ctx.Done()
	c.closeStreams()
	// Serialize with all make-before-break handshakes. The application side is
	// caller-owned (and may be reused by a TCP fallback), so only close the wire
	// this client opened.
	c.hsMu.Lock()
	c.mu.Lock()
	w := c.tun
	c.mu.Unlock()
	if w != nil {
		_ = w.Close()
	}
	c.hsMu.Unlock()
}

func (c *Client) currentWireFakeTCP() bool {
	return c.cfg.Transport == "faketcp" || c.useFakeTCP.Load()
}

// reportLoop samples path quality once a second and emits a scorecard every
// Report interval (and once on shutdown).
func (c *Client) reportLoop(ctx context.Context) {
	card := report.New()
	sample := time.NewTicker(time.Second)
	emit := time.NewTicker(c.cfg.Report)
	defer sample.Stop()
	defer emit.Stop()
	emitCard := func() {
		s := card.Render()
		if c.cfg.OnReport != nil {
			c.cfg.OnReport(s)
		} else {
			c.cfg.logf("%s", s)
		}
	}
	for {
		select {
		case <-ctx.Done():
			emitCard()
			return
		case <-sample.C:
			st := c.Stats()
			card.Observe(report.Sample{
				RTT: st.LastRTT, MinRTT: st.MinRTT, BtlBw: st.BtlBw, Loss: st.Loss,
				Delivered: st.Delivered, Recovered: st.Recovered, Window: st.Window,
			})
			if hops := c.Hops(); len(hops) > 1 { // link-aware: only when a chain is seen
				hs := make([]report.HopSample, len(hops))
				for i, h := range hops {
					hs[i] = report.HopSample{Hop: h.Hop, MinRTT: h.MinRTT, Loss: h.Loss, BtlBw: h.BtlBw, Win: h.Win}
				}
				card.ObserveHops(hs)
			}
		case <-emit.C:
			emitCard()
			card = report.New()
		}
	}
}

// tuneCfg is one point in the autotuner's config space.
type tuneCfg struct {
	delta    float64   // Copa base aggressiveness (0 = leave unchanged)
	fecMin   int       // FEC redundancy floor (0 = leave unchanged)
	obfsMode obfs.Mode // outer obfuscation shaping (applied only when obfs is on)
}

// sweepConfigs applies each config and scores it, returning the best. It is pure
// over the injected apply/score funcs so it can be unit-tested without a network.
func sweepConfigs(ctx context.Context, configs []tuneCfg, apply func(tuneCfg), score func() int) (tuneCfg, int) {
	best, bestScore := tuneCfg{}, -1
	for _, cfg := range configs {
		if ctx.Err() != nil {
			break
		}
		apply(cfg)
		if s := score(); s > bestScore {
			best, bestScore = cfg, s
		}
	}
	return best, bestScore
}

// tuneSpace builds the config space from what's enabled (delta only if CC, FEC
// floor only if FEC, obfs shaping only if obfuscation is on). With none of
// them, it returns a single no-op config.
func (c *Client) tuneSpace() []tuneCfg {
	deltas := []float64{0}
	if c.cfg.CC {
		deltas = []float64{0.5, 0.1} // default (low latency) vs aggressive (more throughput)
	}
	fecMins := []int{0}
	if c.cfg.FEC.Enabled {
		fecMins = []int{1, 3} // light vs heavy baseline redundancy
	}
	modes := []obfs.Mode{c.cfg.obfsMode()} // single (no expansion) unless obfs is on
	if c.cfg.Obfs {
		// Probe which prefix the path treats better: bare keyed-random or a TLS
		// record header. Constant overhead makes switching free.
		modes = []obfs.Mode{obfs.ModePlain, obfs.ModeTLS}
	}
	var out []tuneCfg
	for _, d := range deltas {
		for _, f := range fecMins {
			for _, m := range modes {
				out = append(out, tuneCfg{delta: d, fecMin: f, obfsMode: m})
			}
		}
	}
	return out
}

// applyTune applies a config to the live link / FEC floor. The continuous control
// loops keep adapting around these bases.
func (c *Client) applyTune(cfg tuneCfg) {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l != nil && cfg.delta > 0 {
		l.SetDelta(cfg.delta)
	}
	if cfg.fecMin > 0 {
		c.autoFecMin.Store(int64(cfg.fecMin))
	}
	if c.obf != nil { // flip outer shaping live; constant overhead -> no resize, no re-negotiation
		c.obf.SetMode(cfg.obfsMode)
	}
}

// scoreWindow waits settle, then accumulates one scorecard over measure and
// returns its 0-100 score. Used as the autotuner's objective function.
func (c *Client) scoreWindow(ctx context.Context, settle, measure time.Duration) int {
	if settle > 0 {
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(settle):
		}
	}
	card := report.New()
	end := time.After(measure)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return card.Score()
		case <-end:
			return card.Score()
		case <-t.C:
			st := c.Stats()
			card.Observe(report.Sample{
				RTT: st.LastRTT, MinRTT: st.MinRTT, BtlBw: st.BtlBw, Loss: st.Loss,
				Delivered: st.Delivered, Recovered: st.Recovered, Window: st.Window,
			})
		}
	}
}

// autotuneLoop sweeps the config space, commits the best by scorecard, then holds
// until the re-tune interval -- or until the score drops materially (event-driven
// re-tune), so the slow tuner is itself adaptive to changing path conditions.
func (c *Client) autotuneLoop(ctx context.Context) {
	const settle, measure = 4 * time.Second, 12 * time.Second
	const dropThresh = 15 // re-tune early if the score falls this far below the chosen one
	configs := c.tuneSpace()
	if len(configs) <= 1 {
		return // nothing to tune (need -cc and/or -fec)
	}
	retune := c.cfg.Autotune
	if retune <= 0 {
		retune = 30 * time.Minute
	}
	for {
		c.cfg.logf("autotune: sweeping %d configs (~%s)", len(configs), (time.Duration(len(configs)) * (settle + measure)).Round(time.Second))
		best, score := sweepConfigs(ctx, configs, c.applyTune, func() int { return c.scoreWindow(ctx, settle, measure) })
		if ctx.Err() != nil {
			return
		}
		c.applyTune(best)
		obfsDesc := ""
		if c.cfg.Obfs {
			obfsDesc = " obfs=" + best.obfsMode.String()
		}
		c.cfg.logf("autotune: chose delta=%.2f fec-min=%d%s (score %d)", best.delta, best.fecMin, obfsDesc, score)
		if !c.holdUntilRetune(ctx, retune, score, dropThresh) {
			return
		}
	}
}

// holdUntilRetune blocks until the re-tune timer fires or the live score drops
// more than dropThresh below baseScore. Returns false if ctx is cancelled.
func (c *Client) holdUntilRetune(ctx context.Context, retune time.Duration, baseScore, dropThresh int) bool {
	timer := time.NewTimer(retune)
	defer timer.Stop()
	watch := time.NewTicker(30 * time.Second)
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-watch.C:
			cur := c.scoreWindow(ctx, 0, 6*time.Second)
			if ctx.Err() != nil {
				return false
			}
			if cur < baseScore-dropThresh {
				c.cfg.logf("autotune: score dropped %d -> %d, re-tuning early", baseScore, cur)
				return true
			}
		}
	}
}

// ackLoop periodically ACKs what the client has received, so the server can
// estimate the server->client RTT and delivery rate.
func (c *Client) ackLoop(ctx context.Context) {
	t := time.NewTicker(pathTick)
	defer t.Stop()
	every := c.cfg.ackTicks()
	var lastPaths string
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			tun, l := c.tun, c.link
			c.mu.Unlock()
			if tun == nil || l == nil {
				continue
			}
			for _, w := range l.PathProbes() {
				_, _ = tun.Write(w)
			}
			if n%every == 0 && l.Received() {
				for _, w := range l.EncodeAcks() {
					_, _ = tun.Write(w)
				}
			}
			if l.Multipath() && n%pathLogTicks == pathLogTicks-1 {
				if line := describePaths(l.Paths()); line != lastPaths {
					lastPaths = line
					c.cfg.logf("paths (* carries traffic): %s", line)
				}
			}
		}
	}
}

// Paths is how each path of the current session stands, as this end sees its
// own sending on it. One entry on a session with one path.
func (c *Client) Paths() []link.PathStat {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return nil
	}
	return l.Paths()
}

// pathLogEvery is how often an end with several paths says how they stand, when
// that has changed; pathLogTicks is that in pathTicks.
const (
	pathLogEvery = 10 * time.Second
	pathLogTicks = int(pathLogEvery / pathTick)
)

// describePaths is one line on a session's paths: which carry the traffic, and
// the loss and round trip measured on each.
func describePaths(paths []link.PathStat) string {
	var b strings.Builder
	for i, p := range paths {
		if i > 0 {
			b.WriteString(" | ")
		}
		fmt.Fprintf(&b, "%d", p.ID)
		if p.Active {
			b.WriteString("*")
		}
		switch {
		case p.Dead:
			b.WriteString(" dead")
		case !p.Known:
			b.WriteString(" measuring")
		default:
			fmt.Fprintf(&b, " %.1f%% %dms", 100*p.Loss, p.MinRTT.Milliseconds())
		}
	}
	return b.String()
}

// Stats is a snapshot of the client's measured path quality.
type Stats struct {
	MinRTT    time.Duration
	LastRTT   time.Duration
	BtlBw     float64 // bytes/sec
	Loss      float64 // 0..1 (from FEC; 0 if FEC off)
	Window    sizing.Window
	MaxWire   int    // current max wire payload (reduced if PMTU discovery found fragmentation)
	Delivered uint64 // application datagrams handed up
	Recovered uint64 // of those, reconstructed by FEC (loss masked)
	// The application's bytes that have gone into the tunnel and come out of it
	// since the client started, across every session it has had.
	BytesUp, BytesDown uint64
	Secured            bool // the session is under its post-quantum keys
}

// Stats returns the current measured path quality (zero until ACKs arrive).
func (c *Client) Stats() Stats {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return Stats{BytesUp: c.up.Load(), BytesDown: c.down.Load()}
	}
	delivered, recovered := l.Delivery()
	p := l.Params()
	return Stats{
		MinRTT:    l.MinRTT(),
		LastRTT:   l.LastRTT(),
		BtlBw:     l.BtlBw(),
		Loss:      l.Loss(),
		Window:    p.Win,
		MaxWire:   p.MaxWire,
		Delivered: delivered,
		Recovered: recovered,
		BytesUp:   c.up.Load(),
		BytesDown: c.down.Load(),
		Secured:   l.Secured(),
	}
}

// fecLoops runs the client's FEC flush timer (emit repairs for partial
// generations) and loss-feedback timer (tell the server how much redundancy to
// use for the server->client path). It follows link/tun across re-handshakes.
func (c *Client) fecLoops(ctx context.Context) {
	flush := time.NewTicker(c.cfg.FEC.flushInterval())
	adapt := time.NewTicker(c.cfg.FEC.adaptInterval())
	var fecLog fecAdaptLog
	var announced *link.Link // the link whose peer has heard that we answer NACKs
	defer flush.Stop()
	defer adapt.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			c.mu.Lock()
			l, tun := c.link, c.tun
			c.mu.Unlock()
			if l == nil || tun == nil {
				continue
			}
			for _, w := range l.Flush() {
				if _, err := tun.Write(w); err != nil {
					break
				}
			}
			if c.cfg.FEC.HARQ && l != announced { // tell each new session's peer at once
				announced = l
				_, _ = tun.Write(l.EncodeFecCfg(c.cfg.FEC.minR(), 0))
			}
			for _, w := range l.NackScan() {
				if _, err := tun.Write(w); err != nil {
					break
				}
			}
		case <-adapt.C:
			c.mu.Lock()
			l, tun := c.link, c.tun
			c.mu.Unlock()
			if l == nil || tun == nil {
				continue
			}
			loss, symbols := l.InboundLossSample()
			minR := c.cfg.FEC.minR()
			if m := c.autoFecMin.Load(); m > 0 { // autotuner floor overrides the default
				minR = int(m)
			}
			k := c.cfg.FEC.generationFor(int(l.PeerGenerationSize() + 0.5))
			// Avoid Wilson-upper explosion on tiny startup samples (e.g. 0% loss over
			// 2 background packets inflating to 57.5% -> 16 repairs/gen UDP flood on 5G!).
			sampleN := symbols
			if sampleN < 32 {
				sampleN = 0
			}
			r := c.cfg.FEC.redundancyFor(loss, sampleN, k, minR)
			_, _ = tun.Write(l.EncodeFecCfg(r, int(loss*1e6)))
			fecLog.report(c.cfg, l, "client", loss, symbols, k, r)
		}
	}
}

// CurrentWindow reports the window the client is currently shaping its egress
// to (inactive until calibration finds one, unless seeded via Config.Win).
func (c *Client) CurrentWindow() sizing.Window {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return sizing.Window{}
	}
	return l.Params().Win
}

// sendProbeReq transmits a PROBEREQ over the current tunnel (used by the calibrator).
func (c *Client) sendProbeReq(gen uint32, specs []frame.ProbeSpec) error {
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.mu.Unlock()
	if l == nil || tun == nil {
		return errors.New("relay: tunnel not ready")
	}
	wire, err := l.EncodeProbeReq(gen, specs)
	if err != nil {
		return err
	}
	_, err = tun.Write(wire)
	return err
}

// applyCalibration is the calibrator's result hook: shape our own egress and
// tell the server to shape the (filtered) return path.
func (c *Client) applyCalibration(win sizing.Window, maxWire int) {
	curFakeTCP := c.currentWireFakeTCP()
	c.mu.Lock()
	c.haveCalib, c.calWin, c.calMaxW = true, win, maxWire
	c.calFakeTCP = curFakeTCP
	l, tun := c.link, c.tun
	c.mu.Unlock()
	if l == nil {
		return
	}
	if err := l.SetWindow(win, maxWire); err != nil {
		c.cfg.logf("self-shape rejected: %v", err)
	}
	if tun != nil {
		if _, err := tun.Write(l.EncodeShapeCfg(win, maxWire)); err != nil {
			c.cfg.logf("send shapecfg: %v", err)
		}
	}
	c.cfg.logf("calibrated: shaping wire [%d,%d] (IP total [%d,%d]) mtu %d",
		win.Lo, win.Hi, win.Lo+28, win.Hi+28, maxWire)
}

// handshakeTimeout is how long a dial waits for a handshake to be answered, and
// handshakeRetry how long after its first handshake-init it sends another; each
// later one waits twice as long as the one before.
var (
	handshakeTimeout = 5 * time.Second
	handshakeRetry   = 250 * time.Millisecond
)

// handshakeOver makes the handshake on a wire, and returns the session and the
// round trip of the init that was answered.
//
// A handshake is two datagrams, and on the paths this is built for either is
// lost about one time in seven. So the init is not sent once and waited on: a
// new one goes after a quarter of a second, then after half, and so on, until
// one is answered or the timeout runs out. Each is a fresh handshake with its
// own ephemeral key -- a server takes the same init only once -- and an answer
// to any of them is taken, so a late answer to an early init is not wasted.
func handshakeOver(tun wireConn, cfg Config) (*crypto.Session, time.Duration, error) {
	type attempt struct {
		init *crypto.Initiator
		sent time.Time
	}
	var tries []attempt
	end := time.Now().Add(handshakeTimeout)
	wait := handshakeRetry
	buf := make([]byte, 2048)
	for {
		init, err := cfg.newInitiator()
		if err != nil {
			return nil, 0, err
		}
		hello, err := init.Hello()
		if err != nil {
			return nil, 0, err
		}
		now := time.Now()
		if _, err := tun.Write(hello); err != nil {
			return nil, 0, err
		}
		tries = append(tries, attempt{init, now})
		next := now.Add(wait)
		wait *= 2
		if next.After(end) {
			next = end
		}
		for {
			_ = tun.SetReadDeadline(next)
			n, err := tun.Read(buf)
			if err != nil {
				if isTimeout(err) && time.Now().Before(end) {
					break // send another
				}
				return nil, 0, err
			}
			for k := len(tries) - 1; k >= 0; k-- {
				sess, err := tries[k].init.Finish(buf[:n])
				if err == nil {
					return sess, time.Since(tries[k].sent), nil
				}
				// Not this init's answer, or not an answer at all: try the others, and
				// keep waiting. Anything else is an answer that says no.
				if !errors.Is(err, crypto.ErrAuth) && !errors.Is(err, crypto.ErrShort) {
					return nil, 0, err
				}
			}
		}
	}
}

// dialUDP opens a client's socket to its server, through Control if there is
// one.
func (c Config) dialUDP(addr *net.UDPAddr) (*net.UDPConn, error) {
	if c.Control == nil {
		return net.DialUDP("udp", nil, addr)
	}
	d := net.Dialer{Control: c.Control}
	conn, err := d.Dial("udp", addr.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// dialHandshake dials addr and completes the initiator side of the handshake,
// returning the connected socket and an established, cfg-shaped link. Shared by
// the Client and by a Middle's upstream segment. obf, when non-nil, is the
// caller-owned obfuscator to reuse so an autotuned shaping mode survives a
// reconnect; pass nil to derive a fresh one from cfg.
func dialHandshake(addr *net.UDPAddr, cfg Config, obf *obfs.Obfuscator) (wireConn, *link.Link, error) {
	var wc wireConn
	if cfg.Transport == "faketcp" {
		fc, derr := dialFakeTCP(addr, 5*time.Second) // the wire under TCP headers
		if derr != nil {
			return nil, nil, derr
		}
		wc = fc
	} else {
		dialDst := addr
		if cfg.PortHopLo > 0 && cfg.PortHopHi >= cfg.PortHopLo {
			dialDst = hopUDPAddr(addr, cfg.PortHopLo, cfg.PortHopHi)
		}
		udp, derr := cfg.dialUDP(dialDst)
		if derr != nil {
			return nil, nil, derr
		}
		setUDPBuffers(udp) // high-BDP paths need a big socket buffer or bursts drop (inner TCP reads loss)
		wc = udp
	}
	cfg = cfg.linkConfig()
	tun := wrapWire(wc, cfg, obf) // adds the obfuscation layer when Config.Obfs is set
	sess, rtt, err := handshakeOver(tun, cfg)
	if err != nil {
		tun.Close()
		return nil, nil, err
	}
	l, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)
	if err != nil {
		tun.Close()
		return nil, nil, err
	}
	// Before anything else crosses: the keys that do not rest on X25519 alone.
	answered := time.Now()
	err = upgradeLink(pqIO{
		read:     tun.Read,
		write:    func(b []byte) error { _, err := tun.Write(b); return err },
		deadline: tun.SetReadDeadline,
	}, l, rtt)
	if err != nil {
		tun.Close()
		return nil, nil, err
	}
	if sess.Upgraded() {
		cfg.logf("session %d: handshake round trip %v, post-quantum keys %v after it",
			l.ID(), rtt.Round(time.Millisecond), time.Since(answered).Round(time.Millisecond))
	}
	if cfg.FEC.Enabled {
		l.EnableFEC(cfg.FEC.maxGen(), cfg.FEC.minR())
		if cfg.FEC.HARQ {
			l.EnableHARQ(link.HARQConfig{})
		}
	}
	if ov := cfg.obfsOverhead(); ov > 0 {
		l.EnableObfs(ov)
	}
	if cfg.CCCompete {
		l.SetCompetitive(true)
	}
	if cfg.Measure || cfg.CC || cfg.Autotune > 0 {
		l.EnableAcks()
	}
	if cfg.Diag != nil {
		// Sequence numbers restart with every handshake; close the previous
		// epoch so a reconnect does not read as a windowful of loss.
		cfg.Diag.NewSession()
		l.SetDiag(cfg.Diag)
	}
	_ = tun.SetReadDeadline(time.Time{})
	nPaths := cfg.paths()
	useHop := cfg.Transport != "faketcp" && cfg.PortHopLo > 0 && cfg.PortHopHi >= cfg.PortHopLo
	if nPaths > 1 || useHop {
		// The session is made; extra paths are sockets of their own to the same
		// server, which learns each from the first packet it authenticates on it.
		var more []wireConn
		for i := 1; i < nPaths; i++ {
			dst := addr
			if useHop {
				dst = hopUDPAddr(addr, cfg.PortHopLo, cfg.PortHopHi)
			}
			udp, derr := cfg.dialUDP(dst)
			if derr != nil {
				for _, w := range more {
					w.Close()
				}
				tun.Close()
				return nil, nil, derr
			}
			setUDPBuffers(udp)
			more = append(more, wrapWire(udp, cfg, obf))
		}
		var hop *portHopConfig
		if useHop {
			interval := cfg.PortHopInterval
			if interval <= 0 {
				interval = 120 * time.Second
			}
			hop = &portHopConfig{
				base:     addr,
				lo:       cfg.PortHopLo,
				hi:       cfg.PortHopHi,
				interval: interval,
				dialPath: func(dst *net.UDPAddr) (wireConn, error) {
					udp, derr := net.DialUDP("udp", nil, dst)
					if derr != nil {
						return nil, derr
					}
					setUDPBuffers(udp)
					return wrapWire(udp, cfg, obf), nil
				},
				logf: cfg.logf,
			}
		}
		tun = newMultiWire(tun, more, hop)
		if nPaths > 1 {
			l.OpenPaths(nPaths)
		}
	}
	return tun, l, nil
}

func (c *Client) handshake() error {
	server := c.currentServer()
	cfg := c.cfg
	curFakeTCP := c.currentWireFakeTCP()
	if curFakeTCP { // explicit fake-TCP, or transport=auto chose fake-TCP for this (re)handshake
		cfg.Transport = "faketcp"
	} else if cfg.Transport == "auto" {
		cfg.Transport = "udp"
	}
	tun, l, err := dialHandshake(server, cfg, c.obf)
	if err != nil {
		return err
	}

	now := time.Now()
	c.mu.Lock()
	old, oldLink := c.tun, c.link
	c.tun, c.link, c.lastHS, c.lastRX = tun, l, now, now
	haveCalib, calWin, calMaxW, calFakeTCP := c.haveCalib, c.calWin, c.calMaxW, c.calFakeTCP
	c.mu.Unlock()
	if old != nil {
		// pumpWire may sit in a read of the old wire, which the server no longer
		// answers on, for up to its read deadline (a second) while the new
		// wire's datagrams wait unread: end that read now, and let drainOld take
		// the old wire over.
		_ = old.SetReadDeadline(time.Now())
		// Make-before-break: the new session is already serving, so instead of
		// slamming the old wire shut (and losing whatever replies were still in
		// flight on it), keep draining it to the app for a short grace period,
		// then close. For a same-exit re-handshake the egress IP is unchanged, so
		// this makes the switch genuinely lossless.
		go c.drainOld(old, oldLink)
	}
	if haveCalib { // restore shaping immediately on the fresh session
		calW := calibratedMaxWire(calMaxW, calFakeTCP, curFakeTCP)
		if err := l.SetWindow(calWin, calW); err != nil {
			c.cfg.logf("replay shape: %v", err)
		}
		if _, err := tun.Write(l.EncodeShapeCfg(calWin, calW)); err != nil {
			c.cfg.logf("replay shapecfg: %v", err)
		}
	}
	c.cfg.logf("tunnel up, session %d -> %v", l.ID(), server)
	c.streamsAfterHandshake()
	return nil
}

// drainOld keeps a just-replaced wire/link alive for a short grace period after a
// (re)handshake, delivering any in-flight replies still arriving on the old
// session (including FEC-reconstructed ones) before closing it. The old link is
// no longer referenced by the client, so only this goroutine touches it.
func (c *Client) drainOld(w wireConn, l *link.Link) {
	const grace = 2 * time.Second
	// Barrier with pumpWire: it may have entered a read on this old wire just
	// before handshake swapped c.tun/c.link. Once that read has returned, future
	// pumpWire iterations observe the new wire, so draining the old wire no longer
	// needs to block reads from the fresh session.
	c.wireReadMu.Lock()
	//lint:ignore SA2001 This lock/unlock is an intentional handoff barrier: once
	// it acquires, pumpWire can no longer hold a pre-swap wire snapshot.
	c.wireReadMu.Unlock()
	deadline := time.Now().Add(grace)
	buf := make([]byte, maxDatagram)
	for time.Now().Before(deadline) {
		_ = w.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := w.Read(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			break
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		for _, ev := range evs {
			switch ev.Type {
			case link.EventData:
				_ = c.handUp(ev.Data)
			case link.EventStream:
				c.onStream(ev)
			}
		}
	}
	w.Close()
}

// reconnect re-handshakes, optionally rotating to the next server first. It is
// serialized and skips if a handshake landed very recently, so an auth-recovery
// and a failover firing together don't double-connect.
func (c *Client) reconnect(rotate bool) {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	fresh := time.Since(c.lastHS) < 1500*time.Millisecond
	previous := c.serverIdx
	c.mu.Unlock()
	if fresh {
		return
	}
	if rotate {
		c.rotateServer()
	}
	if err := c.handshake(); err != nil {
		if rotate {
			// The old wire remains live because handshake is make-before-break.
			// Keep the selected index aligned with that wire on a failed rotation.
			c.mu.Lock()
			c.serverIdx = previous
			c.mu.Unlock()
		}
		c.cfg.logf("reconnect: %v", err)
	}
}

// failoverLoop watches for inbound silence while the application is actively
// sending. With multiple exits it rotates; with one exit it re-handshakes the
// same server so a dead NAT mapping or restarted server recovers automatically.
func (c *Client) failoverLoop(ctx context.Context) {
	if len(c.servers) == 0 {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			rx, tx, idx := c.lastRX, c.lastTX, c.serverIdx
			c.mu.Unlock()
			fo := c.cfg.failover()
			// Fail over only when we are actively sending (recent egress) yet have
			// received nothing for a while -- so an idle path is never rotated.
			if !rx.IsZero() && time.Since(rx) > fo && !tx.IsZero() && time.Since(tx) < fo {
				rotate := len(c.servers) > 1
				action := "reconnecting"
				if rotate {
					action = "failing over"
				}
				c.cfg.logf("path %v silent %v while active (last sent %v ago), %s", c.servers[idx],
					time.Since(rx).Round(time.Millisecond), time.Since(tx).Round(time.Millisecond), action)
				c.reconnect(rotate)
			}
		}
	}
}

// autoTransportLoop implements transport=auto with fake-TCP: it watches the UDP
// path and, on the scrubbing signature (high loss, or inbound silence while we are
// actively sending), probes fake-TCP and — if the probe crosses the path while UDP
// stays bad — switches the wire to fake-TCP by re-handshaking. No-op unless
// Transport=="auto". (For the switch to land, the server must also be listening
// fake-TCP, e.g. a dual UDP+fake-TCP exit.)
func (c *Client) autoTransportLoop(ctx context.Context) {
	aw := newAutoWire()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			c.autoTransportStep(aw, now, func() { go c.probeFakeTCP() }, c.switchToFakeTCP)
		}
	}
}

// autoTransportStep feeds one tick of UDP health to the transport=auto machine and
// carries out what it decides; startProbe and switchWire do the fake-TCP work.
func (c *Client) autoTransportStep(aw *autoWire, now time.Time, startProbe func(), switchWire func() bool) {
	c.mu.Lock()
	l, rx, tx := c.link, c.lastRX, c.lastTX
	c.mu.Unlock()
	loss := 0.0
	if l != nil {
		loss = l.Loss()
	}
	switch aw.step(now, loss, now.Sub(rx), now.Sub(tx), c.probeOK.Load()) {
	case actStartProbe:
		c.cfg.logf("transport auto: UDP looks scrubbed (loss=%.2f silent=%v), probing fake-TCP", loss, now.Sub(rx).Round(time.Millisecond))
		c.probeOK.Store(false)
		startProbe()
	case actSwitchFakeTCP:
		c.cfg.logf("transport auto: fake-TCP crossed the path while UDP did not — switching the wire to fake-TCP")
		if !switchWire() {
			c.probeOK.Store(false)
			aw.switchFailed() // still on UDP: the next scrubbing signal probes again
		}
	case actStopProbe:
		c.probeOK.Store(false)
	}
}

func (c *Client) switchToFakeTCP() bool {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	return c.tryFakeTCPSwitch(c.handshake)
}

func (c *Client) tryFakeTCPSwitch(handshake func() error) bool {
	if c.useFakeTCP.Swap(true) {
		return true
	}
	if err := handshake(); err != nil {
		c.useFakeTCP.Store(false)
		c.cfg.logf("transport auto: fake-TCP switch failed, keeping UDP: %v", err)
		return false
	}
	return true
}

// probeFakeTCP attempts a fake-TCP handshake to the current server and flags the
// auto loop on success; the probe is torn down immediately (it only tests whether
// the path passes TCP). A no-op result on platforms without fake-TCP support.
func (c *Client) probeFakeTCP() {
	wc, err := dialFakeTCP(c.currentServer(), 3*time.Second)
	if err != nil {
		return
	}
	c.probeOK.Store(true)
	_ = wc.Close()
}

// pumpLocal relays application packets (from a local UDP socket or a TUN device)
// out over the tunnel.
func (c *Client) pumpLocal(ctx context.Context) {
	pacer := cc.NewPacer(0)
	for {
		if ctx.Err() != nil {
			return
		}
		pkt, err := c.app.ReadPacket()
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		c.up.Add(uint64(len(pkt)))
		c.mu.Lock()
		c.lastTX = time.Now()
		l, tun := c.link, c.tun
		c.mu.Unlock()
		wires, err := l.Encode(pkt)
		if err != nil {
			c.cfg.logf("encode: %v", err)
			continue
		}
		for _, w := range wires {
			if c.cfg.CC && pacer.Pace(l.PacingRate(), len(w), maxPaceWait) {
				continue // shed: over the paced rate
			}
			if _, err := tun.Write(w); err != nil {
				if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
					// On Darwin/iOS cellular interfaces, transient ENOBUFS simply means
					// the egress ring is momentarily full — drop this datagram instead of
					// tearing down and re-handshaking the entire tunnel.
					continue
				}
				c.cfg.logf("tunnel write: %v", err)
				if ctx.Err() != nil {
					return
				}
				c.reconnect(false)
				break
			}
		}
	}
}

// pumpWire relays tunnel datagrams back to the local application. When Reorder
// is set it resequences the inner DATA stream (by the per-link send order) so
// path reordering doesn't make the inner TCP false-retransmit; in-order arrivals
// pass through immediately, and a real gap is skipped after ReorderHold.
func (c *Client) pumpWire(ctx context.Context) {
	buf := make([]byte, maxDatagram)
	var rb *reorder.Buffer
	var rbLink uint32
	if c.cfg.Reorder || c.cfg.paths() > 1 { // packets that took different paths arrive out of order
		rb = reorder.New(0, c.cfg.reorderDepth(), c.cfg.reorderHold()) // tsubasa numbers each link's DATA from 0
		rb.AcceptLate(lateWindow)
	}
	deliver := func(pkts [][]byte) {
		for _, p := range pkts {
			if err := c.handUp(p); err != nil {
				c.cfg.logf("app write: %v", err)
			}
		}
	}
	for {
		if ctx.Err() != nil {
			return
		}
		// Take the wire/link snapshot under wireReadMu. Without this ordering,
		// pumpWire could snapshot the old wire, lose the scheduler race to a
		// re-handshake + drainOld barrier, then resume and read/decode the old Link
		// concurrently with drainOld. Link.Decode deliberately has one receiver.
		c.wireReadMu.Lock()
		c.mu.Lock()
		tun, l := c.tun, c.link
		c.mu.Unlock()
		if rb != nil && l != nil && l.ID() != rbLink {
			rb.Reset() // session changed: the peer's sequence space restarts at 0
			rbLink = l.ID()
		}
		readWait := time.Second
		if rb != nil && rb.Pending() > 0 {
			readWait = c.cfg.reorderHold() // wake soon to release a timed-out gap
		}
		_ = tun.SetReadDeadline(time.Now().Add(readWait))
		n, err := tun.Read(buf)
		now := time.Now()
		if err != nil {
			c.wireReadMu.Unlock()
			if isTimeout(err) {
				if rb != nil {
					deliver(rb.Flush(now))
				}
				continue
			}
			if ctx.Err() != nil {
				return
			}
			c.cfg.logf("tunnel read: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
			c.reconnect(false)
			continue
		}
		evs, err := l.Decode(buf[:n])
		c.wireReadMu.Unlock()
		if err != nil {
			if errors.Is(err, crypto.ErrAuth) || errors.Is(err, crypto.ErrWrongSession) {
				c.strays.note(c.cfg, "tunnel", now)
			}
			continue
		}
		c.mu.Lock()
		c.lastRX = now // path is alive (used by failover health)
		c.mu.Unlock()
		for _, ev := range evs {
			switch ev.Type {
			case link.EventData:
				if rb != nil && ev.Ordered {
					deliver(rb.Push(ev.Seq, ev.Data, now))
					deliver(rb.Flush(now)) // release a timed-out gap even under steady traffic (parity with deliverUp)
				} else if err := c.handUp(ev.Data); err != nil {
					c.cfg.logf("app write: %v", err)
				}
			case link.EventProbe:
				if c.cal != nil {
					c.cal.OnProbe(ev.Gen, ev.ProbeSize)
				}
			case link.EventProbeReq:
				c.respondProbeReq(tun, l, ev.Gen, ev.Specs)
			case link.EventShapeCfg:
				if err := l.SetWindow(ev.Win, ev.MaxWire); err != nil {
					c.cfg.logf("shapecfg rejected: %v", err)
				}
			case link.EventFecCfg:
				l.SetRedundancy(ev.Redundancy) // server's loss feedback for our egress
				l.SetEgressLoss(ev.LossPPM)
			case link.EventNack:
				for _, w := range l.AnswerNack(ev.Nacks) {
					if _, err := tun.Write(w); err != nil {
						break
					}
				}
			case link.EventStatus:
				// Our direct peer reports its own upstream segment as Hop 0; that
				// segment is one hop past our own (Hop 0), so it is absolute hop 1+.
				c.recordHop(1+ev.Status.Hop, ev.Status)
			case link.EventStream:
				c.onStream(ev)
			}
		}
	}
}

// recordHop stores a chain segment's status under its absolute hop index.
func (c *Client) recordHop(absHop int, hs link.HopStatus) {
	hs.Hop = absHop
	c.mu.Lock()
	if c.hops == nil {
		c.hops = make(map[int]link.HopStatus)
	}
	c.hops[absHop] = hs
	c.mu.Unlock()
}

// Hops returns the per-hop chain picture, ordered from the client outward. Hop 0
// is the client's own segment (measured directly); hops >= 1 are the upstream
// segments reported via STATUS frames. Empty until measurements arrive.
func (c *Client) Hops() []link.HopStatus {
	c.mu.Lock()
	l := c.link
	tbl := make(map[int]link.HopStatus, len(c.hops))
	maxHop := 0
	for k, v := range c.hops {
		tbl[k] = v
		if k > maxHop {
			maxHop = k
		}
	}
	c.mu.Unlock()

	var out []link.HopStatus
	if l != nil && l.MinRTT() > 0 {
		own := l.SegmentStatus()
		own.Hop = 0
		out = append(out, own)
	}
	for h := 1; h <= maxHop; h++ {
		if hs, ok := tbl[h]; ok {
			out = append(out, hs)
		}
	}
	return out
}

// respondProbeReq answers a peer's calibration request by emitting sized probes
// back over the tunnel (symmetric: lets the server calibrate client->server too).
func (c *Client) respondProbeReq(tun wireConn, l *link.Link, gen uint32, specs []frame.ProbeSpec) {
	if tun == nil {
		return
	}
	for _, sp := range specs {
		for i := 0; i < int(sp.Count); i++ {
			wire, err := l.EncodeProbe(gen, int(sp.Size))
			if err != nil {
				continue
			}
			if _, err := tun.Write(wire); err != nil {
				return
			}
		}
	}
}

func (c *Client) keepaliveLoop(ctx context.Context) {
	t := time.NewTicker(c.keepalive)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			tun, l := c.tun, c.link
			c.mu.Unlock()
			if tun != nil && l != nil {
				_, _ = tun.Write(l.Keepalive())
			}
		}
	}
}
