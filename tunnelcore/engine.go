package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/version"
)

// TunnelConfig is serialized by the main MyGo app and delivered to the iOS
// PacketTunnel Network Extension. PSKHex is pre-derived via Argon2id in the
// main app so the 50 MiB iOS extension NEVER allocates 64 MiB for Argon2id!
type TunnelConfig struct {
	Name            string   `json:"name"`
	Server          string   `json:"server"`
	PSKHex          string   `json:"psk_hex"`
	TunAddr         string   `json:"tun_addr"`
	TunMTU          int      `json:"tun_mtu"`
	Transport       string   `json:"transport"` // "auto" | "udp" | "tcp"
	TCPSNI          string   `json:"tcp_sni"`
	TCPInsecure     bool     `json:"tcp_insecure"`
	PortHop         string   `json:"port_hop"`
	PortHopInterval string   `json:"port_hop_interval"`
	Paths           int      `json:"paths"`
	ObfsEnabled     bool     `json:"obfs_enabled"`
	ObfsPrefix      string   `json:"obfs_prefix"` // "quic" | "dtls" | "tls" | "none"
	RequirePQ       bool     `json:"require_pq"`  // false = 1-RTT X25519+PSK (avoids 28-pkt KEM burst dropped on 5GA)
	FECEnabled      bool     `json:"fec_enabled"`
	FECGen          int      `json:"fec_gen"`
	FECMin          int      `json:"fec_min"`
	FECTarget       float64  `json:"fec_target"`
	FECHARQ         bool     `json:"fec_harq"`
	Reorder         bool     `json:"reorder"`
	Keepalive       string   `json:"keepalive"`
	DNS             []string `json:"dns"`
}

const (
	defaultLogRingCap = 120
	maxLogLineBytes   = 320
)

// ringLogger is a fixed-capacity circular buffer so long-running VPN sessions
// never grow backing-array memory or retain evicted log strings.
type ringLogger struct {
	mu     sync.Mutex
	max    int
	buf    []string
	head   int // next write index
	count  int // valid entries (<= max)
	seq    uint64
	onLine func(string)
}

func newRingLogger(max int) *ringLogger {
	if max <= 0 {
		max = defaultLogRingCap
	}
	return &ringLogger{
		max: max,
		buf: make([]string, max),
	}
}

func (r *ringLogger) SetCallback(fn func(string)) {
	r.mu.Lock()
	r.onLine = fn
	r.mu.Unlock()
}

func (r *ringLogger) Write(p []byte) (int, error) {
	s := strings.TrimSpace(string(p))
	if s == "" {
		return len(p), nil
	}
	r.mu.Lock()
	cb := r.onLine
	var added []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > maxLogLineBytes {
			line = line[:maxLogLineBytes] + "…"
		}
		r.buf[r.head] = line
		r.head = (r.head + 1) % r.max
		if r.count < r.max {
			r.count++
		}
		r.seq++
		if cb != nil {
			added = append(added, line)
		}
	}
	r.mu.Unlock()
	for _, line := range added {
		cb(line)
	}
	return len(p), nil
}

func (r *ringLogger) Snapshot() ([]string, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, r.count)
	start := (r.head - r.count + r.max) % r.max
	for i := 0; i < r.count; i++ {
		out[i] = r.buf[(start+i)%r.max]
	}
	return out, r.seq
}

const (
	bridgeQueueCap    = 256
	maxBatchPackets   = 64
	maxBatchFlatBytes = 64 * 1024
	maxIPv4PacketLen  = 4096
)

// outBufPool recycles download packet slices between WritePacket and deliverLoop
// so high-throughput downloads allocate near-zero Go heap inside iOS's 50 MiB cap.
var outBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 1600)
		return &b
	},
}

type pooledPkt struct {
	bp *[]byte
	n  int
}

// packetBridge implements relay.PacketIO for Apple NEPacketTunnelFlow with
// lock-free upload queueing, zero per-packet timer allocations, and batched
// CGO delivery on the download path.
//
// Batch wire format (shared with Swift PacketTunnelProvider):
// repeated [uint16_le pkt_len][pkt bytes].
type packetBridge struct {
	in           chan []byte
	out          chan pooledPkt
	closed       chan struct{}
	once         sync.Once
	wg           sync.WaitGroup
	readTimer    *time.Timer
	deliverBatch func([]byte)
}

func newPacketBridge(deliverBatch func([]byte)) *packetBridge {
	t := time.NewTimer(time.Second)
	t.Stop()
	b := &packetBridge{
		in:           make(chan []byte, bridgeQueueCap),
		out:          make(chan pooledPkt, bridgeQueueCap),
		closed:       make(chan struct{}),
		readTimer:    t,
		deliverBatch: deliverBatch,
	}
	if deliverBatch != nil {
		b.wg.Add(1)
		go b.deliverLoop()
	}
	return b
}

// deliverLoop drains ready inbound IPv4 packets into a single flat length-prefixed
// batch buffer and invokes deliverBatch once per burst (zero added latency for
// single interactive packets, up to 64 packets/call for bulk downloads).
func (b *packetBridge) deliverLoop() {
	defer b.wg.Done()
	flat := make([]byte, 0, maxBatchFlatBytes)
	appendPkt := func(pp pooledPkt) bool {
		p := (*pp.bp)[:pp.n]
		if len(p) == 0 || len(p) > maxIPv4PacketLen {
			return false
		}
		if len(flat)+2+len(p) > cap(flat) {
			return false
		}
		var hdr [2]byte
		binary.LittleEndian.PutUint16(hdr[:], uint16(len(p)))
		flat = append(flat, hdr[:]...)
		flat = append(flat, p...)
		return true
	}

	for {
		var first pooledPkt
		select {
		case first = <-b.out:
		case <-b.closed:
			return
		}

		flat = flat[:0]
		count := 0
		if appendPkt(first) {
			count++
		}
		outBufPool.Put(first.bp)

		// Non-blocking drain of all other immediately-queued packets.
		var overflow *pooledPkt
		for count < maxBatchPackets {
			select {
			case pp := <-b.out:
				if appendPkt(pp) {
					count++
					outBufPool.Put(pp.bp)
				} else {
					pCopy := pp
					overflow = &pCopy
					count = maxBatchPackets
				}
			default:
				count = maxBatchPackets
			}
		}

		if len(flat) > 0 {
			b.deliverBatch(flat)
		}
		if overflow != nil {
			flat = flat[:0]
			if appendPkt(*overflow) {
				b.deliverBatch(flat)
			}
			outBufPool.Put(overflow.bp)
		}
	}
}

// Push enqueues a single IPv4 packet (makes one safe copy).
func (b *packetBridge) Push(pkt []byte) {
	if len(pkt) == 0 || len(pkt) > maxIPv4PacketLen || pkt[0]>>4 != 4 {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case b.in <- cp:
	default:
	}
}

// PushBatch parses a flat [uint16_le len][pkt]... buffer directly from CGO memory
// and enqueues every valid IPv4 packet with a single copy per packet.
func (b *packetBridge) PushBatch(raw []byte) {
	off := 0
	for off+2 <= len(raw) {
		n := int(binary.LittleEndian.Uint16(raw[off : off+2]))
		off += 2
		if n <= 0 || off+n > len(raw) {
			break
		}
		pkt := raw[off : off+n]
		off += n
		if n > maxIPv4PacketLen || pkt[0]>>4 != 4 {
			continue
		}
		cp := make([]byte, n)
		copy(cp, pkt)
		select {
		case b.in <- cp:
		default:
			// Drop newest under extreme congestion rather than stalling NEPacketTunnelFlow.
		}
	}
}

func (b *packetBridge) ReadPacket() ([]byte, error) {
	// Fast path: grab queued packet without touching any timer.
	select {
	case p := <-b.in:
		return p, nil
	default:
	}

	b.readTimer.Reset(time.Second)
	select {
	case p := <-b.in:
		b.readTimer.Stop()
		return p, nil
	case <-b.closed:
		b.readTimer.Stop()
		return nil, errors.New("packet bridge closed")
	case <-b.readTimer.C:
		return nil, relay.ErrNoPacket
	}
}

func (b *packetBridge) WritePacket(pkt []byte) error {
	if b.deliverBatch == nil || len(pkt) == 0 || len(pkt) > maxIPv4PacketLen || pkt[0]>>4 != 4 {
		return nil
	}
	bp := outBufPool.Get().(*[]byte)
	if cap(*bp) < len(pkt) {
		nb := make([]byte, len(pkt))
		bp = &nb
	}
	buf := (*bp)[:len(pkt)]
	copy(buf, pkt)
	select {
	case b.out <- pooledPkt{bp: bp, n: len(pkt)}:
	case <-b.closed:
		outBufPool.Put(bp)
	default:
		outBufPool.Put(bp)
		// Drop newest on severe downstream backpressure instead of blocking UDP/FEC loop.
	}
	return nil
}

func (b *packetBridge) Close() error {
	b.once.Do(func() {
		close(b.closed)
		b.readTimer.Stop()
	})
	b.wg.Wait()
	return nil
}

// Engine manages one active tsubasa tunnel inside the iOS Network Extension.
type Engine struct {
	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	bridgePtr atomic.Pointer[packetBridge]
	client    relay.Transport
	active    string
	transport string
	logs      *ringLogger
	startedAt time.Time
}

func NewEngine() *Engine {
	return &Engine{logs: newRingLogger(defaultLogRingCap)}
}

func parseTunnelConfig(rawJSON string) (TunnelConfig, []byte, relay.Config, time.Duration, error) {
	var tc TunnelConfig
	if err := json.Unmarshal([]byte(rawJSON), &tc); err != nil {
		return tc, nil, relay.Config{}, 0, fmt.Errorf("invalid config JSON: %w", err)
	}
	tc.Server = strings.TrimSpace(tc.Server)
	if tc.Server == "" {
		return tc, nil, relay.Config{}, 0, errors.New("server is required")
	}
	psk, err := hex.DecodeString(strings.TrimSpace(tc.PSKHex))
	if err != nil || len(psk) != crypto.PSKSize {
		return tc, nil, relay.Config{}, 0, fmt.Errorf("psk_hex must be %d-byte hex", crypto.PSKSize)
	}
	if tc.Name == "" {
		tc.Name = tc.Server
	}
	if tc.Paths < 1 || tc.Paths > crypto.MaxPaths {
		tc.Paths = 4
	}
	if tc.FECGen <= 0 {
		tc.FECGen = 16
	}
	if tc.FECMin <= 0 {
		tc.FECMin = 1
	}
	if tc.FECTarget <= 0 {
		tc.FECTarget = 0.001
	}
	if tc.ObfsPrefix == "" {
		tc.ObfsPrefix = "quic"
	}
	if tc.Transport == "" {
		tc.Transport = "auto"
	}
	keepalive := 15 * time.Second
	if tc.Keepalive != "" {
		if d, derr := time.ParseDuration(tc.Keepalive); derr == nil && d >= 0 {
			keepalive = d
		}
	}
	hopInterval := 120 * time.Second
	if tc.PortHopInterval != "" {
		if d, derr := time.ParseDuration(tc.PortHopInterval); derr == nil && d > 0 {
			hopInterval = d
		}
	}
	hopLo, hopHi, err := relay.ParsePortRange(tc.PortHop)
	if err != nil {
		return tc, nil, relay.Config{}, 0, err
	}

	rc := relay.Config{
		PSK:       psk,
		MaxWire:   1360, // IP total 1388B: safely fits under 4G/5G/5GA GTP-U MTU while carrying 1280B TUN frames unsegmented
		Policy:    sizing.Auto,
		Calibrate: true,
		FEC: relay.FECConfig{
			Enabled:        tc.FECEnabled,
			MaxGen:         tc.FECGen,
			MinRedundancy:  tc.FECMin,
			MaxRedundancy:  4, // cap repair overhead <= 25% (4/16) to avoid cellular flood blackholing; HARQ handles rare tails
			ResidualTarget: tc.FECTarget,
			HARQ:           tc.FECHARQ,
		},
		Obfs:            tc.ObfsEnabled,
		ObfsPrefix:      tc.ObfsPrefix,
		PortHopLo:       hopLo,
		PortHopHi:       hopHi,
		PortHopInterval: hopInterval,
		Reorder:         tc.Reorder,
		Paths:           tc.Paths,
		Transport:       "udp",
		NoPQ:            !tc.RequirePQ,
	}
	rc.Calib.DiscoverMTU = false
	if err := rc.Validate(); err != nil {
		return tc, nil, relay.Config{}, 0, err
	}
	return tc, psk, rc, keepalive, nil
}

// Start brings up the tsubasa tunnel and binds batched inbound packet delivery to deliverBatch.
func (e *Engine) Start(rawJSON string, deliverBatch func([]byte), onLog func(string)) error {
	// Keep Go heap strictly <= 18 MiB so total RSS (binary + Swift/ObjC + Go heap)
	// stays ~28-34 MiB, safely below iOS NEPacketTunnelProvider's 50 MiB Jetsam kill limit!
	debug.SetGCPercent(60)
	debug.SetMemoryLimit(18 << 20)

	e.Stop()
	e.logs.SetCallback(onLog)

	tc, _, rc, keepalive, err := parseTunnelConfig(rawJSON)
	if err != nil {
		return err
	}
	logger := log.New(e.logs, "tsubasa-ios ", log.Ltime|log.Lmsgprefix)
	rc.Logger = logger
	rc.Calib.Logger = logger
	logger.Printf("--- connecting %s (transport=%s obfs=%s hop=%s paths=%d mtu=%d 1rtt=%v) ---",
		tc.Server, tc.Transport, tc.ObfsPrefix, tc.PortHop, tc.Paths, tc.TunMTU, rc.NoPQ)

	addr, err := net.ResolveUDPAddr("udp", tc.Server)
	if err != nil {
		return fmt.Errorf("resolve server %q: %w", tc.Server, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	bridge := newPacketBridge(deliverBatch)

	var (
		cli      relay.Transport
		usedMode string
	)
	buildTLS := func() *tls.Config {
		if sni := strings.TrimSpace(tc.TCPSNI); sni != "" {
			return streamconn.ClientTLSConfig(sni, tc.TCPInsecure)
		}
		return nil
	}

	switch strings.ToLower(tc.Transport) {
	case "tcp":
		sc := relay.NewStreamPacketClient(bridge, relay.StreamDialer(addr.String(), buildTLS()), rc)
		if err := sc.Start(ctx); err != nil {
			cancel()
			_ = bridge.Close()
			return err
		}
		cli = sc
		usedMode = "tcp/tls"
		logger.Printf("connected via TCP/TLS -> %s (sni=%s)", addr, tc.TCPSNI)
	case "udp":
		uc := relay.NewPacketClient(bridge, []*net.UDPAddr{addr}, rc, keepalive)
		if err := uc.Start(ctx); err != nil {
			cancel()
			_ = bridge.Close()
			return err
		}
		cli = uc
		usedMode = "udp"
		logger.Printf("connected via UDP -> %s (obfs=%s hop=%s paths=%d mtu=%d)", addr, tc.ObfsPrefix, tc.PortHop, tc.Paths, tc.TunMTU)
	default: // "auto": give UDP two full 5s handshake attempts (12s) on distinct hopped ports before TCP/TLS fallback
		udpCtx, udpCancel := context.WithCancel(ctx)
		uc := relay.NewPacketClient(bridge, []*net.UDPAddr{addr}, rc, keepalive)
		done := make(chan error, 1)
		go func() { done <- uc.Start(udpCtx) }()
		select {
		case err := <-done:
			if err == nil {
				cli = uc
				usedMode = "udp"
				parentCancel := cancel
				cancel = func() { udpCancel(); parentCancel() }
				logger.Printf("auto -> UDP established (%s, obfs=%s hop=%s paths=%d mtu=%d)", addr, tc.ObfsPrefix, tc.PortHop, tc.Paths, tc.TunMTU)
			} else {
				udpCancel()
				logger.Printf("auto -> UDP failed (%v), falling back to TCP/TLS (%s)", err, addr)
				sc := relay.NewStreamPacketClient(bridge, relay.StreamDialer(addr.String(), buildTLS()), rc)
				if serr := sc.Start(ctx); serr != nil {
					cancel()
					_ = bridge.Close()
					return fmt.Errorf("udp (%v) and tcp/tls (%v) both failed", err, serr)
				}
				cli = sc
				usedMode = "tcp/tls"
				logger.Printf("auto -> TCP/TLS connected (%s, sni=%s)", addr, tc.TCPSNI)
			}
		case <-time.After(6 * time.Second):
			udpCancel()
			<-done
			uc.Wait()
			logger.Printf("auto -> UDP timed out after 6s, falling back to TCP/TLS (%s)", addr)
			sc := relay.NewStreamPacketClient(bridge, relay.StreamDialer(addr.String(), buildTLS()), rc)
			if serr := sc.Start(ctx); serr != nil {
				cancel()
				_ = bridge.Close()
				return fmt.Errorf("udp timed out and tcp/tls fallback failed: %w", serr)
			}
			cli = sc
			usedMode = "tcp/tls"
			logger.Printf("auto -> TCP/TLS connected (%s, sni=%s)", addr, tc.TCPSNI)
		}
	}

	e.mu.Lock()
	e.ctx = ctx
	e.cancel = cancel
	e.client = cli
	e.active = tc.Name
	e.transport = usedMode
	e.startedAt = time.Now()
	e.mu.Unlock()
	e.bridgePtr.Store(bridge)
	return nil
}

func (e *Engine) PushPacket(pkt []byte) {
	if b := e.bridgePtr.Load(); b != nil {
		b.Push(pkt)
	}
}

func (e *Engine) PushBatch(raw []byte) {
	if b := e.bridgePtr.Load(); b != nil {
		b.PushBatch(raw)
	}
}

func (e *Engine) Stop() {
	b := e.bridgePtr.Swap(nil)
	e.mu.Lock()
	cancel := e.cancel
	e.cancel = nil
	e.client = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if b != nil {
		_ = b.Close()
	}
	e.logs.SetCallback(nil)
}

func (e *Engine) StatusJSON() string {
	e.mu.Lock()
	cli := e.client
	active := e.active
	tp := e.transport
	started := e.startedAt
	e.mu.Unlock()

	logs, logSeq := e.logs.Snapshot()
	if cli == nil {
		out, _ := json.Marshal(map[string]any{
			"running": false,
			"version": version.Version,
			"logs":    logs,
			"log_seq": logSeq,
			"log_cap": e.logs.max,
		})
		return string(out)
	}

	snap := metrics.Snapshot(cli.Stats(), cli.Hops())
	m := map[string]any{
		"running":   true,
		"active":    active,
		"transport": tp,
		"uptime_s":  int(time.Since(started).Seconds()),
		"version":   version.Version,
		"stats":     snap,
		"logs":      logs,
		"log_seq":   logSeq,
		"log_cap":   e.logs.max,
	}
	if p, ok := cli.(interface{ Paths() []link.PathStat }); ok {
		paths := p.Paths()
		if len(paths) > 0 {
			arr := make([]map[string]any, len(paths))
			for i, ps := range paths {
				entry := map[string]any{
					"id":       ps.ID,
					"active":   ps.Active,
					"dead":     ps.Dead,
					"rtt_ms":   ps.MinRTT.Milliseconds(),
					"sent":     ps.Sent,
					"received": ps.Recv,
				}
				if ps.Known {
					entry["loss"] = ps.Loss
				}
				arr[i] = entry
			}
			m["paths"] = arr
		}
	}
	out, _ := json.Marshal(m)
	return string(out)
}

func main() {}
