// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-middle is a chained relay node: it terminates a downstream
// tsubasa session (from a client or another middle) and, per session, originates
// an upstream tsubasa session to the next hop, splicing application payloads
// between them. Each segment keeps its own size-window shaping, FEC and
// congestion control, so a multi-hop chain (e.g. front relay -> exchange entry -> exit) is fully
// self-controlled end to end, and every segment is unreliable so the nesting
// cannot meltdown the way nested reliable tunnels do.
//
// Run one on each intermediate node, pointing -next at the next hop's
// tsubasa-server (or tsubasa-middle); run a plain tsubasa-server on the final
// landing node and a tsubasa-client at the origin. Each middle reports its
// upstream-segment quality downstream, so the client's scorecard shows a per-hop
// picture of the whole chain.
//
//	TSUBASA_PASSWORD=… tsubasa-middle -listen :15300 -next landing.example:15300
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	cfgPath := flag.String("config", "", "load settings from a TOML/INI file (keys = flag names; CLI flags override)")
	listen := flag.String("listen", ":15300", "downstream UDP address to listen on (faces the client side)")
	next := flag.String("next", "", "next-hop tsubasa-server/middle address (host:port, required)")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' lets calibration set it")
	calibrate := flag.Bool("calibrate", true, "self-calibrate the upstream segment: probe and track the next hop's drop window")
	pmtu := flag.Bool("pmtu", true, "during upstream calibration, also discover the path MTU to the next hop")
	fecOn := flag.Bool("fec", false, "forward error correction on both segments: recover loss without retransmits")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 1, "FEC baseline repairs per generation. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace egress with the Copa congestion controller on both segments (see docs/how-it-works.md for what it costs in rate)")
	ccCompete := flag.Bool("cc-compete", false, "CC: compete with buffer-filling cross-traffic on both segments (needs -cc)")
	obfsOn := flag.Bool("obfs", false, "wrap both segments' wire in PSK-keyed obfuscation")
	obfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node's egress: none|tls (peers decode either, so it need NOT match)")
	paths := flag.Int("paths", 1, "towards the next hop: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")
	reorder := flag.Bool("reorder", true, "resequence received DATA on both segments so path reordering does not false-trigger retransmits in an inner TCP tunnel")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire (avoid IP fragmentation)")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	idle := flag.Duration("idle", 2*time.Minute, "drop downstream sessions idle longer than this")
	workers := flag.Int("workers", 1, "parallel downstream receive workers via SO_REUSEPORT for multi-core (Linux; 1 = single)")
	status := flag.Duration("status", 2*time.Second, "how often to emit this node's segment status downstream")
	password := flag.String("password", "", "downstream PSK password (prefer TSUBASA_PASSWORD env)")
	upPassword := flag.String("up-password", "", "upstream PSK password toward -next (prefer TSUBASA_UP_PASSWORD env; defaults to downstream password)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-middle")
		return
	}

	if *cfgPath != "" {
		d, err := conf.ParseFile(*cfgPath)
		if err != nil {
			log.Fatalf("tsubasa-middle: %v", err)
		}
		if err := conf.ApplyToFlags(flag.CommandLine, d, func(f string, a ...any) { log.Printf("tsubasa-middle: config: "+f, a...) }); err != nil {
			log.Fatalf("tsubasa-middle: %v", err)
		}
	}

	if *next == "" {
		log.Fatal("tsubasa-middle: -next is required")
	}
	downPw, err := relay.Password(*password)
	if err != nil {
		log.Fatalf("tsubasa-middle: %v", err)
	}
	upPw := relay.UpstreamPassword(*upPassword, downPw)
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-middle: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-middle: %v", err)
	}

	nextAddr, err := net.ResolveUDPAddr("udp", *next)
	if err != nil {
		log.Fatalf("tsubasa-middle: resolve next: %v", err)
	}
	fec := relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq}
	// Downstream-facing: we are the responder; the downstream peer calibrates and
	// pushes us its window via SHAPECFG, so we do not calibrate this side.
	downCfg := relay.Config{
		PSK: crypto.DerivePSK(downPw),
		Win: win, MaxWire: *mtu, Policy: pol,
		Idle: *idle, FEC: fec, CC: *ccOn, CCCompete: *ccCompete, Workers: *workers, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix,
		Reorder: *reorder,
	}
	// Upstream-facing: we are the initiator toward the next hop, so we calibrate
	// this segment ourselves (just like a client does).
	upCfg := relay.Config{
		PSK: crypto.DerivePSK(upPw), Win: win, MaxWire: *mtu, Policy: pol,
		Calibrate: *calibrate, FEC: fec, CC: *ccOn, CCCompete: *ccCompete, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix,
		Reorder: *reorder, Paths: *paths,
	}
	upCfg.Calib.DiscoverMTU = *pmtu
	if *verbose {
		downCfg.Logger = log.New(os.Stderr, "tsubasa-middle ", log.LstdFlags|log.Lmsgprefix)
		upCfg.Logger = downCfg.Logger
		upCfg.Calib.Logger = downCfg.Logger
	}
	if err := downCfg.Validate(); err != nil {
		log.Fatalf("tsubasa-middle: downstream config: %v", err)
	}
	if err := upCfg.Validate(); err != nil {
		log.Fatalf("tsubasa-middle: upstream config: %v", err)
	}
	conn, err := relay.ListenUDP(*listen, *workers > 1)
	if err != nil {
		log.Fatalf("tsubasa-middle: listen: %v", err)
	}
	defer conn.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	m := relay.NewMiddle(conn, nextAddr, downCfg, upCfg)
	m.SetStatusInterval(*status)
	log.Printf("tsubasa-middle: %s <- downstream | upstream -> %s | window IPtot %s (wire [%d,%d]) | fec=%v | cc=%v | mtu %d",
		conn.LocalAddr(), nextAddr, *window, win.Lo, win.Hi, *fecOn, *ccOn, *mtu)
	if err := m.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("tsubasa-middle: %v", err)
	}
}
