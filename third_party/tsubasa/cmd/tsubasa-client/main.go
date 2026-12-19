// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-client accepts plain UDP on a local port and tunnels it to a
// tsubasa-server, reshaping every datagram to dodge the path's drop window. By
// default it self-calibrates: it probes the path, discovers the window, and
// tells the server to shape the return path too. Point your real client
// (WireGuard peer endpoint, QUIC application, game) at the listen address.
//
//	TSUBASA_PASSWORD=… tsubasa-client -listen 127.0.0.1:15301 -server vps.example:15300
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/lossdiag"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:15301", "local UDP address to accept application traffic on")
	server := flag.String("server", "", "tsubasa-server address(es) (host:port, comma-separated for multi-route failover; required)")
	failover := flag.Duration("failover", 5*time.Second, "with multiple -server addresses, fail over after this much inbound silence while active")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' discovers it, 'none' disables")
	calibrate := flag.Bool("calibrate", true, "self-calibrate: probe the path and discover/track the drop window")
	pmtu := flag.Bool("pmtu", true, "during calibration, also discover the path MTU (largest non-fragmenting wire size)")
	fecOn := flag.Bool("fec", false, "forward error correction: recover loss without retransmits (set on both ends)")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 0, "FEC: the least repairs per generation asked of the peer. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive. 0: one, and once the path has lost nothing of some thousands of packets (3 over -fec-target) a repair only where it costs little, until a packet goes missing again: a full stream keeps one to a wider generation, a thin one sends none; 1 or more: never fewer")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off)")
	report := flag.Duration("report", 0, "emit a path scorecard every interval (e.g. 1h; 0 disables)")
	diagOn := flag.Bool("diag", false, "diagnose where loss survives: channel burst lengths, FEC generation shortfall, and whether residual losses were whole or split datagrams")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace egress with the Copa congestion controller, on the queueing delay towards the peer (see docs/how-it-works.md; set on both ends)")
	ccCompete := flag.Bool("cc-compete", false, "CC: compete with buffer-filling cross-traffic instead of yielding (needs -cc)")
	autotune := flag.Duration("autotune", 0, "auto-tune CC/FEC params by scorecard, re-tuning this often (e.g. 30m; 0=off; needs -cc and/or -fec)")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire (avoid IP fragmentation)")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "wrap the wire in PSK-keyed obfuscation (hide the header fingerprint; set on both ends)")
	look := flag.String("look", "", "how the wire looks to someone watching it (set on both ends): empty, as -obfs says; quic, a session opens as a browser's QUIC handshake and every packet after is a QUIC short-header packet, in the obfuscation's place. UDP transport only; the handshake's datagrams are 1250 bytes, so the path must carry those")
	lookName := flag.String("look-name", "", "with -look quic: the server name the handshake asks for, the name of the site the server's -look-site is")
	obfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix: none|tls (tls begins each datagram like a TLS record; the peer decodes either, so it need NOT match; with -autotune the client adapts it per path)")
	transport := flag.String("transport", "udp", "wire transport: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux as root, or Windows as administrator with WinDivert.dll and WinDivert64.sys beside the executable); auto starts on UDP and switches to faketcp when UDP looks scrubbed.")
	paths := flag.Int("paths", 1, "sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")
	reorder := flag.Bool("reorder", true, "resequence received DATA so path reordering does not false-trigger retransmits in an inner TCP tunnel")
	keepalive := flag.Duration("keepalive", 15*time.Second, "keepalive interval (0 to disable)")
	hop := flag.Duration("hop", 0, "after about this long (give or take a third) a session that has carried something is left for a new one, from fresh source ports and with a handshake of its own; the new one serves before the old is let go, and streams go on across it. A session is then a flow of minutes to one port, not of days (0: never)")
	metricsAddr := flag.String("metrics", "", "serve metrics at this address (e.g. 127.0.0.1:9300; JSON at /, Prometheus at /metrics)")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-client")
		return
	}

	if *server == "" {
		log.Fatal("tsubasa-client: -server is required")
	}
	pw, err := relay.Password(*password)
	if err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}

	listenAddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatalf("tsubasa-client: resolve listen: %v", err)
	}
	var servers []*net.UDPAddr
	for _, s := range strings.Split(*server, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			log.Fatalf("tsubasa-client: resolve server %q: %v", s, err)
		}
		if w := relay.ObfsWarning(*obfsOn || *look != "", s); w != "" {
			log.Printf("tsubasa-client: %s", w)
		}
		if w := relay.FakeTCPWarning(*transport, *obfsOn, *obfsPrefix, *look, s); w != "" {
			log.Printf("tsubasa-client: %s", w)
		}
		servers = append(servers, a)
	}
	if len(servers) == 0 {
		log.Fatal("tsubasa-client: -server is required")
	}

	cfg := relay.Config{
		PSK:        crypto.DerivePSK(pw),
		Win:        win,
		MaxWire:    *mtu,
		Policy:     pol,
		Calibrate:  *calibrate,
		FEC:        relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq},
		CC:         *ccOn,
		CCCompete:  *ccCompete,
		Measure:    *report > 0 || *ccOn || *autotune > 0,
		Report:     *report,
		Failover:   *failover,
		Autotune:   *autotune,
		Obfs:       *obfsOn,
		ObfsPrefix: *obfsPrefix,
		Look:       *look,
		LookName:   *lookName,
		Transport:  *transport,
		Reorder:    *reorder,
		Paths:      *paths,
		Hop:        *hop,
	}
	cfg.Calib.DiscoverMTU = *pmtu
	var diag *lossdiag.Recorder
	if *diagOn {
		diag = lossdiag.New()
		cfg.Diag = diag
	}
	if *report > 0 {
		cfg.OnReport = func(s string) {
			fmt.Print(s)
			if diag != nil {
				fmt.Print(diag.Snapshot().Render())
			}
		}
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-client ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	if !*calibrate && win.Hi <= 0 {
		log.Print("tsubasa-client: warning: calibration off and no -window set -> no size shaping")
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	// The application's datagrams queue here whenever the client falls behind for a
	// moment, so it gets the wire sockets' buffer, not the OS default.
	conn, err := relay.ListenUDP(listenAddr.String(), false)
	if err != nil {
		log.Fatalf("tsubasa-client: listen: %v", err)
	}
	defer conn.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("tsubasa-client: %s -> %v | window %s (wire [%d,%d]) | calibrate=%v | fec=%v | mtu %d | policy %s",
		conn.LocalAddr(), servers, *window, win.Lo, win.Hi, *calibrate, *fecOn, *mtu, pol)
	client := relay.NewMultiClient(conn, servers, cfg, *keepalive)
	if err := client.Start(ctx); err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	if *metricsAddr != "" {
		stop, err := metrics.Serve(*metricsAddr, client.Stats, client.Hops)
		if err != nil {
			log.Fatalf("tsubasa-client: metrics: %v", err)
		}
		defer stop()
		log.Printf("tsubasa-client: metrics at http://%s/ (Prometheus at /metrics)", *metricsAddr)
	}
	<-ctx.Done()
	if diag != nil {
		diag.Flush() // retire the in-flight windows so the tail of the run counts
		fmt.Print(diag.Snapshot().Render())
	}
}
