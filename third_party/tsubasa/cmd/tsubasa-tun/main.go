// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-tun runs tsubasa in VPN mode: it opens a TUN interface and
// carries the whole IP flow (TCP, UDP, ICMP) over the tsubasa wire, so you don't
// need to stack WireGuard on top. Because tsubasa stays unreliable (FEC, never
// retransmit), the inner TCP does its own end-to-end retransmit -- TCP over a
// FEC-improved lossy link, no TCP-over-TCP meltdown.
//
// Linux (root/CAP_NET_ADMIN) and Windows (Administrator + Wintun) are supported.
// The default server is point-to-point; -multi enables inner-IP demultiplexing
// for multiple clients.
//
//	# landing (server):
//	TSUBASA_PASSWORD=… tsubasa-tun -mode server -listen :15300 -tun-addr 10.9.0.1/24
//	# origin (client):
//	TSUBASA_PASSWORD=… tsubasa-tun -mode client -server far:15300 -tun-addr 10.9.0.2/24
//	# then e.g.  ping 10.9.0.1   (from the client)
//
// On Linux, -gateway enables forwarding and NAT for the tunnel subnet; client
// -route flags install selected routes through the TUN. Both are reverted on
// clean exit.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/tun"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	cfgPath := flag.String("config", "", "load settings from a TOML/INI file (keys = flag names; CLI flags override)")
	mode := flag.String("mode", "", "client | server (required)")
	listen := flag.String("listen", ":15300", "server: UDP address to listen on")
	server := flag.String("server", "", "client: tsubasa-tun server address(es), comma-separated for failover")
	ifname := flag.String("tun", "tsub0", "TUN interface name")
	tunAddr := flag.String("tun-addr", "", "TUN interface address in CIDR, e.g. 10.9.0.2/24 (required)")
	tunMTU := flag.Int("tun-mtu", 1380, "TUN interface MTU (keep below the wire MTU minus tsubasa overhead)")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' discovers it")
	calibrate := flag.Bool("calibrate", true, "client: self-calibrate the drop window + path MTU")
	pmtu := flag.Bool("pmtu", true, "client: discover the path MTU during calibration")
	fecOn := flag.Bool("fec", false, "forward error correction (set on both ends)")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 1, "FEC baseline repairs per generation. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace egress with the Copa controller, on the queueing delay towards the peer (see docs/how-it-works.md; set on both ends)")
	autotune := flag.Duration("autotune", 0, "client: auto-tune CC/FEC params by scorecard, re-tuning this often (0=off; needs -cc and/or -fec)")
	report := flag.Duration("report", 0, "client: emit a path scorecard every interval (0 disables)")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "wrap the wire in PSK-keyed obfuscation (set on both ends)")
	obfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node's egress: none|tls|quic|dtls (the peer decodes any, so it need NOT match)")
	portHop := flag.String("port-hop", "", "client (UDP): optional destination port-hopping range LO-HI (e.g. 15000-15999)")
	portHopInterval := flag.Duration("port-hop-interval", 120*time.Second, "client (UDP): average interval between port hops")
	paths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")
	reorder := flag.Bool("reorder", true, "client: resequence the received inner stream so path reordering doesn't make the inner TCP false-retransmit (receiver-local; in-order traffic is unaffected)")
	reorderHold := flag.Duration("reorder-hold", 0, "how long the receiver holds the datagrams behind a missing one before giving the gap up (0 = the default, 40ms)")
	transport := flag.String("transport", "udp", "wire transport: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux, root). auto (client) starts on UDP and switches to faketcp when UDP looks scrubbed — the server should then be listening faketcp too. faketcp is incompatible with -tcp-listen.")
	keepalive := flag.Duration("keepalive", 15*time.Second, "client: keepalive interval (0 disables)")
	metricsAddr := flag.String("metrics", "", "client: serve metrics at this address (JSON at /, Prometheus at /metrics)")
	idle := flag.Duration("idle", 2*time.Minute, "server: drop sessions idle longer than this")
	tailRepair := flag.Bool("tail-repair", true, "server, with -streams: protect the ends of what streams send with a few repair packets, so that loss there is rebuilt on arrival instead of sent again a round trip later")
	streams := flag.Bool("streams", false, "server: take TCP connections from clients as reliable streams and open them here, resolving names here too (yamabiko's SOCKS mode uses them when this is on); off, TCP is carried inside the tunnel")
	gateway := flag.Bool("gateway", false, "server: act as an internet gateway (enable ip_forward + NAT the tunnel subnet; auto-reverted on exit)")
	multi := flag.Bool("multi", false, "server: serve many clients over one TUN, demuxed by inner address (each client needs a distinct tun-addr)")
	peersPath := flag.String("peers", "", "server: file giving each client a password of its own and the inner addresses it may use (one [name] section each: password, ips); implies -multi. Without it every client shares the one password, and any of them can take over another's inner address. With it, the shared password may be left out, and then only the listed clients are served")
	tcpListen := flag.String("tcp-listen", "", "server: also accept the TCP/TLS stream transport here (e.g. :443) — the UDP-blocked fallback, sharing one TUN (implies multi)")
	tcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP)")
	tcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")
	tcpMasquerade := flag.String("tcp-masquerade", "", "server: reverse-proxy non-tsubasa TCP/TLS probes to this URL (e.g. https://news.ycombinator.com/)")
	routes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; '0.0.0.0/0' = full tunnel, pins the server IPs via the old gateway first)")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Usage = usageByMode(flag.CommandLine)
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-tun")
		return
	}

	if *cfgPath != "" {
		d, err := conf.ParseFile(*cfgPath)
		if err != nil {
			log.Fatalf("tsubasa-tun: %v", err)
		}
		if err := conf.ApplyToFlags(flag.CommandLine, d, func(f string, a ...any) { log.Printf("tsubasa-tun: config: "+f, a...) }); err != nil {
			log.Fatalf("tsubasa-tun: %v", err)
		}
	}

	if err := validateTransportFlags(*mode, *transport, *tcpListen); err != nil {
		log.Fatal("tsubasa-tun: " + err.Error())
	}
	for _, w := range wrongModeFlags(flag.CommandLine, *mode) {
		log.Printf("tsubasa-tun: %s", w)
	}
	if err := validateTCPFlags(*tcpListen, *tcpCert, *tcpKey); err != nil {
		log.Fatal("tsubasa-tun: " + err.Error())
	}
	if *tunAddr == "" {
		log.Fatal("tsubasa-tun: -tun-addr is required (e.g. 10.9.0.1/24)")
	}
	var peers []relay.Peer
	if *peersPath != "" {
		if *mode != "server" {
			log.Fatal("tsubasa-tun: -peers is for -mode server")
		}
		loaded, perr := loadPeers(*peersPath)
		if perr != nil {
			log.Fatalf("tsubasa-tun: %v", perr)
		}
		peers, *multi = loaded, true
	}
	pw, err := relay.Password(*password)
	if err != nil && len(peers) == 0 { // a server with peers may do without the shared password
		log.Fatalf("tsubasa-tun: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}

	hopLo, hopHi, err := relay.ParsePortRange(*portHop)
	if err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}
	var psk []byte
	if pw != "" {
		psk = crypto.DerivePSK(pw)
	}
	cfg := relay.Config{
		PSK: psk, Peers: peers, Win: win, MaxWire: *mtu, Policy: pol,
		FEC: relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq},
		CC:  *ccOn, Measure: *report > 0 || *ccOn || *autotune > 0, Report: *report,
		Autotune: *autotune, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix,
		PortHopLo: hopLo, PortHopHi: hopHi, PortHopInterval: *portHopInterval,
		TCPMasquerade: *tcpMasquerade,
		Reorder: *reorder, ReorderHold: *reorderHold, Transport: *transport, Idle: *idle,
	}
	if *mode != "server" {
		cfg.Paths = *paths
	} else {
		cfg.Streams = *streams
		cfg.NoTailRepair = !*tailRepair
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-tun ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}

	dev, err := tun.Open(*ifname)
	if err != nil {
		log.Fatalf("tsubasa-tun: open TUN (needs root on Linux and FreeBSD, Administrator on Windows): %v", err)
	}
	defer dev.Close()
	if err := netcfg.SetupTun(dev.Name(), *tunAddr, *tunMTU); err != nil {
		log.Fatalf("tsubasa-tun: configure %s: %v", dev.Name(), err)
	}
	log.Printf("tsubasa-tun: %s up, addr %s mtu %d", dev.Name(), *tunAddr, *tunMTU)
	_, ipnet, err := net.ParseCIDR(*tunAddr)
	if err != nil {
		log.Fatalf("tsubasa-tun: -tun-addr %q: %v", *tunAddr, err)
	}
	tunSubnet := ipnet.String()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *mode == "server" {
		if w := relay.ObfsWarning(*obfsOn, *listen); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		err := runTunServer(ctx, dev, cfg, tunServerOptions{
			listen: *listen, transport: *transport, idle: *idle, gateway: *gateway,
			tunSubnet: tunSubnet, multi: *multi, tcpListen: *tcpListen,
			tcpCert: *tcpCert, tcpKey: *tcpKey,
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Fatalf("tsubasa-tun: %v", err)
		}
		return
	}

	// client
	if *server == "" {
		log.Fatal("tsubasa-tun: -server is required in client mode")
	}
	cfg.Calibrate = *calibrate
	cfg.Calib.DiscoverMTU = *pmtu
	if *report > 0 {
		cfg.OnReport = func(s string) { fmt.Print(s) }
	}
	var servers []*net.UDPAddr
	for _, s := range strings.Split(*server, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		a, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			log.Fatalf("tsubasa-tun: resolve server %q: %v", s, err)
		}
		if w := relay.ObfsWarning(*obfsOn, s); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		servers = append(servers, a)
	}
	conn := relay.NewTunClient(dev, servers, cfg, *keepalive)
	log.Printf("tsubasa-tun client: %s <-> %v", dev.Name(), servers)
	if err := conn.Start(ctx); err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}
	if *metricsAddr != "" {
		stop, err := metrics.Serve(*metricsAddr, conn.Stats, conn.Hops)
		if err != nil {
			log.Fatalf("tsubasa-tun: metrics: %v", err)
		}
		defer stop()
		log.Printf("tsubasa-tun: metrics at http://%s/ (Prometheus at /metrics)", *metricsAddr)
	}
	if *routes != "" {
		var cidrs []string
		for _, c := range strings.Split(*routes, ",") {
			if c = strings.TrimSpace(c); c != "" {
				cidrs = append(cidrs, c)
			}
		}
		revert, err := netcfg.SetupRoutes(cidrs, dev.Name(), servers)
		if err != nil {
			log.Fatalf("tsubasa-tun: route setup: %v", err)
		}
		defer revert()
		log.Printf("tsubasa-tun: routing %v through %s", cidrs, dev.Name())
	}
	<-ctx.Done()
}

type tunServerOptions struct {
	listen, transport, tunSubnet string
	idle                         time.Duration
	gateway, multi               bool
	tcpListen, tcpCert, tcpKey   string
}

func runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {
	cfg.Idle = opts.idle
	if opts.gateway {
		revert, err := netcfg.SetupGateway(opts.tunSubnet)
		if err != nil {
			return fmt.Errorf("gateway setup: %w", err)
		}
		defer revert() // runs before main reports any later listener/runtime error
	}
	if opts.tcpListen != "" {
		udpConn, err := relay.ListenUDP(opts.listen, false)
		if err != nil {
			return fmt.Errorf("UDP listen: %w", err)
		}
		defer udpConn.Close()
		var tcpLn net.Listener
		if opts.tcpCert != "" {
			tlsConf, tlsErr := streamconn.ServerTLSConfigFiles(opts.tcpCert, opts.tcpKey)
			if tlsErr != nil {
				return fmt.Errorf("TCP TLS: %w", tlsErr)
			}
			tcpLn, err = tls.Listen("tcp", opts.tcpListen, tlsConf)
		} else {
			tcpLn, err = net.Listen("tcp", opts.tcpListen)
		}
		if err != nil {
			return fmt.Errorf("TCP listen: %w", err)
		}
		defer tcpLn.Close()
		log.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v masquerade=%q) | %s -> kernel | gateway=%v",
			udpConn.LocalAddr(), opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, dev.Name(), opts.gateway)
		return relay.RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg)
	}
	if opts.transport == "auto" {
		udpConn, err := relay.ListenUDP(opts.listen, false)
		if err != nil {
			return fmt.Errorf("UDP listen: %w", err)
		}
		defer udpConn.Close()
		ftConn, err := relay.ListenFakeTCP(opts.listen)
		if err != nil {
			return fmt.Errorf("fake-TCP listen: %w", err)
		}
		defer ftConn.Close()
		log.Printf("tsubasa-tun dual UDP+faketcp server: %s | %s -> kernel | gateway=%v", opts.listen, dev.Name(), opts.gateway)
		return relay.RunDualUDPFakeTCPServer(ctx, udpConn, ftConn, dev, cfg)
	}
	conn, err := relay.ListenWire(opts.listen, opts.transport, false)
	if err != nil {
		return fmt.Errorf("listen (%s): %w", opts.transport, err)
	}
	defer conn.Close()
	srv := relay.NewTunServer(conn, dev, cfg)
	if opts.multi {
		srv = relay.NewMultiTunServer(conn, dev, cfg)
	}
	log.Printf("tsubasa-tun server [%s]: %s <- wire | %s -> kernel | gateway=%v multi=%v", opts.transport, conn.LocalAddr(), dev.Name(), opts.gateway, opts.multi)
	return srv.Run(ctx)
}

func validateTransportFlags(mode, transport, tcpListen string) error {
	if mode != "client" && mode != "server" {
		return fmt.Errorf("-mode must be client or server")
	}
	switch transport {
	case "udp", "faketcp", "auto":
	default:
		return fmt.Errorf("invalid -transport %q (want udp, faketcp, or auto)", transport)
	}
	if mode == "server" && tcpListen != "" && transport != "udp" {
		return fmt.Errorf("-transport %s cannot be combined with -tcp-listen (use -transport udp for UDP+TCP stream, or -transport auto for UDP+fake-TCP)", transport)
	}
	return nil
}

func validateTCPFlags(tcpListen, cert, key string) error {
	if (cert == "") != (key == "") {
		return fmt.Errorf("-tcp-cert and -tcp-key must be provided together")
	}
	if cert != "" && tcpListen == "" {
		return fmt.Errorf("-tcp-cert/-tcp-key require -tcp-listen")
	}
	return nil
}
