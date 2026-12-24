// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Localhost-only Go tsubasa test server (310.34-yamabiko / Wire Protocol v2)
// used by Swift, Kotlin, and Rust TsubasaCore live interop tests.
// Launches:
//  1. UDP echo upstream + TCP echo, bulk download, and upload sink upstreams
//  2. Real tsubasa UDP relay.Server (QUIC obfs + FEC + HARQ + Reorder + Wire v2 Streams)
//  3. Multi-path-preserving lossy UDP proxies:
//     - lossy_port: ~14% packet drop (-drop-every, default 7)
//     - lossy14_bidir_port: ~14% bidirectional packet drop
//     - lossy30_port: ~30% bidirectional packet drop
//  4. Packet-only fallback UDP relay.Server (no_stream_port, Streams=false)
//  5. Real tsubasa TCP/TLS relay.StreamServer (ephemeral self-signed cert, 5s streamPulse)
//  6. Simulated v1-only UDP responder (v1_reject_port, Speak(1,1)) for VersionError tests
//  7. Non-PQ fallback UDP relay.Server (no_pq_port, DisablePQ=true)
//  8. QUIC mimicry UDP relay.Server (look_quic_port, Look="quic", Obfs=false)
//  9. Lossy QUIC mimicry UDP proxy (look_quic_lossy_port, ~25% drop including Initial flight)
//
// 10. Simulated v1-only QUIC mimicry responder (look_quic_v1_reject_port, Speak(1,1))
// 11. Raw TCP Chrome TLS 1.3 mimicry relay.StreamServer (look_tls_port, Look="quic")
//
// Prints JSON with listening ports on stdout, then serves until EOF on stdin or SIGTERM.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/version"
)

func selfSignedTLS(sni string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return streamconn.ServerTLSConfig(certPEM, keyPEM)
}

func startUDPEcho(ctx context.Context) (*net.UDPAddr, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], addr)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr), nil
}

// startV1RejectServer listens on UDP with QUIC obfs and a Responder that only
// speaks Wire Protocol v1 (Speak(1, 1)). Any Wire v2 client handshake init gets
// back an authenticated sid=0 VersionError response advertising PeerMin=1, PeerMax=1.
func startV1RejectServer(ctx context.Context, psk []byte) (int, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	resp := crypto.NewResponder(psk)
	resp.Speak(1, 1)
	obf := obfs.New(psk, obfs.ModeQUIC)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			inner, err := obf.Unwrap(buf[:n])
			if err != nil {
				continue
			}
			reply, _, _ := resp.Accept(inner)
			if len(reply) > 0 {
				_, _ = c.WriteToUDP(obf.Wrap(reply), addr)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

// startLookQUICV1RejectServer listens on UDP with a mimic.Server whose
// Responder only speaks Wire Protocol v1 (Speak(1, 1)). Any Wire v2 -look quic
// client receives an authenticated sid=0 VersionError inside the QUIC Handshake
// reply packet.
func startLookQUICV1RejectServer(ctx context.Context, psk []byte) (int, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	srv := mimic.NewServer([][]byte{psk}, mimic.DefaultShape)
	srv.Responder().Speak(1, 1)
	acc := mimic.NewAcceptor(srv, nil)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				acc.Sweep()
			}
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			o := acc.Offer(addr.AddrPort(), buf[:n])
			for _, d := range o.Out {
				_, _ = c.WriteToUDP(d, addr)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

type proxyFlow struct {
	back   *net.UDPConn
	client *net.UDPAddr
	upN    atomic.Uint64
	downN  atomic.Uint64
}

// startLossyProxy forwards client <-> server UDP while preserving distinct
// backend sockets per client source port (so 4-path sharded Streams keep 4
// independent 5-tuples). Drops dropNum out of every dropDen packets after the
// first 4 packets on a flow.
func startLossyProxy(ctx context.Context, target *net.UDPAddr, upDropNum, upDropDen, downDropNum, downDropDen uint64) (int, error) {
	return startLossyProxyOpts(ctx, target, upDropNum, upDropDen, downDropNum, downDropDen, 4, 0, 0)
}

// startLossyProxyOpts is startLossyProxy with configurable initial-packet skip
// and phase offsets so handshake flights can also experience deterministic loss.
func startLossyProxyOpts(ctx context.Context, target *net.UDPAddr, upDropNum, upDropDen, downDropNum, downDropDen, skipFirst, upPhase, downPhase uint64) (int, error) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	var (
		mu    sync.Mutex
		flows = make(map[string]*proxyFlow)
	)
	go func() {
		<-ctx.Done()
		_ = front.Close()
		mu.Lock()
		for _, f := range flows {
			_ = f.back.Close()
		}
		mu.Unlock()
	}()

	shouldDrop := func(seq, num, den, phase uint64) bool {
		if num == 0 || den == 0 || seq <= skipFirst {
			return false
		}
		// Spread drops evenly across the denominator cycle (Bresenham-style).
		return (((seq + phase) * num) % den) < num
	}

	getFlow := func(caddr *net.UDPAddr) (*proxyFlow, error) {
		key := caddr.String()
		mu.Lock()
		if f, ok := flows[key]; ok {
			mu.Unlock()
			return f, nil
		}
		back, derr := net.DialUDP("udp4", nil, target)
		if derr != nil {
			mu.Unlock()
			return nil, derr
		}
		cpAddr := *caddr
		f := &proxyFlow{back: back, client: &cpAddr}
		flows[key] = f
		mu.Unlock()

		go func(fl *proxyFlow) {
			buf := make([]byte, 65535)
			for {
				n, rerr := fl.back.Read(buf)
				if rerr != nil {
					return
				}
				seq := fl.downN.Add(1)
				if shouldDrop(seq, downDropNum, downDropDen, downPhase) {
					continue
				}
				_, _ = front.WriteToUDP(buf[:n], fl.client)
			}
		}(f)
		return f, nil
	}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := front.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			fl, ferr := getFlow(addr)
			if ferr != nil {
				continue
			}
			seq := fl.upN.Add(1)
			if shouldDrop(seq, upDropNum, upDropDen, upPhase) {
				continue
			}
			_, _ = fl.back.Write(buf[:n])
		}
	}()

	return front.LocalAddr().(*net.UDPAddr).Port, nil
}

func pickRoutableIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || ip4.IsUnspecified() {
				continue
			}
			return ip4.String()
		}
	}
	return ""
}

func startTCPEcho(ctx context.Context, bindIP string) (string, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

func startTCPBulk(ctx context.Context, bindIP string) (string, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				total := int(binary.BigEndian.Uint32(hdr[:]))
				if total <= 0 || total > 64<<20 {
					return
				}
				buf := make([]byte, 32768)
				sent := 0
				for sent < total {
					n := total - sent
					if n > len(buf) {
						n = len(buf)
					}
					for i := 0; i < n; i++ {
						pos := sent + i
						buf[i] = byte((pos*31 + 17) & 0xFF)
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
					sent += n
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

// startTCPSink reads all uploaded bytes until client FIN/EOF, then responds
// with 12 bytes: [byte_count:u64 BE][fnv32a:u32 BE] for full-duplex upload verification.
func startTCPSink(ctx context.Context, bindIP string) (string, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				h := fnv.New32a()
				n, err := io.Copy(h, conn)
				if err != nil {
					return
				}
				var out [12]byte
				binary.BigEndian.PutUint64(out[0:8], uint64(n))
				binary.BigEndian.PutUint32(out[8:12], h.Sum32())
				_, _ = conn.Write(out[:])
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

func main() {
	password := flag.String("password", "yamabiko-test-secret", "shared password")
	sni := flag.String("sni", "interop.test.local", "TLS SNI")
	dropEvery := flag.Int("drop-every", 7, "drop 1 out of every N downstream packets on lossy_port (0 disables)")
	bidir := flag.Bool("bidir", false, "also drop upstream packets on lossy_port at -drop-every")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK(*password)
	echoAddr, err := startUDPEcho(ctx)
	if err != nil {
		panic(err)
	}

	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer udpSock.Close()
	udpAddr := udpSock.LocalAddr().(*net.UDPAddr)

	cfg := relay.Config{
		PSK:        psk,
		MaxWire:    1360,
		Policy:     sizing.Auto,
		Obfs:       true,
		ObfsPrefix: "quic",
		FEC: relay.FECConfig{
			Enabled:        true,
			MaxGen:         8,
			MinRedundancy:  2,
			MaxRedundancy:  4,
			ResidualTarget: 0.001,
			HARQ:           true,
		},
		Reorder: true,
		Streams: true,
	}

	udpSrv := relay.NewServer(udpSock, echoAddr, cfg)
	go func() { _ = udpSrv.Run(ctx) }()

	// Packet-only server (Streams: false) for testing graceful fallback when server lacks CapStream.
	noStreamSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer noStreamSock.Close()
	noStreamCfg := cfg
	noStreamCfg.Streams = false
	noStreamSrv := relay.NewServer(noStreamSock, echoAddr, noStreamCfg)
	go func() { _ = noStreamSrv.Run(ctx) }()

	v1RejectPort, err := startV1RejectServer(ctx, psk)
	if err != nil {
		panic(err)
	}

	tcpEchoAddr := ""
	tcpBulkAddr := ""
	tcpSinkAddr := ""
	if lanIP := pickRoutableIPv4(); lanIP != "" {
		if addr, err := startTCPEcho(ctx, lanIP); err == nil {
			tcpEchoAddr = addr
		}
		if addr, err := startTCPBulk(ctx, lanIP); err == nil {
			tcpBulkAddr = addr
		}
		if addr, err := startTCPSink(ctx, lanIP); err == nil {
			tcpSinkAddr = addr
		}
	}

	var downNum, downDen, upNum, upDen uint64
	if *dropEvery > 0 {
		downNum, downDen = 1, uint64(*dropEvery)
		if *bidir {
			upNum, upDen = 1, uint64(*dropEvery)
		}
	}
	lossyPort, err := startLossyProxy(ctx, udpAddr, upNum, upDen, downNum, downDen)
	if err != nil {
		panic(err)
	}

	// 14% bidirectional loss port & 30% bidirectional loss port for Wire v2 Streams stress interop.
	lossy14BidirPort, err := startLossyProxy(ctx, udpAddr, 1, 7, 1, 7)
	if err != nil {
		panic(err)
	}
	lossy30Port, err := startLossyProxy(ctx, udpAddr, 3, 10, 3, 10)
	if err != nil {
		panic(err)
	}

	tlsConf, err := selfSignedTLS(*sni)
	if err != nil {
		panic(err)
	}
	tcpRawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	tcpAddr := tcpRawLn.Addr().(*net.TCPAddr)
	tlsLn := tls.NewListener(tcpRawLn, tlsConf)
	defer tlsLn.Close()

	streamSrv := relay.NewStreamServer(tlsLn, echoAddr, cfg)
	go func() { _ = streamSrv.Run(ctx) }()

	// Non-PQ fallback UDP server (DisablePQ: true) for graceful phase-0 fallback testing.
	noPQSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer noPQSock.Close()
	noPQCfg := cfg
	noPQCfg.DisablePQ = true
	noPQSrv := relay.NewServer(noPQSock, echoAddr, noPQCfg)
	go func() { _ = noPQSrv.Run(ctx) }()

	// Chrome 158 QUIC mimicry UDP server (Look: "quic", Obfs: false) + FEC/HARQ/Reorder/Streams.
	lookQUICSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer lookQUICSock.Close()
	lookQUICAddr := lookQUICSock.LocalAddr().(*net.UDPAddr)
	lookQUICCfg := cfg
	lookQUICCfg.Obfs = false
	lookQUICCfg.ObfsPrefix = ""
	lookQUICCfg.Look = "quic"
	lookQUICSrv := relay.NewServer(lookQUICSock, echoAddr, lookQUICCfg)
	go func() { _ = lookQUICSrv.Run(ctx) }()

	// 25% bidirectional loss proxy to look_quic_port INCLUDING Initial flight:
	// upPhase=3 drops seq=1,5,9,... (1st client Initial datagram -> forces Resend + OOO CRYPTO reassembly);
	// downPhase=2 drops seq=2,6,10,... (server Handshake reply on 1st answer -> forces FlightRepeat).
	lookQUICLossyPort, err := startLossyProxyOpts(ctx, lookQUICAddr, 1, 4, 1, 4, 0, 3, 2)
	if err != nil {
		panic(err)
	}

	// Simulated v1-only QUIC mimicry responder for authenticated sid=0 VersionError tests.
	lookQUICV1RejectPort, err := startLookQUICV1RejectServer(ctx, psk)
	if err != nil {
		panic(err)
	}

	// Raw TCP Chrome 158 TLS 1.3 mimicry StreamServer (Look: "quic", no outer tls.NewListener).
	lookTCPLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer lookTCPLn.Close()
	lookTCPAddr := lookTCPLn.Addr().(*net.TCPAddr)
	lookTLSCfg := cfg
	lookTLSCfg.Obfs = false
	lookTLSCfg.ObfsPrefix = ""
	lookTLSCfg.Look = "quic"
	lookTLSSrv := relay.NewStreamServer(lookTCPLn, echoAddr, lookTLSCfg)
	go func() { _ = lookTLSSrv.Run(ctx) }()

	info := map[string]any{
		"udp_port":                 udpAddr.Port,
		"lossy_port":               lossyPort,
		"lossy14_bidir_port":       lossy14BidirPort,
		"lossy30_port":             lossy30Port,
		"no_stream_port":           noStreamSock.LocalAddr().(*net.UDPAddr).Port,
		"v1_reject_port":           v1RejectPort,
		"tls_port":                 tcpAddr.Port,
		"no_pq_port":               noPQSock.LocalAddr().(*net.UDPAddr).Port,
		"look_quic_port":           lookQUICAddr.Port,
		"look_quic_lossy_port":     lookQUICLossyPort,
		"look_quic_v1_reject_port": lookQUICV1RejectPort,
		"look_tls_port":            lookTCPAddr.Port,
		"sni":                      *sni,
		"tcp_echo_addr":            tcpEchoAddr,
		"tcp_bulk_addr":            tcpBulkAddr,
		"tcp_sink_addr":            tcpSinkAddr,
		"protocol_version":         crypto.Version,
		"min_protocol_version":     crypto.MinVersion,
		"version":                  version.Version,
	}
	raw, _ := json.Marshal(info)
	fmt.Println(string(raw))

	// Wait until parent test closes stdin.
	_, _ = io.Copy(io.Discard, os.Stdin)
	cancel()
}
