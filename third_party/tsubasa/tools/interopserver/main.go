// Localhost-only Go tsubasa test server (v1.3.0-yamabiko / rc.3 Stripe-Streams)
// used by Swift, Kotlin, and Rust TsubasaCore live interop tests.
// Launches:
//   1. UDP echo upstream + TCP echo & bulk download upstreams
//   2. Real tsubasa UDP relay.Server (QUIC obfs + FEC + HARQ + Reorder + rc.3 Stripe-Streams)
//   3. Multi-path-preserving lossy UDP proxies:
//      - lossy_port: ~14% packet drop (-drop-every, default 7)
//      - lossy30_port: ~30% bidirectional packet drop
//   4. Packet-only fallback UDP relay.Server (no_stream_port, Streams=false)
//   5. Real tsubasa TCP/TLS relay.StreamServer (ephemeral self-signed cert)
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
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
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

	shouldDrop := func(seq, num, den uint64) bool {
		if num == 0 || den == 0 || seq <= 4 {
			return false
		}
		// Spread drops evenly across the denominator cycle (Bresenham-style).
		return ((seq * num) % den) < num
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
				if shouldDrop(seq, downDropNum, downDropDen) {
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
			if shouldDrop(seq, upDropNum, upDropDen) {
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

	tcpEchoAddr := ""
	tcpBulkAddr := ""
	if lanIP := pickRoutableIPv4(); lanIP != "" {
		if addr, err := startTCPEcho(ctx, lanIP); err == nil {
			tcpEchoAddr = addr
		}
		if addr, err := startTCPBulk(ctx, lanIP); err == nil {
			tcpBulkAddr = addr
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

	// 14% bidirectional loss port & 30% bidirectional loss port for rc.3 Stripe-Streams stress interop.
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

	info := map[string]any{
		"udp_port":           udpAddr.Port,
		"lossy_port":         lossyPort,
		"lossy14_bidir_port": lossy14BidirPort,
		"lossy30_port":       lossy30Port,
		"no_stream_port":     noStreamSock.LocalAddr().(*net.UDPAddr).Port,
		"tls_port":           tcpAddr.Port,
		"sni":                *sni,
		"tcp_echo_addr":      tcpEchoAddr,
		"tcp_bulk_addr":      tcpBulkAddr,
	}
	raw, _ := json.Marshal(info)
	fmt.Println(string(raw))

	// Wait until parent test closes stdin.
	_, _ = io.Copy(io.Discard, os.Stdin)
	cancel()
}
