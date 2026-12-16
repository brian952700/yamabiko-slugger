// Localhost-only Go tsubasa-stealth test server used by Swift TsubasaCore live interop tests.
// Launches:
//   1. UDP echo upstream
//   2. Real tsubasa-stealth UDP relay.Server (QUIC obfs + FEC + HARQ + Reorder)
//   3. Lossy UDP proxy (drops dropPct% of server->client datagrams to test Swift FEC recovery)
//   4. Real tsubasa-stealth TCP/TLS relay.StreamServer (ephemeral self-signed cert)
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
		buf := make([]byte, 4096)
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

// startLossyProxy forwards client <-> server UDP, dropping every Nth server->client
// packet after the first 2 packets (so the 1-RTT handshake always succeeds while
// data packets experience deterministic erasure that FEC + HARQ must recover).
func startLossyProxy(ctx context.Context, target *net.UDPAddr, dropEvery int) (int, error) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	back, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		_ = front.Close()
		return 0, err
	}
	go func() {
		<-ctx.Done()
		_ = front.Close()
		_ = back.Close()
	}()

	var clientAddr atomic.Pointer[net.UDPAddr]

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientAddr.Store(addr)
			_, _ = back.Write(buf[:n])
		}
	}()

	go func() {
		buf := make([]byte, 4096)
		count := 0
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			caddr := clientAddr.Load()
			if caddr == nil {
				continue
			}
			count++
			// Pass first 2 packets (handshake) untouched; then drop 1 out of every dropEvery datagrams (~14%)!
			if dropEvery > 0 && count > 2 && count%dropEvery == 0 {
				continue
			}
			_, _ = front.WriteToUDP(buf[:n], caddr)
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
				if total <= 0 || total > 32<<20 {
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
	dropEvery := flag.Int("drop-every", 7, "drop every Nth downstream packet on lossy proxy")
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

	lossyPort, err := startLossyProxy(ctx, udpAddr, *dropEvery)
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

	// Also grab a dead UDP port (closed immediately) so auto-fallback test has a blackholed UDP target
	// bound to the SAME port as TCP! Wait: TCP and UDP have independent port spaces, so just listen
	// on TCP without UDP on `tcpAddr.Port` -> UDP to `tcpAddr.Port` times out / fails -> auto falls back to TCP/TLS!
	info := map[string]any{
		"udp_port":      udpAddr.Port,
		"lossy_port":    lossyPort,
		"tls_port":      tcpAddr.Port,
		"sni":           *sni,
		"tcp_echo_addr": tcpEchoAddr,
		"tcp_bulk_addr": tcpBulkAddr,
	}
	raw, _ := json.Marshal(info)
	fmt.Println(string(raw))

	// Wait until parent test closes stdin.
	_, _ = io.Copy(io.Discard, os.Stdin)
	cancel()
}
