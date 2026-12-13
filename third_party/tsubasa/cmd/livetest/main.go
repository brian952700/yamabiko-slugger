// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command livetest is a throwaway transport benchmark over a real network path.
// The server runs a tsubasa proxy (UDP + optional TCP stream) on a scratch port,
// forwarding to a local UDP echo; the client measures handshake RTT for both
// transports and a UDP data round-trip (RTT / loss / throughput). It touches
// nothing else — pick a high scratch port and kill it when done.
//
//	server:  livetest -mode server -listen :25500 -tcp :25501
//	client:  livetest -mode client -server HOST -n 300 -size 1200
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

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func main() {
	mode := flag.String("mode", "", "server | client")
	listen := flag.String("listen", ":25500", "server: UDP listen address")
	tcp := flag.String("tcp", ":25501", "server: TCP stream listen address (empty = off)")
	server := flag.String("server", "", "client: server host (no port)")
	udpPort := flag.String("udp-port", "25500", "client: server UDP port")
	tcpPort := flag.String("tcp-port", "25501", "client: server TCP port")
	psk := flag.String("psk", "livetest psk — not for production use, scratch only", "shared PSK")
	obfsOn := flag.Bool("obfs", true, "outer obfuscation (both ends)")
	n := flag.Int("n", 300, "client: datagrams for the UDP data test")
	size := flag.Int("size", 1200, "client: datagram size (bytes)")
	flag.Parse()

	cfg := relay.Config{
		PSK: crypto.DerivePSK(*psk), Win: sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452, Policy: sizing.Auto, Obfs: *obfsOn, ObfsPrefix: "tls",
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch *mode {
	case "server":
		runServer(ctx, cfg, *listen, *tcp)
	case "client":
		if *server == "" {
			log.Fatal("livetest: -server required")
		}
		runClient(ctx, cfg, *server, *udpPort, *tcpPort, *n, *size)
	default:
		log.Fatal("livetest: -mode server|client required")
	}
}

func runServer(ctx context.Context, cfg relay.Config, udpAddr, tcpAddr string) {
	echo := startEcho()
	log.Printf("livetest: local UDP echo at %s", echo)

	uc, err := net.ListenUDP("udp", mustUDP(udpAddr))
	if err != nil {
		log.Fatalf("livetest: udp listen: %v", err)
	}
	go func() { _ = relay.NewServer(uc, echo, cfg).Run(ctx) }()
	log.Printf("livetest: UDP server on %s -> echo", uc.LocalAddr())

	if tcpAddr != "" {
		ln, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			log.Fatalf("livetest: tcp listen: %v", err)
		}
		go func() { _ = relay.NewStreamServer(ln, echo, cfg).Run(ctx) }()
		log.Printf("livetest: TCP stream server on %s -> echo", ln.Addr())
	}
	<-ctx.Done()
}

func runClient(ctx context.Context, cfg relay.Config, host, udpPort, tcpPort string, n, size int) {
	// 1) Handshake RTT for both transports (validates the path + auth).
	if rtt, err := relay.Probe(ctx, net.JoinHostPort(host, udpPort), cfg, "udp", nil); err != nil {
		log.Printf("UDP handshake: FAILED: %v", err)
	} else {
		log.Printf("UDP handshake RTT: %v", rtt.Round(time.Microsecond))
	}
	if tcpPort != "" {
		if rtt, err := relay.Probe(ctx, net.JoinHostPort(host, tcpPort), cfg, "tcp", nil); err != nil {
			log.Printf("TCP handshake: FAILED: %v", err)
		} else {
			log.Printf("TCP handshake RTT: %v", rtt.Round(time.Microsecond))
		}
	}

	// 2) UDP data round-trip: tunnel n datagrams through a proxy client and echo.
	local, err := net.ListenUDP("udp", mustUDP("127.0.0.1:0"))
	if err != nil {
		log.Fatalf("livetest: local: %v", err)
	}
	cli := relay.NewClient(local, mustUDP(net.JoinHostPort(host, udpPort)), cfg, 15*time.Second)
	if err := cli.Start(ctx); err != nil {
		log.Fatalf("livetest: client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		log.Fatalf("livetest: app dial: %v", err)
	}
	defer app.Close()

	msg := make([]byte, size)
	buf := make([]byte, 65535)
	var recv int
	var sumRTT time.Duration
	t0 := time.Now()
	for i := 0; i < n; i++ {
		for j := range msg {
			msg[j] = byte(i + j)
		}
		s := time.Now()
		if _, err := app.Write(msg); err != nil {
			continue
		}
		_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := app.Read(buf); err == nil {
			recv++
			sumRTT += time.Since(s)
		}
		time.Sleep(5 * time.Millisecond)
	}
	dur := time.Since(t0)
	loss := 100.0 * float64(n-recv) / float64(n)
	var avg time.Duration
	if recv > 0 {
		avg = sumRTT / time.Duration(recv)
	}
	thru := float64(recv*size*8) / dur.Seconds() / 1e6
	log.Printf("UDP data: sent=%d recv=%d loss=%.1f%% avgRTT=%v ~%.2f Mbit/s (echo round-trip)",
		n, recv, loss, avg.Round(time.Microsecond), thru)
}

// startEcho runs a local UDP echo and returns its address.
func startEcho() *net.UDPAddr {
	c, err := net.ListenUDP("udp", mustUDP("127.0.0.1:0"))
	if err != nil {
		log.Fatalf("livetest: echo: %v", err)
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(b[:n], a)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

func mustUDP(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		log.Fatalf("livetest: resolve %q: %v", s, err)
	}
	return a
}
