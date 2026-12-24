// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestRunServerPairJoinsSiblingAfterFailure(t *testing.T) {
	stopped := make(chan struct{})
	err := runServerPair(context.Background(), "first", func(context.Context) error {
		return errors.New("listener failed")
	}, "second", func(ctx context.Context) error {
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	})
	if err == nil || !strings.Contains(err.Error(), "first server: listener failed") {
		t.Fatalf("runServerPair error = %v", err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("runServerPair returned before the sibling stopped")
	}
}

// swapEchoDevice fakes a gateway TUN: each written IPv4 packet is echoed back
// with src/dst swapped, so it routes to the original sender's inner address —
// letting the dual server's hub demultiplex replies in a test.
type swapEchoDevice struct {
	ch   chan []byte
	done chan struct{}
}

func (d *swapEchoDevice) Write(p []byte) (int, error) {
	q := append([]byte(nil), p...)
	if len(q) >= 20 && q[0]>>4 == 4 {
		var t [4]byte
		copy(t[:], q[12:16])
		copy(q[12:16], q[16:20])
		copy(q[16:20], t[:])
	}
	select {
	case d.ch <- q:
	case <-d.done:
	}
	return len(p), nil
}
func (d *swapEchoDevice) Read(p []byte) (int, error) {
	select {
	case q := <-d.ch:
		return copy(p, q), nil
	case <-d.done:
		return 0, net.ErrClosed
	}
}
func (d *swapEchoDevice) SetReadDeadline(time.Time) error { return nil }

func innerPkt(src, dst string, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	p[2], p[3] = byte(len(p)>>8), byte(len(p))
	p[9] = 17 // UDP (proto is irrelevant to the hub's inner-IP demux)
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	copy(p[20:], payload)
	return p
}

// TestDualTunServerUDPandTCP proves the unified hub: one server, a UDP client
// and a TCP client with distinct inner IPs, both echoed correctly through the
// single shared device demuxer.
func TestDualTunServerUDPandTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("dual UDP+TCP server test pre-shared key, long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
	dev := &swapEchoDevice{ch: make(chan []byte, 32), done: make(chan struct{})}
	defer close(dev.done)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() { _ = RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg) }()

	// --- UDP client (proxy mode): app payloads ARE inner IP packets ---
	localConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()
	udpCli := NewClient(localConn, udpConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := udpCli.Start(ctx); err != nil {
		t.Fatalf("udp client: %v", err)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	want := []byte("hello-over-udp")
	if _, err := app.Write(innerPkt("10.9.0.2", "8.8.8.8", want)); err != nil {
		t.Fatal(err)
	}
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, maxDatagram)
	n, err := app.Read(buf)
	if err != nil {
		t.Fatalf("udp echo read: %v", err)
	}
	if s, d, _ := innerIPs(buf[:n]); s.String() != "8.8.8.8" || d.String() != "10.9.0.2" {
		t.Errorf("udp echo not swapped: src=%v dst=%v", s, d)
	}
	if !bytes.Equal(buf[20:n], want) {
		t.Errorf("udp echo payload = %q, want %q", buf[20:n], want)
	}

	// --- TCP stream client, a DISTINCT inner IP (10.9.0.3) ---
	sApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	strCli := NewStreamClient(sApp, StreamDialer(tcpLn.Addr().String(), nil), cfg)
	if err := strCli.Start(ctx); err != nil {
		t.Fatalf("stream client: %v", err)
	}
	want2 := []byte("hello-over-tcp")
	sApp.in <- innerPkt("10.9.0.3", "1.1.1.1", want2)
	select {
	case got := <-sApp.out:
		if s, d, _ := innerIPs(got); s.String() != "1.1.1.1" || d.String() != "10.9.0.3" {
			t.Errorf("tcp echo not swapped: src=%v dst=%v", s, d)
		}
		if !bytes.Equal(got[20:], want2) {
			t.Errorf("tcp echo payload = %q, want %q", got[20:], want2)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no TCP echo within 5s")
	}
}

// mockAdmitFakeTCP wraps a *net.UDPConn as a faketcp.WirePacketConn + admitter
// so RunTripleTunServer tests can exercise faketcpServerConn + synGate wiring
// without needing Linux CAP_NET_RAW sockets.
type mockAdmitFakeTCP struct {
	c        *net.UDPConn
	mu       sync.Mutex
	admitFn  func(isn uint32, from netip.AddrPort) bool
	stranger func(raw []byte)
}

func (m *mockAdmitFakeTCP) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	n, addr, err := m.c.ReadFromUDP(b)
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	return n, toAddrPort(addr), nil
}
func (m *mockAdmitFakeTCP) WriteTo(b []byte, to netip.AddrPort) (int, error) {
	return m.c.WriteToUDP(b, toUDPAddr(to))
}
func (m *mockAdmitFakeTCP) SetReadDeadline(t time.Time) error { return m.c.SetReadDeadline(t) }
func (m *mockAdmitFakeTCP) Close() error                      { return m.c.Close() }
func (m *mockAdmitFakeTCP) Admit(admit func(isn uint32, from netip.AddrPort) bool, stranger func(raw []byte)) {
	m.mu.Lock()
	m.admitFn = admit
	m.stranger = stranger
	m.mu.Unlock()
}
func (m *mockAdmitFakeTCP) SendRaw([]byte) error { return nil }

func TestDisablePQNegotiationFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK("disable-pq fallback test key, long enough")
	base := Config{
		PSK:     psk,
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Obfs:    true,
		Idle:    30 * time.Second,
	}
	if got := (Config{DisablePQ: true}).announced(crypto.Capabilities); got&crypto.CapPQ != 0 {
		t.Fatalf("DisablePQ=true still announced CapPQ: %#x", got)
	}
	if got := (Config{}).announced(crypto.Capabilities); got&crypto.CapPQ == 0 {
		t.Fatalf("default Config missing CapPQ: %#x", got)
	}

	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	srvCfg := base
	srvCfg.DisablePQ = true
	go func() { _ = NewServer(srvConn, upstream, srvCfg).Run(ctx) }()

	local := udpListen(t)
	defer local.Close()
	cli := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), base, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("PQ client vs DisablePQ server: %v", err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	want := []byte("disable-pq-ok")
	if _, err := app.Write(want); err != nil {
		t.Fatal(err)
	}
	_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, maxDatagram)
	n, err := app.Read(buf)
	if err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("got %q, want %q", buf[:n], want)
	}
}

// TestTripleTunServerUDPAndTCPAndFakeTCP proves RunTripleTunServer serves UDP,
// TCP/TLS stream, and Fake-TCP simultaneously on one shared tunHub under both
// -obfs and -look quic (including synGate token verification on Fake-TCP).
func TestTripleTunServerUDPAndTCPAndFakeTCP(t *testing.T) {
	for _, tc := range []struct {
		name string
		obfs bool
		look string
	}{
		{name: "obfs", obfs: true, look: ""},
		{name: "look_quic", obfs: false, look: "quic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := Config{
				PSK:     crypto.DerivePSK("triple UDP+TCP+faketcp hub test pre-shared key"),
				Win:     sizing.Window{Lo: 312, Hi: 532},
				MaxWire: 1452,
				Policy:  sizing.Auto,
				Obfs:    tc.obfs,
				Look:    tc.look,
				Idle:    30 * time.Second,
			}
			dev := &swapEchoDevice{ch: make(chan []byte, 64), done: make(chan struct{})}
			defer close(dev.done)

			udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer udpConn.Close()
			tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcpLn.Close()
			ftUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ftUDP.Close()
			ftPort := ftUDP.LocalAddr().(*net.UDPAddr).Port
			mockFT := &mockAdmitFakeTCP{c: ftUDP}
			ftWire := &faketcpServerConn{l: mockFT, first: ftPort, last: ftPort}

			origDial := dialFakeTCPWire
			dialFakeTCPWire = func(server *net.UDPAddr, _ time.Duration, isn uint32) (wireConn, error) {
				c, derr := net.DialUDP("udp4", nil, server)
				if derr != nil {
					return nil, derr
				}
				mockFT.mu.Lock()
				admit := mockFT.admitFn
				mockFT.mu.Unlock()
				if admit != nil {
					if !admit(isn, toAddrPort(c.LocalAddr().(*net.UDPAddr))) {
						_ = c.Close()
						return nil, errors.New("mock faketcp: synGate rejected client ISN")
					}
				}
				return c, nil
			}
			t.Cleanup(func() { dialFakeTCPWire = origDial })

			go func() { _ = RunTripleTunServer(ctx, udpConn, tcpLn, ftWire, dev, cfg) }()

			cliCfg := cfg
			if tc.look != "" {
				cliCfg.LookName = "interop.test.local"
			}

			// 1. UDP client (10.9.0.2)
			localUDP := udpListen(t)
			defer localUDP.Close()
			udpCli := NewClient(localUDP, udpConn.LocalAddr().(*net.UDPAddr), cliCfg, 0)
			if err := udpCli.Start(ctx); err != nil {
				t.Fatalf("udp client start: %v", err)
			}
			appUDP, err := net.DialUDP("udp4", nil, localUDP.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer appUDP.Close()
			wantUDP := []byte("triple-udp-" + tc.name)
			if _, err := appUDP.Write(innerPkt("10.9.0.2", "8.8.8.8", wantUDP)); err != nil {
				t.Fatal(err)
			}
			_ = appUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, maxDatagram)
			n, err := appUDP.Read(buf)
			if err != nil {
				t.Fatalf("udp echo: %v", err)
			}
			if s, d, _ := innerIPs(buf[:n]); s.String() != "8.8.8.8" || d.String() != "10.9.0.2" || !bytes.Equal(buf[20:n], wantUDP) {
				t.Fatalf("udp mismatch: src=%v dst=%v body=%q", s, d, buf[20:n])
			}

			// 2. TCP stream client (10.9.0.3)
			sApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
			strCli := NewStreamClient(sApp, StreamDialer(tcpLn.Addr().String(), nil), cliCfg)
			if err := strCli.Start(ctx); err != nil {
				t.Fatalf("stream client start: %v", err)
			}
			wantTCP := []byte("triple-tcp-" + tc.name)
			sApp.in <- innerPkt("10.9.0.3", "1.1.1.1", wantTCP)
			select {
			case got := <-sApp.out:
				if s, d, _ := innerIPs(got); s.String() != "1.1.1.1" || d.String() != "10.9.0.3" || !bytes.Equal(got[20:], wantTCP) {
					t.Fatalf("tcp mismatch: src=%v dst=%v body=%q", s, d, got[20:])
				}
			case <-time.After(5 * time.Second):
				t.Fatal("tcp echo timed out")
			}

			// 3. Fake-TCP client (10.9.0.4)
			localFT := udpListen(t)
			defer localFT.Close()
			ftCliCfg := cliCfg
			ftCliCfg.Transport = "faketcp"
			ftCli := NewClient(localFT, ftUDP.LocalAddr().(*net.UDPAddr), ftCliCfg, 0)
			if err := ftCli.Start(ctx); err != nil {
				t.Fatalf("faketcp client start: %v", err)
			}
			appFT, err := net.DialUDP("udp4", nil, localFT.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer appFT.Close()
			wantFT := []byte("triple-faketcp-" + tc.name)
			if _, err := appFT.Write(innerPkt("10.9.0.4", "9.9.9.9", wantFT)); err != nil {
				t.Fatal(err)
			}
			_ = appFT.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err = appFT.Read(buf)
			if err != nil {
				t.Fatalf("faketcp echo: %v", err)
			}
			if s, d, _ := innerIPs(buf[:n]); s.String() != "9.9.9.9" || d.String() != "10.9.0.4" || !bytes.Equal(buf[20:n], wantFT) {
				t.Fatalf("faketcp mismatch: src=%v dst=%v body=%q", s, d, buf[20:n])
			}

			// Under -look quic, synGate MUST be wired and reject a forged/invalid ISN.
			if tc.look != "" {
				mockFT.mu.Lock()
				admit := mockFT.admitFn
				mockFT.mu.Unlock()
				if admit == nil {
					t.Fatal("look_quic fake-TCP did not wire synGate admitter")
				}
				// Try a bogus ISN (with wrong HMAC lower 16 bits relative to a valid token).
				good := ftCliCfg.synISN(time.Now())
				bad := good ^ 0x0001
				if admit(bad, netip.MustParseAddrPort("127.0.0.1:44444")) {
					t.Fatal("synGate unexpectedly admitted bogus ISN")
				}
			}
		})
	}
}
