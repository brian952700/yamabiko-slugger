// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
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
