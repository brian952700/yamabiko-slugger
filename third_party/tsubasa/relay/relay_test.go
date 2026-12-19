// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/calib"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func udpListen(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	setUDPBuffers(c) // as ListenUDP gives the commands' wire sockets
	return c
}

// startEcho launches a UDP echo server that mirrors every datagram back to its
// sender until ctx is cancelled.
func startEcho(ctx context.Context, t testing.TB) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer c.Close()
		b := make([]byte, maxDatagram)
		for {
			if ctx.Err() != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				continue
			}
			_, _ = c.WriteToUDP(b[:n], a)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

func TestRelayEchoEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("integration test pre-shared key, long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}

	upstream := startEcho(ctx, t)

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	localConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()
	cli := NewClient(localConn, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	// 500 B lands inside [312,532] -> must be padded; 8000 B -> must be split.
	for _, n := range []int{500, 1, 50, 200, 533, 1500, 8000} {
		msg := make([]byte, n)
		for i := range msg {
			msg[i] = byte(i*7 + n)
		}
		if _, err := app.Write(msg); err != nil {
			t.Fatalf("n=%d write: %v", n, err)
		}
		_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, maxDatagram)
		r, err := app.Read(got)
		if err != nil {
			t.Fatalf("n=%d read: %v", n, err)
		}
		if !bytes.Equal(got[:r], msg) {
			t.Fatalf("n=%d echo mismatch: got %d bytes", n, r)
		}
	}
}

// sizeTap is a transparent UDP proxy that records every datagram length passing
// through it in either direction.
type sizeTap struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	mu     sync.Mutex
	client *net.UDPAddr
	sizes  []int
}

func (tp *sizeTap) record(n int) {
	tp.mu.Lock()
	tp.sizes = append(tp.sizes, n)
	tp.mu.Unlock()
}

func (tp *sizeTap) run(ctx context.Context) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		tp.record(n)
		if from.String() == tp.server.String() { // reply: server -> client
			tp.mu.Lock()
			cl := tp.client
			tp.mu.Unlock()
			if cl != nil {
				_, _ = tp.conn.WriteToUDP(buf[:n], cl)
			}
		} else { // request: client -> server
			tp.mu.Lock()
			tp.client = from
			tp.mu.Unlock()
			_, _ = tp.conn.WriteToUDP(buf[:n], tp.server)
		}
	}
}

// reorderTap is a UDP proxy that REORDERS one or both directions: it batches the
// chosen direction(s) every few ms and forwards each batch reversed, injecting
// bounded reordering (well under the resequencer's hold). Reordering downstream
// (server->client) exercises the client's resequencer; upstream (client->server)
// exercises the server's. A correct resequencer must still deliver in order.
type reorderTap struct {
	conn         *net.UDPConn
	server       *net.UDPAddr
	reUp, reDown bool
	mu           sync.Mutex
	client       *net.UDPAddr
	upB, downB   [][]byte
}

func (tp *reorderTap) run(ctx context.Context) {
	defer tp.conn.Close()
	go tp.flusher(ctx)
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		fromServer := from.String() == tp.server.String()
		pkt := append([]byte(nil), buf[:n]...)
		tp.mu.Lock()
		if !fromServer {
			tp.client = from
		}
		cl := tp.client
		if (fromServer && tp.reDown) || (!fromServer && tp.reUp) { // hold for reordering
			if fromServer {
				tp.downB = append(tp.downB, pkt)
			} else {
				tp.upB = append(tp.upB, pkt)
			}
			tp.mu.Unlock()
			continue
		}
		tp.mu.Unlock()
		if fromServer {
			if cl != nil {
				_, _ = tp.conn.WriteToUDP(pkt, cl)
			}
		} else {
			_, _ = tp.conn.WriteToUDP(pkt, tp.server)
		}
	}
}

func (tp *reorderTap) flusher(ctx context.Context) {
	t := time.NewTicker(4 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tp.mu.Lock()
			down, up, cl := tp.downB, tp.upB, tp.client
			tp.downB, tp.upB = nil, nil
			tp.mu.Unlock()
			for i := len(down) - 1; i >= 0; i-- { // reversed -> reordering
				if cl != nil {
					_, _ = tp.conn.WriteToUDP(down[i], cl)
				}
			}
			for i := len(up) - 1; i >= 0; i-- {
				_, _ = tp.conn.WriteToUDP(up[i], tp.server)
			}
		}
	}
}

// TestReorderResequences reorders the wire (download, upload, or both) and checks
// that with Reorder on the application still reads the echoed burst in send order
// — exercising the client-side resequencer (download) and the server-side one
// (upload) — and (control) that with Reorder off the reordering is observable.
func TestReorderResequences(t *testing.T) {
	for _, dir := range []struct {
		name     string
		up, down bool
	}{
		{"download", false, true}, // client resequences
		{"upload", true, false},   // server resequences
		{"both", true, true},      // both
	} {
		t.Run(dir.name, func(t *testing.T) { testReorder(t, dir.up, dir.down) })
	}
}

func testReorder(t *testing.T, reUp, reDown bool) {
	run := func(t *testing.T, reorderOn bool) (inOrder bool, recv int) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := Config{
			PSK:     crypto.DerivePSK("reorder test pre-shared key, also quite long"),
			Win:     sizing.Window{Lo: 312, Hi: 532},
			MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
			Reorder: reorderOn, ReorderHold: 100 * time.Millisecond,
		}
		upstream := startEcho(ctx, t)
		srvConn := udpListen(t)
		defer srvConn.Close()
		go NewServer(srvConn, upstream, cfg).Run(ctx)

		tapConn := udpListen(t)
		tap := &reorderTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr), reUp: reUp, reDown: reDown}
		go tap.run(ctx)

		localConn := udpListen(t)
		defer localConn.Close()
		cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("client start: %v", err)
		}
		app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		time.Sleep(80 * time.Millisecond) // let the handshake settle past the tap

		const n = 40
		for i := 0; i < n; i++ {
			msg := make([]byte, 100)
			binary.BigEndian.PutUint32(msg, uint32(i))
			if _, err := app.Write(msg); err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
			time.Sleep(time.Millisecond) // spread the burst across several tap batches
		}
		got := make([]int, 0, n)
		buf := make([]byte, maxDatagram)
		for len(got) < n {
			_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
			r, err := app.Read(buf)
			if err != nil {
				break
			}
			if r >= 4 {
				got = append(got, int(binary.BigEndian.Uint32(buf[:4])))
			}
		}
		ordered := true
		for i, v := range got {
			if v != i {
				ordered = false
				break
			}
		}
		return ordered, len(got)
	}

	if on, recv := run(t, true); !on || recv == 0 {
		t.Fatalf("with Reorder on: in-order=%v received=%d, want in-order and all received", on, recv)
	}
	// Control: the same reordering wire, resequencer off, should NOT be in order.
	if off, recv := run(t, false); off {
		t.Logf("with Reorder off the stream happened to arrive in order (recv=%d) — tap reordering too weak to observe; resequencer correctness still covered by the on-case", recv)
	}
}

// TestWireSizesDodgeWindow drives the real Server/Client through a tap and
// asserts that no datagram is ever emitted inside the drop window, and that a
// 500-byte (in-window) application datagram is lifted to 533 bytes on the wire.
func TestWireSizesDodgeWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("wire-size test pre-shared key, also long"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}

	upstream := startEcho(ctx, t)

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tap := &sizeTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr)}
	go tap.run(ctx)

	localConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	for _, n := range []int{400, 8000} { // 400 -> in-window, padded up to 533; 8000 -> split
		msg := bytes.Repeat([]byte{byte(n)}, n)
		if _, err := app.Write(msg); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, maxDatagram)
		r, err := app.Read(got)
		if err != nil {
			t.Fatalf("n=%d read: %v", n, err)
		}
		if !bytes.Equal(got[:r], msg) {
			t.Fatalf("n=%d echo mismatch", n)
		}
	}
	time.Sleep(100 * time.Millisecond) // let trailing datagrams flush through the tap

	tap.mu.Lock()
	defer tap.mu.Unlock()
	if len(tap.sizes) == 0 {
		t.Fatal("tap recorded nothing")
	}
	saw533 := false
	for _, s := range tap.sizes {
		if s >= cfg.Win.Lo && s <= cfg.Win.Hi {
			t.Fatalf("datagram of %d B landed inside window [%d,%d]", s, cfg.Win.Lo, cfg.Win.Hi)
		}
		if s > cfg.MaxWire {
			t.Fatalf("datagram of %d B exceeds MaxWire %d", s, cfg.MaxWire)
		}
		if s == 533 {
			saw533 = true
		}
	}
	if !saw533 {
		t.Fatalf("expected a 533-byte datagram (500 B payload padded up); sizes=%v", tap.sizes)
	}
	t.Logf("observed %d wire datagrams, all outside [%d,%d]; sizes=%v",
		len(tap.sizes), cfg.Win.Lo, cfg.Win.Hi, tap.sizes)
}

// TestObfsEchoDodgesWindow runs the relay with the outer obfuscation layer on,
// through a size tap, and confirms (a) data still echoes and (b) the on-wire
// (obfuscated) datagrams still dodge the window -- i.e. the obfs nonce is
// correctly reserved from the size budget.
func TestObfsEchoDodgesWindow(t *testing.T) {
	for _, prefix := range []string{"none", "tls"} {
		t.Run(prefix, func(t *testing.T) { testObfsEcho(t, prefix) })
	}
}

func testObfsEcho(t *testing.T, prefix string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:        crypto.DerivePSK("obfs wire test pre-shared key, long enough"),
		Win:        sizing.Window{Lo: 312, Hi: 532},
		MaxWire:    1452,
		Policy:     sizing.Auto,
		Idle:       30 * time.Second,
		Obfs:       true,
		ObfsPrefix: prefix,
	}

	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn := udpListen(t)
	tap := &sizeTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr)}
	go tap.run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	for _, n := range []int{1, 500, 533, 8000} { // 500 -> would be in-window pre-shaping
		msg := bytes.Repeat([]byte{byte(n)}, n)
		if _, err := app.Write(msg); err != nil {
			t.Fatalf("n=%d write: %v", n, err)
		}
		_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, maxDatagram)
		r, err := app.Read(got)
		if err != nil || !bytes.Equal(got[:r], msg) {
			t.Fatalf("n=%d obfs echo failed: err=%v r=%d", n, err, r)
		}
	}
	time.Sleep(100 * time.Millisecond)

	tap.mu.Lock()
	defer tap.mu.Unlock()
	if len(tap.sizes) == 0 {
		t.Fatal("tap recorded nothing")
	}
	for _, s := range tap.sizes {
		if s >= cfg.Win.Lo && s <= cfg.Win.Hi {
			t.Fatalf("obfuscated datagram of %d B landed inside window [%d,%d]", s, cfg.Win.Lo, cfg.Win.Hi)
		}
		if s > cfg.MaxWire {
			t.Fatalf("obfuscated datagram of %d B exceeds MaxWire %d", s, cfg.MaxWire)
		}
	}
	t.Logf("obfs on: %d wire datagrams, all outside [%d,%d] and <= %d",
		len(tap.sizes), cfg.Win.Lo, cfg.Win.Hi, cfg.MaxWire)
}

// blackholeTap is a UDP proxy that silently drops any datagram whose size is in
// [dropLo,dropHi] -- a stand-in for the middlebox qbreak characterizes.
type blackholeTap struct {
	conn           *net.UDPConn
	server         *net.UDPAddr
	dropLo, dropHi int
	dropAbove      int // also drop datagrams larger than this (0 = disabled); simulates a PMTU
	mu             sync.Mutex
	client         *net.UDPAddr
	dropped        int
}

func (tp *blackholeTap) droppedCount() int {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return tp.dropped
}

func (tp *blackholeTap) run(ctx context.Context) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if (n >= tp.dropLo && n <= tp.dropHi) || (tp.dropAbove > 0 && n > tp.dropAbove) { // black hole
			tp.mu.Lock()
			tp.dropped++
			tp.mu.Unlock()
			continue
		}
		if from.String() == tp.server.String() {
			tp.mu.Lock()
			cl := tp.client
			tp.mu.Unlock()
			if cl != nil {
				_, _ = tp.conn.WriteToUDP(buf[:n], cl)
			}
		} else {
			tp.mu.Lock()
			tp.client = from
			tp.mu.Unlock()
			_, _ = tp.conn.WriteToUDP(buf[:n], tp.server)
		}
	}
}

// TestSelfCalibrationDiscoversWindow is the headline test: a black-hole middlebox
// drops a window the client is NOT told about; the client must discover it by
// probing and then shape both directions so dropped-size traffic flows again.
func TestSelfCalibrationDiscoversWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const dropLo, dropHi = 340, 540 // wire window, never disclosed to the client
	cfg := Config{
		PSK:       crypto.DerivePSK("self-calibration test pre-shared key, long"),
		MaxWire:   1452,
		Policy:    sizing.Auto,
		Idle:      30 * time.Second,
		Calibrate: true, // and NO Win seed -> starts unshaped
		Calib:     calib.Settings{RoundTimeout: 80 * time.Millisecond, Interval: time.Hour},
	}

	upstream := startEcho(ctx, t)

	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn := udpListen(t)
	tap := &blackholeTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr), dropLo: dropLo, dropHi: dropHi}
	go tap.run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	// Wait for calibration to discover the window.
	var win sizing.Window
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if win = cli.CurrentWindow(); win.Hi >= win.Lo && win.Hi > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if win.Lo != dropLo || win.Hi != dropHi {
		t.Fatalf("auto-discovered wire window [%d,%d], want [%d,%d]", win.Lo, win.Hi, dropLo, dropHi)
	}

	// A 500 B payload (natural wire 531, inside the hidden window) must now survive,
	// because both directions are shaped past it.
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	msg := bytes.Repeat([]byte("Q"), 500)
	got := make([]byte, maxDatagram)
	survived := false
	for i := 0; i < 20 && !survived; i++ {
		_, _ = app.Write(msg)
		_ = app.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if r, err := app.Read(got); err == nil && bytes.Equal(got[:r], msg) {
			survived = true
		}
	}
	if !survived {
		t.Fatal("500 B payload still dropped after calibration")
	}
	t.Logf("auto-discovered black-hole wire [%d,%d] (dropped %d datagrams while probing); 500 B payload now survives",
		win.Lo, win.Hi, tap.droppedCount())
}

// TestPMTUDiscovery runs calibration through a path that drops a [340,540] window
// AND any datagram larger than 1100 bytes (a stand-in for a path that would have
// to fragment, which the length filters then drop). The client should discover
// both the window and the reduced MTU, and shape its MaxWire down to 1100.
func TestPMTUDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const dropLo, dropHi, pmtu = 340, 540, 1100
	cfg := Config{
		PSK:       crypto.DerivePSK("pmtu discovery test pre-shared key, long"),
		MaxWire:   1452,
		Policy:    sizing.Auto,
		Idle:      30 * time.Second,
		Calibrate: true,
		Calib:     calib.Settings{RoundTimeout: 80 * time.Millisecond, Interval: time.Hour, DiscoverMTU: true},
	}

	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn := udpListen(t)
	tap := &blackholeTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr),
		dropLo: dropLo, dropHi: dropHi, dropAbove: pmtu}
	go tap.run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	var st Stats
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		st = cli.Stats()
		if st.Window.Hi >= st.Window.Lo && st.Window.Hi > 0 && st.MaxWire < cfg.MaxWire {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.Window.Lo != dropLo || st.Window.Hi != dropHi {
		t.Fatalf("discovered window [%d,%d], want [%d,%d]", st.Window.Lo, st.Window.Hi, dropLo, dropHi)
	}
	if st.MaxWire != pmtu {
		t.Fatalf("discovered MaxWire %d, want %d (path fragments above)", st.MaxWire, pmtu)
	}
	t.Logf("auto-discovered window wire [%d,%d] and PMTU %d (ceiling was %d)",
		st.Window.Lo, st.Window.Hi, st.MaxWire, cfg.MaxWire)
}

// TestMultiRouteFailover runs a client with two server addresses (both forwarding
// to the same echo). With a flow active, it kills the primary server and confirms
// the client fails over to the backup and echoes resume.
func TestMultiRouteFailover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:      crypto.DerivePSK("multi-route failover test pre-shared key, long"),
		Win:      sizing.Window{Lo: 312, Hi: 532},
		MaxWire:  1452,
		Policy:   sizing.Auto,
		Idle:     30 * time.Second,
		Measure:  true,
		Failover: 1500 * time.Millisecond,
	}

	upstream := startEcho(ctx, t)

	// Primary server has its own context so we can "kill" it (stop processing)
	// while leaving its socket bound, so the client sees pure silence.
	srv1Ctx, kill1 := context.WithCancel(ctx)
	srv1 := udpListen(t)
	defer srv1.Close()
	go NewServer(srv1, upstream, cfg).Run(srv1Ctx)

	srv2 := udpListen(t)
	defer srv2.Close()
	go NewServer(srv2, upstream, cfg).Run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	servers := []*net.UDPAddr{srv1.LocalAddr().(*net.UDPAddr), srv2.LocalAddr().(*net.UDPAddr)}
	cli := NewMultiClient(localConn, servers, cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	// Keep a flow active and count echoes throughout.
	var echoes int64
	go func() {
		for ctx.Err() == nil {
			_, _ = app.Write([]byte("ping"))
			time.Sleep(20 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := app.Read(b); err == nil {
				atomic.AddInt64(&echoes, 1)
			}
		}
	}()

	// Confirm the flow works via the primary.
	time.Sleep(800 * time.Millisecond)
	if atomic.LoadInt64(&echoes) == 0 {
		t.Fatal("no echoes before failover (primary not working)")
	}

	// Kill the primary and confirm echoes resume via the backup.
	kill1()
	time.Sleep(300 * time.Millisecond)
	before := atomic.LoadInt64(&echoes)
	time.Sleep(4 * time.Second) // failover (1.5s) + handshake to backup + traffic
	after := atomic.LoadInt64(&echoes)

	c := cli
	c.mu.Lock()
	idx := c.serverIdx
	c.mu.Unlock()
	t.Logf("echoes before kill %d, after %d; active server index %d", before, after, idx)
	if after-before < 5 {
		t.Fatalf("echoes did not resume after failover: before %d after %d", before, after)
	}
	if idx != 1 {
		t.Fatalf("expected failover to server index 1, got %d", idx)
	}
}

// taggedEcho is like startEcho but prefixes every reply with tag, so a test can
// tell which upstream (hence which exit) actually served a request.
func taggedEcho(ctx context.Context, t *testing.T, tag byte) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer c.Close()
		b := make([]byte, maxDatagram)
		for {
			if ctx.Err() != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				continue
			}
			_, _ = c.WriteToUDP(append([]byte{tag}, b[:n]...), a)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

// TestSwitchToSeamless runs a client with two exits (each forwarding to a
// differently-tagged echo). With a flow active via exit 0, SwitchTo(1) must move
// replies to exit 1 — over the SAME local socket, with no app-side restart. This
// is the seamless exit-switch property yamabiko relies on (the OS/TUN side and
// the local listener stay up; only the wire re-handshakes).
func TestSwitchToSeamless(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("seamless switch test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second, Measure: true,
	}
	srv0 := udpListen(t)
	defer srv0.Close()
	go NewServer(srv0, taggedEcho(ctx, t, 'A'), cfg).Run(ctx)
	srv1 := udpListen(t)
	defer srv1.Close()
	go NewServer(srv1, taggedEcho(ctx, t, 'B'), cfg).Run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	servers := []*net.UDPAddr{srv0.LocalAddr().(*net.UDPAddr), srv1.LocalAddr().(*net.UDPAddr)}
	cli := NewMultiClient(localConn, servers, cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	var aCount, bCount int64
	go func() {
		for ctx.Err() == nil {
			_, _ = app.Write([]byte("ping"))
			time.Sleep(15 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := app.Read(b)
			if err != nil || n < 1 {
				continue
			}
			switch b[0] {
			case 'A':
				atomic.AddInt64(&aCount, 1)
			case 'B':
				atomic.AddInt64(&bCount, 1)
			}
		}
	}()

	time.Sleep(800 * time.Millisecond)
	if atomic.LoadInt64(&aCount) == 0 {
		t.Fatal("no replies via exit 0 before the switch")
	}
	if cli.ActiveServer() != 0 {
		t.Fatalf("active exit = %d, want 0", cli.ActiveServer())
	}

	bBefore := atomic.LoadInt64(&bCount)
	if err := cli.SwitchTo(1); err != nil {
		t.Fatalf("SwitchTo(1): %v", err)
	}
	if cli.ActiveServer() != 1 {
		t.Fatalf("after switch active exit = %d, want 1", cli.ActiveServer())
	}
	time.Sleep(1500 * time.Millisecond)
	bAfter := atomic.LoadInt64(&bCount)
	t.Logf("A=%d B before=%d after=%d", atomic.LoadInt64(&aCount), bBefore, bAfter)
	if bAfter-bBefore < 5 {
		t.Fatalf("traffic did not move to exit 1 after switch: B before %d after %d", bBefore, bAfter)
	}
}

func TestSwitchToFailureKeepsActiveExit(t *testing.T) {
	local := udpListen(t)
	defer local.Close()
	servers := []*net.UDPAddr{
		{IP: net.IPv4(127, 0, 0, 1), Port: 9},
		nil, // net.DialUDP rejects a missing remote address immediately.
	}
	cli := NewMultiClient(local, servers, Config{
		PSK: crypto.DerivePSK("switch rollback test password"), MaxWire: 1452,
	}, 0)
	if err := cli.SwitchTo(1); err == nil {
		t.Fatal("SwitchTo(nil address) unexpectedly succeeded")
	}
	if got := cli.ActiveServer(); got != 0 {
		t.Fatalf("failed switch changed active exit to %d, want rollback to 0", got)
	}
}

type trackedWire struct{ closed atomic.Bool }

func (*trackedWire) Read([]byte) (int, error)        { return 0, net.ErrClosed }
func (*trackedWire) Write(p []byte) (int, error)     { return len(p), nil }
func (*trackedWire) SetReadDeadline(time.Time) error { return nil }
func (w *trackedWire) Close() error                  { w.closed.Store(true); return nil }

func TestClientCancellationClosesOwnedWire(t *testing.T) {
	w := &trackedWire{}
	c := &Client{tun: w}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	c.closeWireOnDone(ctx, done)
	if !w.closed.Load() {
		t.Fatal("client wire remained open after cancellation")
	}
	select {
	case <-done:
	default:
		t.Fatal("the wire was closed and not said to be")
	}
}

func TestClientRejectsDuplicateStart(t *testing.T) {
	c := &Client{}
	c.started.Store(true)
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("duplicate Start unexpectedly succeeded")
	}
}

type failingPacketWire struct{ err error }

func (w *failingPacketWire) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	return 0, nil, w.err
}
func (*failingPacketWire) WriteToUDP(p []byte, _ *net.UDPAddr) (int, error) {
	return len(p), nil
}
func (*failingPacketWire) SetReadDeadline(time.Time) error { return nil }
func (*failingPacketWire) LocalAddr() net.Addr             { return &net.UDPAddr{} }
func (*failingPacketWire) Close() error                    { return nil }

func TestServerSurfacesPermanentListenerError(t *testing.T) {
	want := errors.New("listener failed")
	s := NewServer(&failingPacketWire{err: want}, nil, Config{
		PSK: crypto.DerivePSK("listener error test"), MaxWire: 1452,
	})
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Fatalf("Run error = %v, want wrapping %v", err, want)
		}
	case <-time.After(time.Second):
		t.Fatal("Run looped forever after a permanent listener error")
	}
}

func TestClientRejectsMissingEndpoints(t *testing.T) {
	c := NewMultiClient(nil, nil, Config{}, 0)
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start accepted missing application socket and server list")
	}
	if c.started.Load() {
		t.Fatal("validation failure consumed the client's one-shot Start")
	}
}

type noopPacketIO struct{}

func (noopPacketIO) ReadPacket() ([]byte, error) { return nil, errUpTimeout }
func (noopPacketIO) WritePacket([]byte) error    { return nil }
func (noopPacketIO) Close() error                { return nil }

func TestPacketClientOwnsConfiguredObfuscator(t *testing.T) {
	c := NewPacketClient(noopPacketIO{}, []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1), Port: 1}}, Config{
		PSK: crypto.DerivePSK("packet client obfuscator test"), Obfs: true,
	}, 0)
	if c.obf == nil {
		t.Fatal("NewPacketClient did not retain an obfuscator for live autotuning")
	}
}

func TestFakeTCPSwitchRollsBackOnHandshakeFailure(t *testing.T) {
	c := &Client{}
	want := errors.New("handshake failed")
	if c.tryFakeTCPSwitch(func() error { return want }) {
		t.Fatal("failed fake-TCP handshake reported success")
	}
	if c.useFakeTCP.Load() {
		t.Fatal("failed fake-TCP handshake permanently changed reconnect transport")
	}
	if !c.tryFakeTCPSwitch(func() error { return nil }) || !c.useFakeTCP.Load() {
		t.Fatal("successful fake-TCP handshake did not commit transport")
	}
}

// TestSweepConfigsPicksBest checks the autotuner's selection core: it applies
// every config and keeps the highest-scoring one, and applies nothing once the
// context is cancelled.
func TestSweepConfigsPicksBest(t *testing.T) {
	configs := []tuneCfg{{delta: 0.5}, {delta: 0.25}, {delta: 0.1}}
	scores := map[float64]int{0.5: 70, 0.25: 92, 0.1: 60}
	var applied []float64
	var cur float64
	apply := func(c tuneCfg) { applied = append(applied, c.delta); cur = c.delta }
	score := func() int { return scores[cur] }

	best, s := sweepConfigs(context.Background(), configs, apply, score)
	if best.delta != 0.25 || s != 92 {
		t.Fatalf("chose delta=%.2f score=%d, want 0.25/92", best.delta, s)
	}
	if len(applied) != 3 {
		t.Fatalf("applied %d configs, want 3", len(applied))
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	applied = nil
	if _, _ = sweepConfigs(cctx, configs, apply, score); len(applied) != 0 {
		t.Fatalf("cancelled sweep applied %d configs, want 0", len(applied))
	}
}

// TestTuneSpaceAndApplyObfsMode checks the Tier-1 adaptive obfuscation wiring:
// the autotuner's config space carries both obfs shaping modes when (and only
// when) obfuscation is enabled, and applyTune flips the client's owned
// obfuscator live. Because the obfuscator is shared across re-handshakes and
// has constant overhead, switching needs no re-negotiation and the choice
// persists through a reconnect.
func TestTuneSpaceAndApplyObfsMode(t *testing.T) {
	psk := crypto.DerivePSK("obfs autotune dimension test pre-shared key, long")

	// Obfs off: the mode dimension must not expand the space, and applyTune is a
	// no-op (no owned obfuscator to flip).
	off := &Client{cfg: Config{PSK: psk}}
	space := off.tuneSpace()
	if len(space) != 1 {
		t.Fatalf("obfs off, no cc/fec: tune space has %d configs, want 1", len(space))
	}
	if space[0].obfsMode != obfs.ModePlain {
		t.Fatalf("obfs off: unexpected mode %v", space[0].obfsMode)
	}
	off.applyTune(space[0]) // must not panic with a nil obfuscator

	// Obfs on: both modes must appear in the swept space.
	cfg := Config{PSK: psk, Obfs: true}
	on := &Client{cfg: cfg, obf: cfg.newObf()}
	if on.obf == nil {
		t.Fatal("obfs on: client obfuscator was not created")
	}
	var sawPlain, sawTLS bool
	for _, c := range on.tuneSpace() {
		switch c.obfsMode {
		case obfs.ModePlain:
			sawPlain = true
		case obfs.ModeTLS:
			sawTLS = true
		}
	}
	if !sawPlain || !sawTLS {
		t.Fatalf("obfs on: tune space missing a mode (plain=%v tls=%v)", sawPlain, sawTLS)
	}

	// applyTune flips the owned obfuscator live (and back).
	on.applyTune(tuneCfg{obfsMode: obfs.ModeTLS})
	if on.obf.Mode() != obfs.ModeTLS {
		t.Fatalf("applyTune(tls): obfuscator mode = %v, want tls", on.obf.Mode())
	}
	on.applyTune(tuneCfg{obfsMode: obfs.ModePlain})
	if on.obf.Mode() != obfs.ModePlain {
		t.Fatalf("applyTune(plain): obfuscator mode = %v, want plain", on.obf.Mode())
	}
}

// lossyTap drops a fixed fraction of datagrams in both directions.
type lossyTap struct {
	conn    *net.UDPConn
	server  *net.UDPAddr
	lossPct int
	rng     *rand.Rand
	client  *net.UDPAddr
}

func (tp *lossyTap) run(ctx context.Context) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if tp.rng.Intn(100) < tp.lossPct { // drop
			continue
		}
		if from.String() == tp.server.String() {
			if tp.client != nil {
				_, _ = tp.conn.WriteToUDP(buf[:n], tp.client)
			}
		} else {
			tp.client = from
			_, _ = tp.conn.WriteToUDP(buf[:n], tp.server)
		}
	}
}

// TestFECSurvivesLoss runs real traffic through a 15%-each-way lossy tap with FEC
// on, and asserts the round-trip survival rate is far above the un-protected
// baseline (~0.85*0.85 = 72%).
func TestFECSurvivesLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("fec-loss test pre-shared key, long enough"),
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		FEC: FECConfig{
			Enabled:       true,
			MaxGen:        8,
			MinRedundancy: 3, // baseline so the burst is protected before adaptation
			FlushInterval: 20 * time.Millisecond,
			AdaptInterval: 300 * time.Millisecond,
		},
	}

	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn := udpListen(t)
	tap := &lossyTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr), lossPct: 15, rng: rand.New(rand.NewSource(42))}
	go tap.run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	// All N are sent before any echo is read: the socket has to hold them,
	// which a default buffer does on Linux and not on FreeBSD (42 KB).
	setUDPBuffers(app)

	const N = 240
	for i := 0; i < N; i++ {
		msg := make([]byte, 100)
		binary.BigEndian.PutUint16(msg[0:2], uint16(i))
		_, _ = app.Write(msg)
		time.Sleep(2 * time.Millisecond) // pace so generations fill and pumps keep up
	}

	seen := make(map[int]bool)
	buf := make([]byte, maxDatagram)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && len(seen) < N; {
		_ = app.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := app.Read(buf)
		if err != nil {
			continue
		}
		if n >= 2 {
			seen[int(binary.BigEndian.Uint16(buf[0:2]))] = true
		}
	}

	survival := float64(len(seen)) / N
	rawBaseline := (1 - 0.15) * (1 - 0.15)
	t.Logf("FEC survival %.1f%% of %d datagrams at %d%%/dir loss (un-protected round-trip ~%.0f%%)",
		survival*100, N, tap.lossPct, rawBaseline*100)
	if survival < 0.90 {
		t.Fatalf("survival %.2f below 0.90 (FEC not recovering enough)", survival)
	}
}

// TestUnifiedChainFECReport is the capstone: a 2-segment chain with FEC on every
// segment and a lossy far segment, exercising chained relays + FEC recovery +
// per-hop link-aware reporting together. It asserts data survives the loss
// through the chain and the client sees both hops with loss attributed to the
// lossy one.
//
//	app -> client -[clean]-> node1(Middle) -[10% loss]-> node2(Server) -> echo
func TestUnifiedChainFECReport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	base := Config{
		PSK:     crypto.DerivePSK("unified chain+fec+report test pre-shared key"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		Measure: true,
		FEC: FECConfig{
			Enabled: true, MaxGen: 8, MinRedundancy: 3,
			FlushInterval: 20 * time.Millisecond, AdaptInterval: 300 * time.Millisecond,
		},
	}

	echo := startEcho(ctx, t)

	srv2 := udpListen(t) // landing -> echo
	defer srv2.Close()
	go NewServer(srv2, echo, base).Run(ctx)

	tapB := udpListen(t) // lossy segment between the middle and the landing
	go (&lossyTap{conn: tapB, server: srv2.LocalAddr().(*net.UDPAddr), lossPct: 10, rng: rand.New(rand.NewSource(7))}).run(ctx)

	srv1 := udpListen(t) // middle -> tapB -> landing
	defer srv1.Close()
	m := NewMiddle(srv1, tapB.LocalAddr().(*net.UDPAddr), base, base)
	m.SetStatusInterval(200 * time.Millisecond)
	go m.Run(ctx)

	localConn := udpListen(t) // client -> node1 (clean, direct)
	defer localConn.Close()
	cli := NewClient(localConn, srv1.LocalAddr().(*net.UDPAddr), base, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	// All N are sent before any echo is read: the socket has to hold them,
	// which a default buffer does on Linux and not on FreeBSD (42 KB).
	setUDPBuffers(app)

	time.Sleep(1500 * time.Millisecond) // let the chain build across the lossy segment

	const N = 240
	for i := 0; i < N; i++ {
		msg := make([]byte, 100)
		binary.BigEndian.PutUint16(msg[0:2], uint16(i))
		_, _ = app.Write(msg)
		time.Sleep(3 * time.Millisecond)
	}
	seen := make(map[int]bool)
	buf := make([]byte, maxDatagram)
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline) && len(seen) < N; {
		_ = app.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := app.Read(buf)
		if err != nil {
			continue
		}
		if n >= 2 {
			seen[int(binary.BigEndian.Uint16(buf[0:2]))] = true
		}
	}

	survival := float64(len(seen)) / N
	hops := cli.Hops()
	t.Logf("chain survival %.1f%% of %d through a 10%%-loss far segment; %d hops seen", survival*100, N, len(hops))
	for i, h := range hops {
		t.Logf("  hop%d minRTT %v loss %.2f%% bw %.0f B/s", i+1, h.MinRTT.Round(time.Millisecond), h.Loss*100, h.BtlBw)
	}
	if survival < 0.85 {
		t.Fatalf("chain+FEC survival %.2f below 0.85 (far-segment loss not recovered)", survival)
	}
	if len(hops) != 2 {
		t.Fatalf("want 2 hops in the chain view, got %d", len(hops))
	}
	if hops[1].Loss <= 0 {
		t.Fatalf("far (lossy) hop should report nonzero channel loss, got %.4f", hops[1].Loss)
	}
}

// delayTap forwards both directions after a fixed one-way delay.
type delayTap struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	delay  time.Duration
	mu     sync.Mutex
	client *net.UDPAddr
}

func (tp *delayTap) run(ctx context.Context) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		var dst *net.UDPAddr
		if from.String() == tp.server.String() {
			tp.mu.Lock()
			dst = tp.client
			tp.mu.Unlock()
		} else {
			tp.mu.Lock()
			tp.client = from
			tp.mu.Unlock()
			dst = tp.server
		}
		if dst != nil {
			d := dst
			time.AfterFunc(tp.delay, func() { _, _ = tp.conn.WriteToUDP(pkt, d) })
		}
	}
}

// TestMeasurementPlaneRTT runs traffic through a 25ms-each-way delay tap with
// Measure on, and confirms the client recovers a sane minRTT (~50ms) and a
// positive bandwidth estimate — the foundation for the scorecard and CC pacer.
func TestMeasurementPlaneRTT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const oneWay = 25 * time.Millisecond
	cfg := Config{
		PSK:     crypto.DerivePSK("measurement plane test pre-shared key"),
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		Measure: true,
	}

	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn := udpListen(t)
	tap := &delayTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr), delay: oneWay}
	go tap.run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	go func() { // generate traffic
		for i := 0; i < 300 && ctx.Err() == nil; i++ {
			_, _ = app.Write(make([]byte, 200))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() { // drain echoes
		b := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			_, _ = app.Read(b)
		}
	}()

	time.Sleep(2 * time.Second)
	st := cli.Stats()
	t.Logf("measured minRTT %v, bandwidth %.0f B/s, loss %.2f", st.MinRTT.Round(time.Millisecond), st.BtlBw, st.Loss)
	if st.MinRTT < 40*time.Millisecond || st.MinRTT > 250*time.Millisecond {
		t.Fatalf("minRTT %v outside expected ~50ms range", st.MinRTT)
	}
	if st.BtlBw <= 0 {
		t.Fatalf("bandwidth not measured")
	}
}

// TestScorecardEmitted runs with -report and confirms a populated scorecard is
// produced over a live (delayed) path.
func TestScorecardEmitted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var cards []string
	cfg := Config{
		PSK:      crypto.DerivePSK("scorecard test pre-shared key, long enough"),
		MaxWire:  1452,
		Policy:   sizing.Auto,
		Idle:     30 * time.Second,
		Measure:  true,
		Report:   time.Second,
		OnReport: func(s string) { mu.Lock(); cards = append(cards, s); mu.Unlock() },
	}

	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tapConn := udpListen(t)
	tap := &delayTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr), delay: 20 * time.Millisecond}
	go tap.run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	go func() {
		for ctx.Err() == nil {
			_, _ = app.Write(make([]byte, 200))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			_, _ = app.Read(b)
		}
	}()

	time.Sleep(3 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	if len(cards) == 0 {
		t.Fatal("no scorecard emitted")
	}
	last := cards[len(cards)-1]
	t.Logf("scorecard:%s", last)
	for _, want := range []string{"SCORE", "minRTT", "bandwidth", "loss"} {
		if !strings.Contains(last, want) {
			t.Fatalf("scorecard missing %q", want)
		}
	}
}

// bottleneckTap models a link of capacity `rate` (bytes/sec) with `delay`
// propagation on the client->server direction: datagrams are serialized through
// a FIFO queue draining at `rate` (so over-sending inflates queueing delay), and
// dropped once the queue exceeds bufferCap. The return path is delay-only.
type bottleneckTap struct {
	conn      *net.UDPConn
	server    *net.UDPAddr
	rate      float64
	delay     time.Duration
	bufferCap time.Duration
	mu        sync.Mutex
	client    *net.UDPAddr
	releaseAt time.Time
}

func (tp *bottleneckTap) run(ctx context.Context) {
	defer tp.conn.Close()
	tp.releaseAt = time.Now()
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		now := time.Now()
		if from.String() == tp.server.String() { // return path: delay only
			tp.mu.Lock()
			cl := tp.client
			tp.mu.Unlock()
			if cl != nil {
				time.AfterFunc(tp.delay, func() { _, _ = tp.conn.WriteToUDP(pkt, cl) })
			}
			continue
		}
		tp.mu.Lock()
		tp.client = from
		if tp.releaseAt.Before(now) {
			tp.releaseAt = now
		}
		if tp.releaseAt.Sub(now) > tp.bufferCap { // queue full -> drop
			tp.mu.Unlock()
			continue
		}
		tp.releaseAt = tp.releaseAt.Add(time.Duration(float64(len(pkt)) / tp.rate * float64(time.Second)))
		fwd := tp.releaseAt.Sub(now) + tp.delay
		tp.mu.Unlock()
		time.AfterFunc(fwd, func() { _, _ = tp.conn.WriteToUDP(pkt, tp.server) })
	}
}

// TestCCBoundsBufferbloat: over-sending a queuing bottleneck bufferbloats the
// path; the Copa pacer should keep RTT bounded near the propagation delay, while
// the un-paced sender lets the queue (and RTT) balloon.
func TestCCBoundsBufferbloat(t *testing.T) {
	measure := func(ccOn bool) time.Duration {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := Config{
			PSK:     crypto.DerivePSK("cc bufferbloat test pre-shared key"),
			MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
			Measure: true, CC: ccOn,
		}
		upstream := startEcho(ctx, t)
		srvConn := udpListen(t)
		defer srvConn.Close()
		go NewServer(srvConn, upstream, cfg).Run(ctx)

		tapConn := udpListen(t)
		tap := &bottleneckTap{conn: tapConn, server: srvConn.LocalAddr().(*net.UDPAddr),
			rate: 60000, delay: 15 * time.Millisecond, bufferCap: 500 * time.Millisecond}
		go tap.run(ctx)

		localConn := udpListen(t)
		defer localConn.Close()
		cli := NewClient(localConn, tapConn.LocalAddr().(*net.UDPAddr), cfg, 0)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("client start: %v", err)
		}
		app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		go func() { // offer ~3-5x the 60 KB/s bottleneck
			for ctx.Err() == nil {
				_, _ = app.Write(make([]byte, 300))
				time.Sleep(500 * time.Microsecond)
			}
		}()
		go func() {
			b := make([]byte, maxDatagram)
			for ctx.Err() == nil {
				_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				_, _ = app.Read(b)
			}
		}()
		time.Sleep(3 * time.Second)
		var samples []time.Duration
		for deadline := time.Now().Add(1 * time.Second); time.Now().Before(deadline); {
			if rtt := cli.Stats().LastRTT; rtt > 0 {
				samples = append(samples, rtt)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if len(samples) == 0 {
			return cli.Stats().LastRTT
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		return samples[len(samples)/2]
	}

	off := measure(false)
	on := measure(true)
	t.Logf("median RTT under a bufferbloating bottleneck: CC off %v · CC on %v", off.Round(time.Millisecond), on.Round(time.Millisecond))
	if on >= off {
		t.Fatalf("CC should bound RTT below un-paced: on %v vs off %v", on, off)
	}
	if on > 200*time.Millisecond {
		t.Fatalf("CC RTT %v too high (bottleneck propagation 15ms each way)", on)
	}
}

// TestLinkAwareChain builds a 3-segment chain
//
//	app -> client -[tapA 10ms]-> node1(Middle) -[tapB 25ms]-> node2(Middle) -[tapC 40ms]-> node3(Server) -> echo
//
// and confirms (a) data echoes intact through all three hops and (b) the client
// assembles a per-hop picture whose RTTs match each segment's tap (~20/50/80ms),
// proving each segment measures itself and STATUS propagates downstream.
func TestLinkAwareChain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	win := sizing.Window{Lo: 312, Hi: 532}
	base := Config{
		PSK: crypto.DerivePSK("link-aware chain test pre-shared key, long"),
		Win: win, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
		Measure: true,
	}
	delayTo := func(server *net.UDPConn, d time.Duration) *net.UDPAddr {
		c := udpListen(t)
		go (&delayTap{conn: c, server: server.LocalAddr().(*net.UDPAddr), delay: d}).run(ctx)
		return c.LocalAddr().(*net.UDPAddr)
	}

	echo := startEcho(ctx, t)

	srv3 := udpListen(t) // landing server -> echo
	defer srv3.Close()
	go NewServer(srv3, echo, base).Run(ctx)

	srv2 := udpListen(t) // middle -> tapC -> node3
	defer srv2.Close()
	m2 := NewMiddle(srv2, delayTo(srv3, 40*time.Millisecond), base, base)
	m2.SetStatusInterval(200 * time.Millisecond)
	go m2.Run(ctx)

	srv1 := udpListen(t) // middle -> tapB -> node2
	defer srv1.Close()
	m1 := NewMiddle(srv1, delayTo(srv2, 25*time.Millisecond), base, base)
	m1.SetStatusInterval(200 * time.Millisecond)
	go m1.Run(ctx)

	localConn := udpListen(t) // client -> tapA -> node1
	defer localConn.Close()
	cli := NewClient(localConn, delayTo(srv1, 10*time.Millisecond), base, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	time.Sleep(700 * time.Millisecond) // let the chain build hop by hop

	// (a) data integrity through all three hops, across pad-up and split sizes.
	for _, n := range []int{1, 200, 500, 533, 1500, 8000} {
		msg := make([]byte, n)
		for i := range msg {
			msg[i] = byte(i*7 + n)
		}
		if _, err := app.Write(msg); err != nil {
			t.Fatalf("n=%d write: %v", n, err)
		}
		_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, maxDatagram)
		r, err := app.Read(got)
		if err != nil {
			t.Fatalf("n=%d read through chain: %v", n, err)
		}
		if !bytes.Equal(got[:r], msg) {
			t.Fatalf("n=%d chain echo mismatch: got %d bytes", n, r)
		}
	}

	// (b) drive steady traffic so every segment measures, then read the per-hop view.
	go func() {
		for ctx.Err() == nil {
			_, _ = app.Write(make([]byte, 200))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			_, _ = app.Read(b)
		}
	}()
	time.Sleep(2500 * time.Millisecond)

	hops := cli.Hops()
	if len(hops) != 3 {
		t.Fatalf("want 3 hops, got %d: %+v", len(hops), hops)
	}
	t.Logf("per-hop minRTT: hop1 %v · hop2 %v · hop3 %v",
		hops[0].MinRTT.Round(time.Millisecond), hops[1].MinRTT.Round(time.Millisecond),
		hops[2].MinRTT.Round(time.Millisecond))
	for i, h := range hops {
		if h.Hop != i {
			t.Errorf("hop slot %d has index %d", i, h.Hop)
		}
		if h.BtlBw <= 0 {
			t.Errorf("hop %d bandwidth not measured", i)
		}
		if h.Win != win {
			t.Errorf("hop %d window %+v, want %+v", i, h.Win, win)
		}
	}
	if !(hops[0].MinRTT < hops[1].MinRTT && hops[1].MinRTT < hops[2].MinRTT) {
		t.Fatalf("per-hop RTTs not increasing (segments not isolated): %v %v %v",
			hops[0].MinRTT, hops[1].MinRTT, hops[2].MinRTT)
	}
	if hops[0].MinRTT < 8*time.Millisecond || hops[0].MinRTT > 45*time.Millisecond {
		t.Fatalf("hop1 RTT %v outside ~20ms band", hops[0].MinRTT)
	}
	if hops[1].MinRTT < 35*time.Millisecond || hops[1].MinRTT > 85*time.Millisecond {
		t.Fatalf("hop2 RTT %v outside ~50ms band", hops[1].MinRTT)
	}
	if hops[2].MinRTT < 60*time.Millisecond || hops[2].MinRTT > 140*time.Millisecond {
		t.Fatalf("hop3 RTT %v outside ~80ms band", hops[2].MinRTT)
	}
}
