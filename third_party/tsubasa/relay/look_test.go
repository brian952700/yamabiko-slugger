// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/calib"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// lookCfg is a configuration under the QUIC look.
func lookCfg() Config {
	cfg := probeCfg()
	cfg.Look, cfg.LookName = "quic", "www.example.org"
	return cfg
}

// lookRig is an echo service behind a server, a client in front of a wireLog,
// and an application socket to the client.
type lookRig struct {
	log    *wireLog
	client *Client
	app    *net.UDPConn
	server *net.UDPAddr
}

func (r *lookRig) echo(t *testing.T, msg []byte) bool {
	t.Helper()
	buf := make([]byte, maxDatagram)
	for try := 0; try < 5; try++ {
		_, _ = r.app.Write(msg)
		_ = r.app.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if n, err := r.app.Read(buf); err == nil && bytes.Equal(buf[:n], msg) {
			return true
		}
	}
	return false
}

func startLookRig(t *testing.T, cliCfg, srvCfg Config, drop func(toClient bool, i int) bool) *lookRig {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	go NewServer(srvConn, startEcho(ctx, t), srvCfg).Run(ctx)
	server := srvConn.LocalAddr().(*net.UDPAddr)
	log := &wireLog{conn: udpListen(t), server: server, drop: drop}
	go log.run(ctx)
	localConn := udpListen(t)
	t.Cleanup(func() { localConn.Close() })
	cli := NewClient(localConn, log.conn.LocalAddr().(*net.UDPAddr), cliCfg, 0)
	startWithin(t, ctx, cli)
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	return &lookRig{log: log, client: cli, app: app, server: server}
}

// startWithin starts a client, and fails the test if the tunnel is not up in a
// few seconds: a client keeps trying for as long as its context lives, so a
// handshake that can never complete would otherwise hang the test, not fail it.
func startWithin(t *testing.T, ctx context.Context, cli *Client) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cli.Start(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("client start: %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("the client's tunnel was not up in 8 seconds")
	}
}

// kind says what a datagram on the wire is, as an observer reads its first
// byte: an Initial packet, a Handshake packet, or a short-header packet.
func kind(d []byte) string {
	switch {
	case len(d) == 0:
		return "empty"
	case d[0]&0xf0 == 0xc0:
		return "initial"
	case d[0]&0xf0 == 0xe0:
		return "handshake"
	case d[0]&0xc0 == 0x40:
		return "short"
	}
	return "other"
}

// Under the look a session opens with a QUIC handshake -- two Initial datagrams
// of a browser's size up, an Initial and a Handshake datagram down -- and every
// datagram after it, either way, is a short-header packet. There is no exchange
// after the handshake: the first datagram that follows carries data. The server
// name is the one asked for, and anyone can read it, as with a browser.
func TestQUICLookOnTheWire(t *testing.T) {
	cfg := lookCfg()
	rig := startLookRig(t, cfg, cfg, nil)
	if !rig.echo(t, []byte("through the look")) {
		t.Fatal("no echo")
	}
	if st := rig.client.Stats(); !st.Secured {
		t.Fatal("the session is not under the post-quantum keys")
	}
	up, down := rig.log.snapshot()
	if len(up) < 3 || len(down) < 3 {
		t.Fatalf("%d datagrams up and %d down", len(up), len(down))
	}
	for i, want := range []string{"initial", "initial"} {
		if kind(up[i]) != want || len(up[i]) != 1250 {
			t.Fatalf("datagram %d up is a %s packet of %d bytes; want an %s packet of 1250", i, kind(up[i]), len(up[i]), want)
		}
	}
	for i, want := range []string{"initial", "handshake"} {
		if kind(down[i]) != want || len(down[i]) != 1250 {
			t.Fatalf("datagram %d down is a %s packet of %d bytes; want a %s packet of 1250", i, kind(down[i]), len(down[i]), want)
		}
	}
	// On having the server's flight a client sends the rest of a QUIC client's
	// handshake: a full datagram that begins with an Initial packet, and a short
	// one that is a Handshake packet. After those, and after the server's two,
	// every datagram is a short-header packet.
	if len(up) < 5 || kind(up[2]) != "initial" || len(up[2]) != 1250 || kind(up[3]) != "handshake" || len(up[3]) > 130 {
		t.Fatalf("after its first flight the client sent a %s packet of %d bytes and a %s packet of %d; want an Initial of 1250 and a short Handshake", kind(up[2]), len(up[2]), kind(up[3]), len(up[3]))
	}
	up = append(up[:2:2], up[4:]...) // the first flight, then the data
	for name, dir := range map[string][][]byte{"up": up[2:], "down": down[2:]} {
		for i, d := range dir {
			if kind(d) != "short" {
				t.Fatalf("datagram %d %s after the handshake is a %s packet (first byte %#02x)", i+2, name, kind(d), d[0])
			}
		}
	}
	hello, _, err := mimic.ReadClientInitial(up[:2])
	if err != nil {
		t.Fatalf("an observer cannot read the flight as a QUIC handshake: %v", err)
	}
	ch, _, err := mimic.ParseClientHello(hello)
	if err != nil || ch.ServerName() != "www.example.org" {
		t.Fatalf("the ClientHello asks for %q (%v)", ch.ServerName(), err)
	}
	// What a client sends is one connection ID throughout, after its first byte.
	id := up[2][1:9]
	for i, d := range up[2:] {
		if !bytes.Equal(d[1:9], id) {
			t.Fatalf("datagram %d up carries another connection ID on the one path", i+2)
		}
	}
	// Nothing on the wire has the plain handshake's or the plain packet's form.
	for _, d := range append(append([][]byte(nil), up...), down...) {
		if len(d) >= 4 && d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 0 {
			t.Fatal("a datagram begins with four zero bytes, as the plain handshake does")
		}
	}
}

// The handshake survives a path that loses datagrams: with the client's whole
// first flight lost, and then the server's ServerHello, the dial still succeeds,
// at the second sending again, not at the timeout.
func TestQUICLookHandshakeIsSentAgain(t *testing.T) {
	cfg := lookCfg()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	log := &wireLog{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), drop: func(toClient bool, i int) bool {
		return (!toClient && i < 2) || (toClient && i == 0) // the first flight up; the first datagram down
	}}
	go log.run(ctx)
	began := time.Now()
	w, l, err := dialHandshake(log.conn.LocalAddr().(*net.UDPAddr), cfg, nil)
	took := time.Since(began)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer w.Close()
	// Sent at 0 (lost), again at 300 ms (answered, the ServerHello lost), again at
	// 900 ms (the answer repeated, whole).
	if took < 850*time.Millisecond || took > 1600*time.Millisecond {
		t.Fatalf("the dial took %v; the answer could first be whole a little after 900 ms", took)
	}
	if !l.Secured() {
		t.Fatal("the session is not under the post-quantum keys")
	}
	time.Sleep(100 * time.Millisecond) // the rest of the client's handshake, which follows the answer
	up, down := log.snapshot()
	if len(up) != 8 {
		t.Fatalf("the client sent %d datagrams, want 8: its flight three times, and the two that end a handshake", len(up))
	}
	if len(down) != 4 || !bytes.Equal(down[0], down[2]) || !bytes.Equal(down[1], down[3]) {
		t.Fatalf("the server sent %d datagrams; want its answer twice, the same bytes", len(down))
	}
}

// With nothing to carry strangers to, a server under the look answers nothing
// that is not a handshake of its own: a flight under another password, a
// client of the plain handshake, datagrams of no form at all.
func TestQUICLookAnswersNothingToStrangers(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 700 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	cfg := lookCfg()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	server := srvConn.LocalAddr().(*net.UDPAddr)

	for name, c := range map[string]Config{
		"another password": func() Config {
			c := lookCfg()
			c.PSK = crypto.DerivePSK("not the server's password, long enough")
			return c
		}(),
		"the plain handshake": probeCfg(),
	} {
		log := &wireLog{conn: udpListen(t), server: server}
		go log.run(ctx)
		_, _, err := dialHandshake(log.conn.LocalAddr().(*net.UDPAddr), c, nil)
		if err == nil || !isTimeout(err) {
			t.Fatalf("%s: dial: %v, want a timeout", name, err)
		}
		if _, down := log.snapshot(); len(down) != 0 {
			t.Fatalf("%s: the server sent %d datagrams", name, len(down))
		}
	}
	probe, err := net.DialUDP("udp", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	rng := mrand.New(mrand.NewPCG(1, 2))
	for _, n := range []int{1, 20, 200, 1200, 1250, 1400} {
		for _, first := range []byte{0x00, 0x41, 0xc3, 0xe3, 0xff} {
			d := make([]byte, n)
			for i := range d {
				d[i] = byte(rng.Uint32())
			}
			d[0] = first
			if _, err := probe.Write(d); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = probe.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := probe.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("the server answered a datagram of no form with %d bytes", n)
	}
}

// A plain server does not answer a client under the look either: the two ends
// must be set alike, and the client says what it waited for.
func TestQUICLookNeedsBothEnds(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 700 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	go NewServer(srvConn, startEcho(ctx, t), probeCfg()).Run(ctx)
	_, _, err := dialHandshake(srvConn.LocalAddr().(*net.UDPAddr), lookCfg(), nil)
	if err == nil || !isTimeout(err) || !strings.Contains(err.Error(), "no answer to the handshake") {
		t.Fatalf("dial: %v", err)
	}
}

// fakeSite answers every datagram of a first flight's size with four of 1000
// bytes, as a site answers a ClientHello with a flight longer than it. got
// counts the datagrams that reached it.
func fakeSite(t *testing.T) (addr *net.UDPAddr, got *atomic.Int64) {
	t.Helper()
	c := udpListen(t)
	t.Cleanup(func() { c.Close() })
	got = new(atomic.Int64)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			got.Add(1)
			if n >= 1000 {
				for i := 0; i < 4; i++ {
					_, _ = c.WriteToUDP(bytes.Repeat([]byte{byte('A' + i)}, 1000), from)
				}
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr), got
}

// With a site to carry them to, a stranger's flight gets the site's answer --
// and no more of it than three times what the stranger sent -- while a client of
// the server's own is served as ever, on the same port.
func TestQUICLookCarriesStrangersToTheSite(t *testing.T) {
	cfg := lookCfg()
	srvCfg := cfg
	site, reached := fakeSite(t)
	srvCfg.LookTarget = site.String()
	rig := startLookRig(t, cfg, srvCfg, nil)
	if !rig.echo(t, []byte("the server's own client")) {
		t.Fatal("no echo")
	}
	// The client's handshake ended with the packets a QUIC client sends on
	// having its server's flight. They are the server's own client's, and none
	// of them is the site's business.
	time.Sleep(150 * time.Millisecond)
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d datagrams of the server's own client went to the site", n)
	}

	// A stranger: a browser-shaped flight under a password the server does not hold.
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewPCG(4, 4))
	_, flight, err := mimic.StartHandshake(tmpl, crypto.DerivePSK("a stranger's password, long enough"), "www.example.org", mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := net.DialUDP("udp", nil, rig.server)
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	sent := 0
	for _, d := range flight {
		if _, err := stranger.Write(d); err != nil {
			t.Fatal(err)
		}
		sent += len(d)
	}
	// The site answers each of the two datagrams with 4000 bytes: 8000 for 2500
	// sent. Seven datagrams fit under three times 2500; the eighth waits.
	got, letters := 0, ""
	buf := make([]byte, 2048)
	_ = stranger.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	for {
		n, err := stranger.Read(buf)
		if err != nil {
			break
		}
		got += n
		letters += string(buf[0])
	}
	if got != 7000 || got > 3*sent {
		t.Fatalf("the stranger got %d bytes (%q) for %d sent; want 7000, the site's answer up to three times what it sent", got, letters, sent)
	}
	if strings.Trim(letters, "ABCD") != "" {
		t.Fatalf("what the stranger got is not the site's: %q", letters)
	}
	// The stranger's later datagrams go to the site too, whatever they are, and
	// make room for what waited.
	if _, err := stranger.Write(append([]byte{0x41}, make([]byte, 399)...)); err != nil {
		t.Fatal(err)
	}
	_ = stranger.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	if n, err := stranger.Read(buf); err != nil || n != 1000 {
		t.Fatalf("after 400 more bytes from the stranger: %d bytes, %v; want the datagram that waited", n, err)
	}
	// And the server's own client is none the worse.
	if !rig.echo(t, []byte("still served")) {
		t.Fatal("the server's own client stopped being served")
	}
	// Nothing of the server's own client went to the site: only the stranger's
	// two datagrams and the one after.
	if n := reached.Load(); n != 3 {
		t.Fatalf("%d datagrams reached the site, want the stranger's 3", n)
	}

	// Some other long-header packet from an address the server has not seen: a
	// first datagram's size is carried to the site, as a connection to it might
	// begin so; less is nobody's first datagram, and is dropped.
	for _, tc := range []struct {
		size int
		want int64
	}{{1200, 4}, {1199, 4}, {300, 4}} {
		other, err := net.DialUDP("udp", nil, rig.server)
		if err != nil {
			t.Fatal(err)
		}
		d := make([]byte, tc.size)
		d[0], d[4] = 0xe3, 1 // a Handshake packet of version 1, out of nowhere
		if _, err := other.Write(d); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
		other.Close()
		if n := reached.Load(); n != tc.want {
			t.Fatalf("after a long-header packet of %d bytes from a new address, %d datagrams had reached the site, want %d", tc.size, n, tc.want)
		}
	}
}

// The look is inside the size budget: with a drop window set, no datagram of
// the session lands in it, whatever the application sends, and data still
// crosses. (The handshake's datagrams are 1250 bytes, above this window.)
func TestQUICLookKeepsOutOfTheDropWindow(t *testing.T) {
	cfg := lookCfg()
	cfg.Win = sizing.Window{Lo: 312, Hi: 532}
	rig := startLookRig(t, cfg, cfg, nil)
	for _, n := range []int{1, 100, 250, 270, 290, 300, 330, 400, 480, 500, 520, 600, 1000, 1300} {
		if !rig.echo(t, bytes.Repeat([]byte{byte(n)}, n)) {
			t.Fatalf("no echo of %d bytes", n)
		}
	}
	up, down := rig.log.snapshot()
	sizes := map[int]bool{}
	for name, dir := range map[string][][]byte{"up": up, "down": down} {
		for i, d := range dir {
			sizes[len(d)] = true
			if len(d) >= 312 && len(d) <= 532 {
				t.Fatalf("datagram %d %s is %d bytes, inside the window 312 to 532", i, name, len(d))
			}
		}
	}
	// The test would prove nothing if every datagram were far from the window:
	// some must sit right above it, where padding put them.
	above := 0
	for s := range sizes {
		if s > 532 && s < 560 {
			above++
		}
	}
	if above == 0 {
		t.Fatalf("no datagram just above the window; sizes seen: %v", sizes)
	}
}

// The look with error correction and with several paths: the session inside is
// the one it always was.
func TestQUICLookWithCorrectionAndPaths(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"error correction": func(c *Config) { c.FEC = FECConfig{Enabled: true, MaxGen: 8, MinRedundancy: 2} },
		"four paths":       func(c *Config) { c.Paths = 4 },
	} {
		cfg := lookCfg()
		change(&cfg)
		srv := cfg
		srv.Paths = 0
		ctx, cancel := context.WithCancel(context.Background())
		srvConn := udpListen(t)
		go NewServer(srvConn, startEcho(ctx, t), srv).Run(ctx)
		localConn := udpListen(t)
		cli := NewClient(localConn, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0)
		startWithin(t, ctx, cli)
		app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		rig := &lookRig{client: cli, app: app}
		for n := 0; n < 20; n++ {
			if !rig.echo(t, bytes.Repeat([]byte{byte(n)}, 50+n*40)) {
				t.Fatalf("%s: no echo of datagram %d", name, n)
			}
		}
		if name == "four paths" {
			if got := len(cli.Paths()); got != 4 {
				t.Fatalf("the session has %d paths, want 4", got)
			}
		}
		app.Close()
		cancel()
		srvConn.Close()
		localConn.Close()
	}
}

// Each client of a server with keys of their own is served under its key.
func TestQUICLookWithPeers(t *testing.T) {
	alice := crypto.DerivePSK("alice's own password, long enough")
	bob := crypto.DerivePSK("bob's own password, long enough")
	srvCfg := lookCfg()
	srvCfg.PSK = nil
	srvCfg.Peers = []Peer{{Name: "alice", PSK: alice}, {Name: "bob", PSK: bob}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	logs := &syncBuffer{}
	srvCfg.Logger = log.New(logs, "", 0)
	go NewServer(srvConn, startEcho(ctx, t), srvCfg).Run(ctx)
	for _, who := range []struct {
		name string
		psk  []byte
	}{{"alice", alice}, {"bob", bob}, {"alice", alice}} {
		cfg := lookCfg()
		cfg.PSK = who.psk
		localConn := udpListen(t)
		t.Cleanup(func() { localConn.Close() })
		cli := NewClient(localConn, srvConn.LocalAddr().(*net.UDPAddr), cfg, 0)
		startWithin(t, ctx, cli)
		app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { app.Close() })
		rig := &lookRig{client: cli, app: app}
		if !rig.echo(t, []byte("from "+who.name)) {
			t.Fatalf("%s: no echo", who.name)
		}
	}
	all := logs.String()
	if strings.Count(all, `(peer "alice")`) != 2 || strings.Count(all, `(peer "bob")`) != 1 {
		t.Fatalf("the server's log does not name each client's session by its key:\n%s", all)
	}
}

func TestQUICLookConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"the look and the obfuscation": {func(c *Config) { c.Obfs = true }, "takes the obfuscation's place"},
		"a look that is not one":       {func(c *Config) { c.Look = "http" }, "invalid look"},
		"a name without the look":      {func(c *Config) { c.Look = "" }, "without the look"},
	} {
		cfg := lookCfg()
		tc.change(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want an error containing %q", name, err, tc.want)
		}
	}
	// Under TCP headers the look takes the form a TCP flow opens with, and the
	// configuration that names it for UDP stands for both wires of "auto".
	for _, transport := range []string{"faketcp", "auto"} {
		cfg := lookCfg()
		cfg.Transport = transport
		if err := cfg.Validate(); err != nil {
			t.Errorf("the look with the %s transport: %v", transport, err)
		}
	}
	if err := lookCfg().Validate(); err != nil {
		t.Fatalf("the look's own configuration: %v", err)
	}
	// A client needs the name to ask for; a server does not.
	cfg := lookCfg()
	cfg.LookName = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a server's configuration, without a name: %v", err)
	}
	local := udpListen(t)
	defer local.Close()
	startCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	err := NewClient(local, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, cfg, 0).Start(startCtx)
	if err == nil || !strings.Contains(err.Error(), "server name") {
		t.Fatalf("a client without a name to ask for: %v", err)
	}
	// And a dial that did not come by way of a client's start says so itself, at
	// once, rather than send a handshake that asks for nothing.
	began := time.Now()
	if _, _, err := dialHandshake(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, cfg, nil); err == nil || !strings.Contains(err.Error(), "server name") || time.Since(began) > time.Second {
		t.Fatalf("a dial without a name to ask for: %v, after %v", err, time.Since(began))
	}
	// The look's bytes are in the size budget where the obfuscation's seventeen
	// were, and each end counts its own: a client's packets carry a connection ID
	// and a server's none.
	if c, s := lookCfg().wireOverhead(false), lookCfg().wireOverhead(true); c != 9 || s != 1 {
		t.Fatalf("the look takes %d bytes of a client's datagram and %d of a server's, want 9 and 1", c, s)
	}
	plain := probeCfg()
	plain.Obfs = true
	if c, s := plain.wireOverhead(false), plain.wireOverhead(true); c != 17 || s != 17 {
		t.Fatalf("the obfuscation takes %d and %d bytes, want 17 at both ends", c, s)
	}
}

// A peer with the right password and no protocol version in common is told so
// through the look as well: the answer is a handshake's answer, the client's
// error names the reason, and it does not wait out a timeout.
func TestQUICLookPeerWithNoCommonVersionIsToldSo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var srvLog syncBuffer
	scfg := lookCfg()
	scfg.Logger = log.New(&srvLog, "", 0)
	srvConn := udpListen(t)
	defer srvConn.Close()
	srv := NewServer(srvConn, startEcho(ctx, t), scfg)
	srv.keys.look.Responder().Speak(2, 2) // a server that has stopped speaking version 1
	go srv.Run(ctx)
	began := time.Now()
	_, _, err := dialHandshake(srvConn.LocalAddr().(*net.UDPAddr), lookCfg(), nil)
	if err == nil || !strings.Contains(err.Error(), "the peer speaks 2 to 2") {
		t.Fatalf("dial: %v; want an error naming the versions the server speaks", err)
	}
	// Told by the server's first answer: before the client would have sent its
	// flight a second time, 300 ms in.
	if took := time.Since(began); took > 250*time.Millisecond {
		t.Fatalf("the client learned it after %v: not from the server's first answer", took)
	}
	if got := srvLog.String(); !strings.Contains(got, "the peer speaks 1 to 1") {
		t.Errorf("server log does not name the reason:\n%s", got)
	}
}

// A key the server refuses is a tripwire under the look too: a handshake under
// it gets no answer, and the log says who and why.
func TestQUICLookRefusedKeyGetsNoAnswer(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 700 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gone := crypto.DerivePSK("a password that was given up, long enough")
	var srvLog syncBuffer
	scfg := lookCfg()
	scfg.Peers = []Peer{{Name: "old-laptop", PSK: gone, Refuse: "this key was replaced on the 3rd"}}
	scfg.Logger = log.New(&srvLog, "", 0)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), scfg).Run(ctx)
	ccfg := lookCfg()
	ccfg.PSK = gone
	wlog := &wireLog{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr)}
	go wlog.run(ctx)
	if _, _, err := dialHandshake(wlog.conn.LocalAddr().(*net.UDPAddr), ccfg, nil); err == nil || !isTimeout(err) {
		t.Fatalf("dial under a refused key: %v, want a timeout", err)
	}
	if _, down := wlog.snapshot(); len(down) != 0 {
		t.Fatalf("the server sent %d datagrams to a refused key", len(down))
	}
	if got := srvLog.String(); !strings.Contains(got, `peer "old-laptop"`) || !strings.Contains(got, "this key was replaced on the 3rd") {
		t.Errorf("server log does not say who and why:\n%s", got)
	}
	// The shared key is served as ever.
	if w, _, err := dialHandshake(srvConn.LocalAddr().(*net.UDPAddr), lookCfg(), nil); err != nil {
		t.Fatalf("the shared key beside a refused one: %v", err)
	} else {
		w.Close()
	}
}

// Under the look a session is made by its handshake flight and no other way: a
// plain handshake-init, wrapped as a data packet by someone who holds the
// password, is not answered.
func TestQUICLookTakesNoPlainHandshakeInside(t *testing.T) {
	cfg := lookCfg()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	init, err := crypto.NewInitiator(cfg.PSK)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(mimic.NewDataShaper(cfg.PSK, true).Wrap(hello)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := c.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("a plain handshake inside a data packet was answered with %d bytes", n)
	}
}

// stubWire is a wire that hands out what it is given, in order.
type stubWire struct {
	in  [][]byte
	out [][]byte
}

func (w *stubWire) Read(p []byte) (int, error) {
	if len(w.in) == 0 {
		return 0, context.DeadlineExceeded
	}
	n := copy(p, w.in[0])
	w.in = w.in[1:]
	return n, nil
}
func (w *stubWire) Write(p []byte) (int, error) {
	w.out = append(w.out, append([]byte(nil), p...))
	return len(p), nil
}
func (w *stubWire) SetReadDeadline(time.Time) error { return nil }
func (w *stubWire) Close() error                    { return nil }

// A client's socket under the look passes over what is not a data packet -- a
// late copy of the handshake's answer, a stray -- and hands on the next that is.
func TestShapedWirePassesOverWhatIsNotData(t *testing.T) {
	psk := crypto.DerivePSK("shaped wire password, long enough")
	server := mimic.NewDataShaper(psk, false)
	pkt := append(make([]byte, 12), bytes.Repeat([]byte{7}, 40)...)
	pkt[3] = 9 // a session id
	late := append([]byte{0xc3, 0, 0, 0, 1}, make([]byte, 1245)...)
	stub := &stubWire{in: [][]byte{late, {0x41, 1, 2}, nil, server.Wrap(pkt)}}
	w := &shapedWire{c: stub, s: mimic.NewDataShaper(psk, true)}
	buf := make([]byte, 2048)
	n, err := w.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("read %d bytes, %v; want the data packet after three datagrams that are not", n, err)
	}
	if _, err := w.Read(buf); err == nil {
		t.Fatal("a second packet out of nothing")
	}
	if _, err := w.Write(pkt); err != nil || len(stub.out) != 1 || len(stub.out[0]) != len(pkt)+9 {
		t.Fatalf("write: %v, %d datagrams", err, len(stub.out))
	}
	if got, err := server.Unwrap(stub.out[0]); err != nil || !bytes.Equal(got, pkt) {
		t.Fatalf("what the wire wrote is not the packet as a server reads it: %v", err)
	}
}

func TestUnmappedAddresses(t *testing.T) {
	mapped := netip.MustParseAddrPort("[::ffff:198.51.100.7]:4433")
	if got := unmapped(mapped); got != netip.MustParseAddrPort("198.51.100.7:4433") {
		t.Fatalf("%v unmapped is %v", mapped, got)
	}
	for _, a := range []string{"198.51.100.7:4433", "[2001:db8::7]:4433"} {
		if got := unmapped(netip.MustParseAddrPort(a)); got.String() != a {
			t.Fatalf("%s unmapped is %v", a, got)
		}
	}
}

// What a server announces under the look is what it announces without it: one
// that was not told to take streams does not say it does, and one that was,
// does. A client decides by this whether to send streams at all.
func TestQUICLookAnnouncesWhatTheServerDoes(t *testing.T) {
	for _, streams := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		scfg := lookCfg()
		scfg.Streams = streams
		srvConn := udpListen(t)
		go NewServer(srvConn, startEcho(ctx, t), scfg).Run(ctx)
		w, l, err := dialHandshake(srvConn.LocalAddr().(*net.UDPAddr), lookCfg(), nil)
		if err != nil {
			t.Fatalf("streams %v: dial: %v", streams, err)
		}
		if got := l.Has(crypto.CapStream); got != streams {
			t.Errorf("a server with streams %v: the session says %v", streams, got)
		}
		if !l.Has(crypto.CapPQ) {
			t.Errorf("streams %v: the session does not have the post-quantum capability", streams)
		}
		w.Close()
		cancel()
		srvConn.Close()
	}
}

// The headline of this project holds under the look: a path drops datagrams of
// 340 to 540 bytes and the client is not told; it finds the range to the byte by
// probing, both ends shape what they send out of it, and a datagram whose
// natural size falls inside it crosses. The probes are datagrams of exact
// lengths, so this is also the proof that each end counts the look's bytes as
// they are on its own packets: a byte off, and the edges found would be a byte
// off too.
func TestQUICLookCalibratesTheDropWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const dropLo, dropHi = 340, 540
	cfg := Config{
		PSK:       crypto.DerivePSK("look calibration test pre-shared key, long"),
		MaxWire:   1452,
		Policy:    sizing.Auto,
		Idle:      30 * time.Second,
		Calibrate: true,
		Calib:     calib.Settings{RoundTimeout: 80 * time.Millisecond, Interval: time.Hour},
		Look:      "quic",
		LookName:  "www.example.org",
	}
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	tap := &blackholeTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), dropLo: dropLo, dropHi: dropHi}
	go tap.run(ctx)
	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tap.conn.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)

	var win sizing.Window
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if win = cli.CurrentWindow(); win.Hi >= win.Lo && win.Hi > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if win.Lo != dropLo || win.Hi != dropHi {
		t.Fatalf("found the window [%d,%d] under the look, the path's is [%d,%d]", win.Lo, win.Hi, dropLo, dropHi)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	rig := &lookRig{client: cli, app: app}
	before := tap.droppedCount()
	for _, n := range []int{280, 300, 320, 400, 480, 500, 510} { // natural sizes in and around the window, either way
		if !rig.echo(t, bytes.Repeat([]byte("Q"), n)) {
			t.Fatalf("a payload of %d bytes does not cross after calibration", n)
		}
	}
	if lost := tap.droppedCount() - before; lost != 0 {
		t.Fatalf("%d datagrams fell in the window after it was found", lost)
	}
}

// A node under the look is probed by the look's handshake: reachable with the
// right password and name, and silent to the wrong password as to anyone.
func TestProbeUnderTheQUICLook(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 700 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := lookCfg()
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	addr := srvConn.LocalAddr().String()
	took, err := Probe(ctx, addr, cfg, "udp", nil)
	if err != nil || took < 0 || took > 250*time.Millisecond { // on a coarse clock a handshake over the loopback can take no time at all
		t.Fatalf("probe of a node under the look: %v after %v", err, took)
	}
	wrong := cfg
	wrong.PSK = crypto.DerivePSK("not this node's password, long enough")
	if _, err := Probe(ctx, addr, wrong, "udp", nil); err == nil {
		t.Fatal("a probe with the wrong password succeeded")
	}
	// A plain probe of a node under the look gets no answer either: the node's
	// entry must say which look it has.
	plain := probeCfg()
	plain.PSK = cfg.PSK
	pctx, stop := context.WithTimeout(ctx, 700*time.Millisecond)
	defer stop()
	if _, err := Probe(pctx, addr, plain, "udp", nil); err == nil {
		t.Fatal("a plain probe of a node under the look succeeded")
	}
}

// socketTap stands between a client and a server and keeps, for each socket of
// the client's, the datagrams that crossed each way: a client with several
// paths has a socket for each.
type socketTap struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	mu     sync.Mutex
	flows  map[string]*socketFlow
}

type socketFlow struct {
	up, down [][]byte
	out      *net.UDPConn
}

func newSocketTap(t *testing.T, server *net.UDPAddr) *socketTap {
	t.Helper()
	p := &socketTap{conn: udpListen(t), server: server, flows: map[string]*socketFlow{}}
	t.Cleanup(func() {
		p.conn.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, f := range p.flows {
			f.out.Close()
		}
	})
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := p.conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			d := append([]byte(nil), buf[:n]...)
			p.mu.Lock()
			f := p.flows[from.String()]
			if f == nil {
				out, err := net.DialUDP("udp", nil, p.server)
				if err != nil {
					p.mu.Unlock()
					return
				}
				f = &socketFlow{out: out}
				p.flows[from.String()] = f
				go func(f *socketFlow, from *net.UDPAddr) {
					buf := make([]byte, 2048)
					for {
						n, err := f.out.Read(buf)
						if err != nil {
							return
						}
						d := append([]byte(nil), buf[:n]...)
						p.mu.Lock()
						f.down = append(f.down, d)
						p.mu.Unlock()
						_, _ = p.conn.WriteToUDP(d, from)
					}
				}(f, from)
			}
			f.up = append(f.up, d)
			p.mu.Unlock()
			_, _ = f.out.Write(d)
		}
	}()
	return p
}

// Under the look every path of a session opens as a connection does. The
// session's further paths are sockets of their own, and each begins with a
// client's first flight, is answered with a server's, and only then carries the
// session's packets; none begins with data. The server has made one session of
// it all.
func TestQUICLookFurtherPathsOpenWithAHandshake(t *testing.T) {
	cfg := lookCfg()
	cfg.Paths = 3
	srvCfg := cfg
	srvCfg.Paths = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn := udpListen(t)
	defer srvConn.Close()
	srv := NewServer(srvConn, startEcho(ctx, t), srvCfg)
	go srv.Run(ctx)
	tap := newSocketTap(t, srvConn.LocalAddr().(*net.UDPAddr))
	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tap.conn.LocalAddr().(*net.UDPAddr), cfg, 0)
	startWithin(t, ctx, cli)
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	rig := &lookRig{client: cli, app: app}
	for n := 0; n < 30; n++ {
		if !rig.echo(t, bytes.Repeat([]byte{byte(n)}, 100+n*30)) {
			t.Fatalf("no echo of datagram %d", n)
		}
	}
	if got := len(cli.Paths()); got != 3 {
		t.Fatalf("the session has %d paths, want 3", got)
	}
	if n := sessionCount(srv); n != 1 {
		t.Fatalf("the server has %d sessions; the further paths' handshakes make none", n)
	}
	tap.mu.Lock()
	defer tap.mu.Unlock()
	if len(tap.flows) != 3 {
		t.Fatalf("the client used %d sockets, want 3", len(tap.flows))
	}
	carried := 0
	for from, f := range tap.flows {
		if len(f.up) < 4 || len(f.down) < 2 {
			t.Fatalf("socket %s: %d datagrams up and %d down; want a handshake at the least", from, len(f.up), len(f.down))
		}
		// Up: the first flight, then the two that end a handshake, then data if
		// the path has carried any.
		for i, want := range []string{"initial", "initial", "initial", "handshake"} {
			if kind(f.up[i]) != want {
				t.Fatalf("socket %s: datagram %d up is a %s packet; want %s, as a connection opens", from, i, kind(f.up[i]), want)
			}
		}
		if kind(f.down[0]) != "initial" || kind(f.down[1]) != "handshake" {
			t.Fatalf("socket %s: the server's first datagrams are %s and %s packets", from, kind(f.down[0]), kind(f.down[1]))
		}
		for i, d := range f.up[4:] {
			if kind(d) != "short" {
				t.Fatalf("socket %s: datagram %d up, after the handshake, is a %s packet", from, i+4, kind(d))
			}
		}
		if len(f.up) > 4 {
			carried++
			// The connection ID in the server's answer is the one this socket's
			// data packets then carry.
			h, err := mimic.ParseInitialHeader(f.down[0])
			if err != nil || !bytes.Equal(h.SCID, f.up[4][1:9]) {
				t.Fatalf("socket %s: the server's connection ID %x, the data packets' %x (%v)", from, h.SCID, f.up[4][1:9], err)
			}
		}
	}
	if carried == 0 {
		t.Fatal("no socket carried the session's packets")
	}
}

// overUDP gives the fake-TCP dialer a UDP socket for the length of a test: what
// the look does on a wire of segments does not depend on the TCP headers under
// it, and raw sockets are not to be had in a test.
func overUDP(t *testing.T) {
	t.Helper()
	old := dialFakeTCPWire
	dialFakeTCPWire = func(server *net.UDPAddr, _ time.Duration, _ uint32) (wireConn, error) {
		return net.DialUDP("udp", nil, server)
	}
	t.Cleanup(func() { dialFakeTCPWire = old })
}

// record reports whether a segment is one TLS record of the given type and no
// more.
func oneRecord(d []byte, typ byte) bool {
	return len(d) > 5 && d[0] == typ && d[1] == 3 && int(d[3])<<8|int(d[4]) == len(d)-5
}

// Under TCP headers a look opens the flow as a browser's TLS handshake: the
// hello in two segments, the server's answer beginning with its ServerHello, a
// segment from the client with a ChangeCipherSpec and a Finished, and after
// that every segment, either way, one application-data record. Nothing has the
// plain handshake's form or the obfuscation's, and the session has its
// post-quantum keys from the handshake.
func TestLookOverSegments(t *testing.T) {
	overUDP(t)
	for _, look := range []string{"quic", "tls"} {
		cfg := lookCfg()
		cfg.Look, cfg.Transport = look, "faketcp"
		rig := startLookRig(t, cfg, cfg, nil)
		for n := 0; n < 10; n++ {
			if !rig.echo(t, bytes.Repeat([]byte{byte(n)}, 60+n*130)) {
				t.Fatalf("look %q: no echo of datagram %d", look, n)
			}
		}
		if st := rig.client.Stats(); !st.Secured {
			t.Fatalf("look %q: the session is not under the post-quantum keys", look)
		}
		up, down := rig.log.snapshot()
		if len(up) < 5 || len(down) < 3 {
			t.Fatalf("look %q: %d segments up and %d down", look, len(up), len(down))
		}
		// Up: the hello's two segments, which together are one handshake record.
		hello := append(append([]byte(nil), up[0]...), up[1]...)
		if len(up[0]) != mimic.TLSSegment || !oneRecord(hello, 22) || hello[5] != 1 {
			t.Fatalf("look %q: the client's first two segments (%d and %d bytes) are not a hello cut in two", look, len(up[0]), len(up[1]))
		}
		ch, _, err := mimic.ParseClientHello(hello[5:])
		if err != nil || ch.ServerName() != "www.example.org" {
			t.Fatalf("look %q: the hello asks for %q (%v)", look, ch.ServerName(), err)
		}
		// Down: the answer begins with a ServerHello record; its segments are full
		// but the last. Then the client's ChangeCipherSpec and Finished.
		if down[0][0] != 22 || down[0][1] != 3 || down[0][5] != 2 || len(down[0]) != mimic.TLSSegment {
			t.Fatalf("look %q: the server's first segment (%d bytes, first byte %#02x) does not begin an answer", look, len(down[0]), down[0][0])
		}
		if up[2][0] != 20 || len(up[2]) != 6+5+53 {
			t.Fatalf("look %q: the client's third segment is %d bytes beginning %#02x; want a ChangeCipherSpec and a Finished", look, len(up[2]), up[2][0])
		}
		// After the handshake: one application-data record to a segment.
		answer := 0
		for answer < len(down) && !oneRecord(down[answer], 23) {
			answer++
		}
		if answer < 2 || answer > 8 {
			t.Fatalf("look %q: the server's answer is %d segments", look, answer)
		}
		for name, dir := range map[string][][]byte{"up": up[3:], "down": down[answer:]} {
			for i, d := range dir {
				if !oneRecord(d, 23) {
					t.Fatalf("look %q: segment %d %s after the handshake is not one application-data record (%d bytes beginning %x)", look, i, name, len(d), d[:5])
				}
			}
		}
		for _, d := range append(append([][]byte(nil), up...), down...) {
			if len(d) >= 4 && d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 0 {
				t.Fatalf("look %q: a segment begins with four zero bytes, as the plain handshake does", look)
			}
		}
	}
}

// The hello over segments is sent again when it is not answered, and answered
// again when it comes again: with the client's first hello lost and then the
// first segment of the server's answer, the session is still made.
func TestLookOverSegmentsSurvivesLoss(t *testing.T) {
	overUDP(t)
	cfg := lookCfg()
	cfg.Transport = "faketcp"
	rig := startLookRig(t, cfg, cfg, func(toClient bool, i int) bool {
		return (!toClient && i < 2) || (toClient && i == 0) // the first hello; the first segment of the first answer
	})
	if !rig.echo(t, []byte("after two losses")) {
		t.Fatal("no echo")
	}
}

// A server whose wire is segments answers nothing that is not a hello under one
// of its passwords: there is no TCP under the headers to carry a stranger to a
// site with.
func TestLookOverSegmentsAnswersNothingToStrangers(t *testing.T) {
	overUDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := lookCfg()
	cfg.Transport = "faketcp"
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	_, hello, err := mimic.StartTLSSegments(tmpl, crypto.DerivePSK("a stranger's password, long enough"), "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, seg := range append(hello, []byte("GET / HTTP/1.1\r\n\r\n"), bytes.Repeat([]byte{0x17, 3, 3}, 100)) {
		if _, err := c.Write(seg); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := c.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("the server sent a stranger %d bytes", n)
	}
}
