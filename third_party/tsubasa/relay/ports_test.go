// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// portNet stands between a client and a server that listens on several ports,
// as the network does. The client reaches a public port, and behind it its
// flow has a socket of its own to the server's port of the same place in the
// set: the server sees a flow for each pair of the client's ports and its own.
// Each flow loses a fraction of its datagrams on the way out and another on
// the way back, as out and back say of it: the lot it drew.
type portNet struct {
	pub       []*net.UDPConn // what the client takes for the server's ports
	server    []*net.UDPAddr // the server's own
	out, back func(f *netFlow) float64

	mu    sync.Mutex
	rng   *rand.Rand
	flows map[string]*netFlow
	order []*netFlow
}

type netFlow struct {
	n        int // in the order flows first appeared
	client   *net.UDPAddr
	pub      int // which public port it came to
	up       *net.UDPConn
	sentUp   int // datagrams the client put on it
	sentDown int // and the server
}

func newPortNet(t *testing.T, server []*net.UDPAddr) *portNet {
	pn := &portNet{server: server, rng: rand.New(rand.NewSource(7)), flows: make(map[string]*netFlow)}
	for range server {
		pn.pub = append(pn.pub, udpListen(t))
	}
	return pn
}

// ports is the public ports, as a server behind the net would name them.
func (pn *portNet) ports() []uint16 {
	out := make([]uint16, len(pn.pub))
	for i, c := range pn.pub {
		out[i] = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	return out
}

func (pn *portNet) lost(p float64) bool {
	pn.mu.Lock()
	defer pn.mu.Unlock()
	return pn.rng.Float64() < p
}

func (pn *portNet) run(ctx context.Context, t *testing.T) {
	for j, c := range pn.pub {
		go func(j int, c *net.UDPConn) {
			defer c.Close()
			buf := make([]byte, maxDatagram)
			for ctx.Err() == nil {
				_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					continue
				}
				key := fmt.Sprintf("%v/%d", from, j)
				pn.mu.Lock()
				f := pn.flows[key]
				if f == nil {
					up, derr := net.DialUDP("udp", nil, pn.server[j])
					if derr != nil {
						pn.mu.Unlock()
						t.Errorf("net: %v", derr)
						return
					}
					f = &netFlow{n: len(pn.order), client: from, pub: j, up: up}
					pn.flows[key] = f
					pn.order = append(pn.order, f)
					go pn.down(ctx, c, f)
				}
				f.sentUp++
				pn.mu.Unlock()
				if !pn.lost(pn.out(f)) {
					_, _ = f.up.Write(buf[:n])
				}
			}
		}(j, c)
	}
}

func (pn *portNet) down(ctx context.Context, pub *net.UDPConn, f *netFlow) {
	defer f.up.Close()
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = f.up.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := f.up.Read(buf) // a connected socket: only what the server sends from the port this flow came to
		if err != nil {
			continue
		}
		pn.mu.Lock()
		f.sentDown++
		pn.mu.Unlock()
		if !pn.lost(pn.back(f)) {
			_, _ = pub.WriteToUDP(buf[:n], f.client)
		}
	}
}

// busiest is the flow that carried most each way since the counts given, and
// the counts as they are now.
func (pn *portNet) busiest(upWas, downWas []int) (up, down *netFlow, upNow, downNow []int) {
	pn.mu.Lock()
	defer pn.mu.Unlock()
	mostUp, mostDown := -1, -1
	for i, f := range pn.order {
		upNow, downNow = append(upNow, f.sentUp), append(downNow, f.sentDown)
		du, dd := f.sentUp, f.sentDown
		if i < len(upWas) {
			du, dd = du-upWas[i], dd-downWas[i]
		}
		if du > mostUp {
			mostUp, up = du, f
		}
		if dd > mostDown {
			mostDown, down = dd, f
		}
	}
	return up, down, upNow, downNow
}

func newPortSet(t *testing.T, n int) *PortSet {
	set := &PortSet{via: make(map[netip.AddrPort]portVia)}
	for i := 0; i < n; i++ {
		set.socks = append(set.socks, udpListen(t))
	}
	t.Cleanup(func() { set.Close() })
	return set
}

func (p *PortSet) addrs() []*net.UDPAddr {
	out := make([]*net.UDPAddr, len(p.socks))
	for i, c := range p.socks {
		out[i] = c.LocalAddr().(*net.UDPAddr)
	}
	return out
}

// stoppedBeforeCleanup stops cli, and waits for it, before the cleanups
// registered before this one: those that put back what quickTrials and the
// like changed, which its goroutines read.
func stoppedBeforeCleanup(t *testing.T, cancel context.CancelFunc, cli *Client) {
	t.Cleanup(func() {
		cancel()
		cli.Wait()
	})
}

// quickTrials makes a client try flows as fast as a test needs.
func quickTrials(t *testing.T) {
	first, most, every, settle := tryFirst, tryMost, tryEvery, trySettle
	tryFirst, tryMost, tryEvery, trySettle = 300*time.Millisecond, time.Second, 100*time.Millisecond, 1500*time.Millisecond
	t.Cleanup(func() { tryFirst, tryMost, tryEvery, trySettle = first, most, every, settle })
}

// A client of a server with several ports finds, for each way, a flow that
// loses little, and each end keeps to its own. The flow the session is made
// on loses three packets in ten each way; of the others, which are drawn by
// their ports, half lose little on the way out and a third on the way back,
// the one having nothing to do with the other. Nothing is configured but the
// server's ports: the client has one path.
func TestAClientFindsTheFlowThatLosesLeastEachWay(t *testing.T) {
	quickTrials(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	cfg.judgeOn = 150
	var logged syncBuffer
	cfg.Logger = log.New(&logged, "", log.Lmicroseconds)
	defer func() {
		if t.Failed() {
			t.Log("\n" + logged.String())
		}
	}()
	set := newPortSet(t, 6)
	pn := newPortNet(t, set.addrs())
	goodOut := func(f *netFlow) bool { return f.n > 0 && (f.client.Port^int(pn.ports()[f.pub]))&2 == 0 }
	goodBack := func(f *netFlow) bool { return f.n > 0 && (f.client.Port+int(pn.ports()[f.pub]))%3 == 0 }
	pn.out = func(f *netFlow) float64 {
		if goodOut(f) {
			return 0.02
		}
		return 0.30
	}
	pn.back = func(f *netFlow) float64 {
		if goodBack(f) {
			return 0.02
		}
		return 0.30
	}
	pn.run(ctx, t)
	srv := NewServer(set, startEcho(ctx, t), cfg)
	srv.sayPorts = pn.ports()
	go srv.Run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, pn.pub[0].LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	stoppedBeforeCleanup(t, cancel, cli)
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	var mu sync.Mutex
	echoed := make(map[uint32]bool)
	go func() {
		buf := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && n >= 4 {
				mu.Lock()
				echoed[binary.BigEndian.Uint32(buf[:4])] = true
				mu.Unlock()
			}
		}
	}()
	var seq uint32
	second := func() (first uint32) { // a second of echo traffic, 300 datagrams
		first = seq
		for end := time.Now().Add(time.Second); time.Now().Before(end); {
			msg := make([]byte, 200)
			binary.BigEndian.PutUint32(msg, seq)
			seq++
			_, _ = app.Write(msg)
			time.Sleep(3300 * time.Microsecond)
		}
		return first
	}

	// look is a second of traffic and the flows that carried most of it each
	// way. A flow that did is in use, and a flow in use is never exchanged
	// for another: it still carries something the second after.
	var upWas, downWas []int
	var used []*netFlow
	look := func() (up, down *netFlow) {
		second()
		before := append([]int(nil), upWas...)
		beforeDown := append([]int(nil), downWas...)
		up, down, upWas, downWas = pn.busiest(upWas, downWas)
		for _, f := range used {
			if upWas[f.n] == before[f.n] && downWas[f.n] == beforeDown[f.n] {
				t.Fatalf("flow %d carried most of a second's traffic one way, and nothing either way in the next: a flow in use was exchanged", f.n)
			}
		}
		used = []*netFlow{up, down}
		return up, down
	}
	// A flow that loses little on the way back is one draw in three, and a
	// flow is tried every four or five seconds: in a minute some fourteen
	// are, and none of them was such a flow once in two or three hundred
	// runs (300.02's release test was that run: the fourteenth was the
	// first). Two minutes leave that chance at two in a hundred thousand,
	// and cost nothing where the flow is found sooner.
	held, took := 0, 0
	for held < 3 {
		if took++; took > 120 {
			up, down, _, _ := pn.busiest(upWas, downWas)
			t.Fatalf("after two minutes the client sends most on flow %d (loses little on the way out: %v) and the server on flow %d (on the way back: %v); %d flows were tried",
				up.n, goodOut(up), down.n, goodBack(down), len(upWas))
		}
		if up, down := look(); goodOut(up) && goodBack(down) {
			held++
		} else {
			held = 0
		}
	}
	// Found, and kept, while the client goes on trying others: ten seconds on,
	// each end still sends on a flow that loses little its way, and what
	// crosses loses what such flows lose.
	for i := 0; i < 10; i++ {
		if up, down := look(); !goodOut(up) || !goodBack(down) {
			cli.mu.Lock()
			l := cli.link
			cli.mu.Unlock()
			var at []string
			srv.mu.Lock()
			for _, ss := range srv.sessions {
				at = append(at, fmt.Sprintf("%+v", ss.link.Paths()))
			}
			srv.mu.Unlock()
			pn.mu.Lock()
			var flows []string
			for _, f := range pn.order {
				flows = append(flows, fmt.Sprintf("%d: from %d to port %d, up %d down %d", f.n, f.client.Port, pn.pub[f.pub].LocalAddr().(*net.UDPAddr).Port, f.sentUp, f.sentDown))
			}
			pn.mu.Unlock()
			t.Fatalf("%d s after they were found, the client sends most on flow %d (loses little on the way out: %v) and the server on flow %d (on the way back: %v)\nclient: %+v\nserver: %v\nflows: %v",
				i+1, up.n, goodOut(up), down.n, goodBack(down), l.Paths(), at, strings.Join(flows, " | "))
		}
	}
	// And across a pause. With nothing crossing, nothing says which flows the
	// ends use but what they used last: those are the ones the traffic comes
	// back to, and none of them has been exchanged meanwhile.
	time.Sleep(4 * time.Second)
	for i := 0; i < 5; i++ {
		if up, down := look(); !goodOut(up) || !goodBack(down) {
			t.Fatalf("%d s after a pause of 4 s, the client sends most on flow %d (loses little on the way out: %v) and the server on flow %d (on the way back: %v)",
				i+1, up.n, goodOut(up), down.n, goodBack(down))
		}
	}
	first := second()
	last := second()
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	got := 0
	for i := first; i < last; i++ {
		if echoed[i] {
			got++
		}
	}
	mu.Unlock()
	if share := float64(got) / float64(last-first); share < 0.90 {
		t.Errorf("on the flows it found, %.0f%% of the datagrams came back: two flows losing 2%% should give 96", 100*share)
	}
	up, down, _, _ := pn.busiest(upWas, downWas)
	ports := map[int]bool{}
	pn.mu.Lock()
	for _, f := range pn.order {
		ports[f.pub] = true
	}
	tried := len(pn.order)
	pn.mu.Unlock()
	if len(ports) < 2 {
		t.Errorf("every flow went to one of the server's %d ports", len(pn.pub))
	}
	t.Logf("found after %d s and %d flows: the client sends on flow %d, the server on flow %d; %.0f%% of the last second's datagrams came back",
		took, tried, up.n, down.n, 100*float64(got)/float64(last-first))
}

// A client of a server with one port, told so, makes no flows but the ones
// its paths gave it.
func TestAClientOfAServerWithOnePortTriesNoOther(t *testing.T) {
	quickTrials(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	cfg.judgeOn = 150
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	tap := &flowTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), rng: rand.New(rand.NewSource(1)),
		flows: make(map[string]*tapFlow), loss: func(int) float64 { return 0 }}
	go tap.run(ctx, t)
	app, cli := startClient(t, ctx, tap.conn, cfg)
	stoppedBeforeCleanup(t, cancel, cli)
	buf := make([]byte, 2048)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		_, _ = app.Write([]byte("ping"))
		_ = app.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = app.Read(buf)
	}
	if said := cli.exp.said.Load(); said == nil || len(said.ports) != 1 {
		t.Fatalf("the client was not told of the server's one port: %+v", said)
	}
	if up, _ := tap.counts(); len(up) != 1 {
		t.Fatalf("the client made %d flows to a server with one port", len(up))
	}
}

// Where the answer to a flow leaves from is the port the flow came to, on the
// word of a datagram that authenticated; one that did not moves nothing that
// one has, and decides only while nothing else is known.
func TestAFlowIsAnsweredFromThePortItCameTo(t *testing.T) {
	set := newPortSet(t, 3)
	flow := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4000}
	if got := set.sockFor(flow); got != 0 {
		t.Fatalf("a flow never seen is answered from port %d of the set, want the first", got)
	}
	set.note(flow, 2, false)
	if got := set.sockFor(flow); got != 2 {
		t.Fatalf("a flow seen at the third port, nothing else known of it, is answered from %d", got)
	}
	set.note(flow, 1, true)
	if got := set.sockFor(flow); got != 1 {
		t.Fatalf("a flow that authenticated at the second port is answered from %d", got)
	}
	set.note(flow, 2, false)
	if got := set.sockFor(flow); got != 1 {
		t.Fatalf("a datagram that proved nothing moved an authenticated flow's answers to port %d", got)
	}
	set.note(flow, 0, true)
	if got := set.sockFor(flow); got != 0 {
		t.Fatalf("a flow that authenticated at another port is answered from %d", got)
	}
	set.mu.Lock()
	set.via[flowKey(flow)] = portVia{sock: 0, sure: true, at: time.Now().Add(-2 * viaLife).Unix()}
	set.mu.Unlock()
	set.prune(time.Now())
	if _, kept := set.via[flowKey(flow)]; kept {
		t.Fatal("a flow not seen for twice as long as flows are kept is still kept")
	}
}

// ListenPorts takes one port or a range of them.
func TestListenPortsTakesARange(t *testing.T) {
	c := udpListen(t)
	base := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	w, err := ListenPorts(fmt.Sprintf("127.0.0.1:%d-%d", base, base+2), false)
	if err != nil {
		t.Skipf("three ports from %d on are not all free: %v", base, err)
	}
	defer w.Close()
	set, ok := w.(*PortSet)
	if !ok || len(set.ports()) != 3 || int(set.ports()[2]) != base+2 {
		t.Fatalf("a range of three ports gave %T with ports %v", w, set.ports())
	}
	for _, bad := range []string{"127.0.0.1:9-8", "127.0.0.1:0-3", "127.0.0.1:1-200", "127.0.0.1:a-b"} {
		if w, err := ListenPorts(bad, false); err == nil {
			w.Close()
			t.Errorf("ListenPorts took %q", bad)
		}
	}
	one, err := ListenPorts("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	if _, ok := one.(*net.UDPConn); !ok {
		t.Fatalf("one port gave %T, want the socket itself", one)
	}
}
