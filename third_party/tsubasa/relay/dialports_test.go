// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// A handshake that is not answered sends the next to the server's next port,
// round and round; one found answering takes the next there. A server of
// one port, or one not heard from, leaves the address the client was given.
func TestTheNextHandshakeGoesToAPortFoundAnswering(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
	c := &Client{}
	at := func(port int) *net.UDPAddr { return &net.UDPAddr{IP: server.IP, Port: port} }
	if got := c.dialAddr(server); got.Port != 4000 {
		t.Fatalf("with nothing heard the handshake goes to %d", got.Port)
	}
	if next := c.dialFailed(server, server); next != 0 || c.dialAddr(server).Port != 4000 {
		t.Fatal("a server not heard from has no other port to go to")
	}
	c.learnPorts(server, []uint16{4000, 4001, 4002})
	for _, want := range []int{4001, 4002, 4000, 4001} {
		tried := c.dialAddr(server)
		if next := c.dialFailed(server, tried); int(next) != want || c.dialAddr(server).Port != want {
			t.Fatalf("no answer on %d: the next goes to %d, not %d", tried.Port, c.dialAddr(server).Port, want)
		}
	}
	c.dialOn(server, 4002)
	if c.dialAddr(server).Port != 4002 {
		t.Fatal("a port found answering does not take the next handshake")
	}
	c.dialOn(server, 5000)
	if c.dialAddr(server).Port != 4002 {
		t.Fatal("a port the server did not say it has took the next handshake")
	}
	c.learnPorts(server, []uint16{4000})
	if c.dialAddr(server).Port != 4000 || c.dialFailed(server, at(4000)) != 0 {
		t.Fatal("a server that now has one port is not reached at the address given")
	}
}

// A port a flow to which has died takes no trial while another has not been
// seen to; one heard on again does; and with every port dead, any does.
func TestATrialGoesToAPortNotSeenToDie(t *testing.T) {
	e := &explorer{ports: map[uint8]uint16{1: 4001, 2: 4002}, dead: map[uint16]bool{}}
	used := func(st link.PathStat) bool { return st.Active }
	ports := []uint16{4000, 4001, 4002}
	e.markDead([]link.PathStat{{ID: 0, Dead: true}, {ID: 1, Dead: true}, {ID: 2, Active: true}}, used, 4000)
	for i := 0; i < 50; i++ {
		if p := e.draw(ports); p != 4002 {
			t.Fatalf("a trial went to %d, a port a flow to which has died", p)
		}
	}
	e.markDead([]link.PathStat{{ID: 1, Known: true}}, used, 4000)
	if e.dead[4001] || !e.dead[4000] {
		t.Fatalf("a port heard on again is still taken for dead, or one not is not: %v", e.dead)
	}
	e.markDead([]link.PathStat{{ID: 1, Dead: true}, {ID: 2, Dead: true}}, used, 4000)
	seen := map[uint16]bool{}
	for i := 0; i < 200; i++ {
		seen[e.draw(ports)] = true
	}
	if len(seen) != 3 {
		t.Fatalf("with every port dead, trials went only to %v", seen)
	}
}

// The next handshake moves off the port the session was made on only when
// every flow to it is dead and a flow to another carries the traffic.
func TestAHandshakeLeavesItsPortOnlyWhenItsFlowsAreDead(t *testing.T) {
	e := &explorer{ports: map[uint8]uint16{2: 4002, 3: 4003}}
	used := func(st link.PathStat) bool { return st.Active }
	for _, c := range []struct {
		name  string
		stats []link.PathStat
		want  uint16
	}{
		{"its flow alive, the traffic elsewhere", []link.PathStat{{ID: 0}, {ID: 2, Active: true}}, 0},
		{"its flows dead, the traffic on another", []link.PathStat{{ID: 0, Dead: true}, {ID: 1, Dead: true}, {ID: 2, Active: true}}, 4002},
		{"one of its flows alive", []link.PathStat{{ID: 0, Dead: true}, {ID: 1}, {ID: 2, Active: true}}, 0},
		{"its flow dead, nothing carried elsewhere", []link.PathStat{{ID: 0, Dead: true}, {ID: 3}}, 0},
		{"its flow dead, the other carrying flow dead too", []link.PathStat{{ID: 0, Dead: true}, {ID: 2, Active: true, Dead: true}, {ID: 3, Active: true}}, 4003},
	} {
		if got := e.answering(c.stats, used, 4000); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// A client whose port stops answering -- a censor blocks the flows to one
// port of a server for some minutes -- makes its next session on another of
// the server's ports: at once, when a flow to another port carries its
// traffic by then; and otherwise after one handshake goes unanswered.
func TestAClientWhosePortStopsAnsweringMakesItsNextSessionOnAnother(t *testing.T) {
	t.Run("a flow to another port carries the traffic", func(t *testing.T) { portStopsAnswering(t, true, false) })
	t.Run("nothing but the session's port tried yet", func(t *testing.T) { portStopsAnswering(t, false, false) })
	t.Run("on fake-TCP, which tries no other flows", func(t *testing.T) { portStopsAnswering(t, false, true) })
}

func portStopsAnswering(t *testing.T, trials, fakeTCP bool) {
	if trials {
		quickTrials(t)
		// Each trial draws the first port it may: the first, to the port the
		// session is on, as a draw can. Closed, that port must neither hold
		// the trial nor take the next.
		was := pick
		pick = func(int) int { return 0 }
		t.Cleanup(func() { pick = was })
	}
	old := handshakeTimeout
	handshakeTimeout = 900 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })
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
	srvCfg := cfg
	if fakeTCP {
		overUDP(t) // what is tested is where the handshakes go, not the TCP headers
		cfg.Transport = "faketcp"
	}
	set := newPortSet(t, 4)
	pn := newPortNet(t, set.addrs())
	var closed atomic.Bool
	gone := func(f *netFlow) float64 {
		if closed.Load() && f.pub == 0 {
			return 1
		}
		return 0
	}
	pn.out, pn.back = gone, gone
	pn.run(ctx, t)
	srv := NewServer(set, startEcho(ctx, t), srvCfg)
	srv.sayPorts = pn.ports()
	go srv.Run(ctx)

	localConn := udpListen(t)
	defer localConn.Close()
	first := pn.pub[0].LocalAddr().(*net.UDPAddr)
	cli := NewClient(localConn, first, cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	stoppedBeforeCleanup(t, cancel, cli)
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	var echoed atomic.Uint32
	go func() {
		buf := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && n >= 4 {
				echoed.Store(binary.BigEndian.Uint32(buf[:4]))
			}
		}
	}()
	var seq atomic.Uint32
	go func() {
		for ctx.Err() == nil {
			msg := make([]byte, 200)
			binary.BigEndian.PutUint32(msg, seq.Add(1))
			_, _ = app.Write(msg)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	waitFor := func(what string, within time.Duration, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(within); !cond(); {
			if time.Now().After(end) {
				t.Fatalf("%s: not in %v", what, within)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor("the client hears the server's ports", 3*time.Second, func() bool {
		cli.mu.Lock()
		defer cli.mu.Unlock()
		p := cli.dial[first.String()]
		return p != nil && len(p.ports) == 4
	})
	closed.Store(true)
	handshakes := 1
	if trials {
		// The flows to the closed port die, the traffic is on another: the
		// next handshake goes there, the first time.
		waitFor("the next handshake moves off the closed port", 5*time.Second, func() bool { return cli.dialAddr(first).Port != first.Port })
	} else {
		// No flow but to the closed port: the next handshake goes there, is
		// not answered, and the one after it goes to the next port.
		if p := cli.dialAddr(first).Port; p != first.Port {
			t.Fatalf("with no flow to another port the next handshake goes to %d already", p)
		}
		handshakes = 2
	}
	for try := 1; ; try++ {
		time.Sleep(1600 * time.Millisecond) // past the wait after a session is made
		cli.reconnect(false)
		cli.mu.Lock()
		began, fresh := cli.began, time.Since(cli.lastHS) < 2*time.Second
		cli.mu.Unlock()
		if fresh && int(began) != first.Port {
			break
		}
		if try == handshakes {
			t.Fatalf("after %d handshakes the session is still on port %d, which no longer answers", try, first.Port)
		}
	}
	// And the new session carries the traffic.
	was := seq.Load()
	waitFor("the session made on another port carries traffic back", 3*time.Second, func() bool { return echoed.Load() > was })
}
