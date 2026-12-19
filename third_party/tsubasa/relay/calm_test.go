// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"log"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// A path that loses nothing is at rest after 3/target packets and not before;
// one packet missing ends the rest at once and doubles what the next takes; a
// long rest undisturbed brings that back down.
func TestAPathRestsAfterEnoughCleanPacketsAndIsSlowerToAfterAWrongGuess(t *testing.T) {
	const target = 1e-3
	var c calm
	var got, of uint64
	clean := func(n uint64) bool {
		got, of = got+n, of+n
		return c.look(got, of, 0, time.Time{}, 0, target) == calmRest
	}
	lose := func() bool { of++; return c.look(got, of, 0, time.Time{}, 0, target) == calmRest }

	if clean(2900) {
		t.Fatal("at rest after 2900 clean packets: 3000 put the loss under one in a thousand")
	}
	if !clean(200) {
		t.Fatal("not at rest after 3100 clean packets")
	}
	if lose() {
		t.Fatal("still at rest with a packet missing")
	}
	if clean(3100) {
		t.Fatal("at rest again as soon as the first time, after a rest that loss ended")
	}
	if !clean(3000) {
		t.Fatal("not at rest after twice the clean packets")
	}
	// Wrong again and again: the count doubles up to its most, and no further.
	for i := 0; i < 10; i++ {
		lose()
		for !clean(1000) {
		}
	}
	if want := uint64(calmMost * 3001); c.bare != want {
		t.Fatalf("after ten wrong guesses a rest takes %d clean packets, want %d", c.bare, want)
	}
	// Left undisturbed, it halves back to the first count.
	for i := 0; i < 400 && c.bare > 3001; i++ {
		clean(100000)
	}
	if c.bare != 3001 || c.level != calmRest {
		t.Fatalf("after a long rest it takes %d clean packets, and the path has earned %d", c.bare, c.level)
	}
	// Loss while not at rest costs nothing more: it was no guess.
	lose()
	bare := c.bare
	lose()
	lose()
	if c.bare != bare {
		t.Fatalf("losses while not at rest raised the count from %d to %d", bare, c.bare)
	}
}

// Wider generations were a wrong guess only if the packet that ended them
// stayed lost. One that the wide generation's repair rebuilt within the wait,
// or that came late, costs the next widening nothing; one still missing when
// the wait is over doubles what the next takes. A rest is set back by any of
// them: the path loses, and a stream with no repairs would have lost.
func TestWideningIsAWrongGuessOnlyIfItsMissingPacketStaysMissing(t *testing.T) {
	const target, wait = 1e-3, 60 * time.Millisecond
	t0 := time.Unix(1000, 0)
	rested := func() (*calm, uint64) {
		c := new(calm)
		if c.look(4000, 4000, 0, t0, wait, target) != calmRest {
			t.Fatal("not at rest after 4000 clean packets")
		}
		return c, c.wide
	}

	c, need := rested()
	if c.look(4009, 4010, 0, t0.Add(time.Millisecond), wait, target) != 0 {
		t.Fatal("still at rest with a packet missing")
	}
	c.look(4029, 4030, 1, t0.Add(30*time.Millisecond), wait, target) // the repair came: rebuilt
	c.look(4099, 4100, 1, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != need || c.bare != 2*need {
		t.Fatalf("a packet rebuilt within the wait: widening takes %d clean packets and a rest %d, want %d and %d", c.wide, c.bare, need, 2*need)
	}
	if got := c.look(4099+3000, 4100+3000, 1, t0.Add(time.Second), wait, target); got != calmWide {
		t.Fatalf("3090 clean packets after it: the path has earned %d, want wider generations and no rest", got)
	}
	if got := c.look(4099+6000, 4100+6000, 1, t0.Add(2*time.Second), wait, target); got != calmRest {
		t.Fatalf("6090 clean packets after it: the path has earned %d, want a rest", got)
	}

	c, need = rested()
	c.look(4009, 4010, 0, t0.Add(time.Millisecond), wait, target)
	c.look(4030, 4030, 0, t0.Add(30*time.Millisecond), wait, target) // it was late, and came
	c.look(4100, 4100, 0, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != need || c.clean != 90 {
		t.Fatalf("a late packet: widening takes %d clean packets where it took %d, and %d are counted since, want 90", c.wide, need, c.clean)
	}

	c, need = rested()
	c.look(4009, 4010, 0, t0.Add(time.Millisecond), wait, target)
	c.look(4029, 4030, 0, t0.Add(30*time.Millisecond), wait, target)
	if c.wide != need {
		t.Fatal("judged before the wait was over")
	}
	c.look(4099, 4100, 0, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != 2*need || c.bare != 2*need {
		t.Fatalf("a packet still missing after the wait: widening takes %d and a rest %d, want %d", c.wide, c.bare, 2*need)
	}
	c.look(4199, 4200, 1, t0.Add(500*time.Millisecond), wait, target) // rebuilt a round trip later: too late to matter
	if c.wide != 2*need {
		t.Fatalf("a repair long after the wait changed the count to %d", c.wide)
	}

	c, need = rested()
	c.look(4008, 4010, 1, t0.Add(time.Millisecond), wait, target) // two gone from one generation: one repair rebuilds one
	c.look(4098, 4100, 1, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != 2*need {
		t.Fatalf("two missing and one rebuilt: widening takes %d, want %d", c.wide, 2*need)
	}
}

// A new session's counts begin again and are not a loss.
func TestANewSessionsCountsBeginAgain(t *testing.T) {
	var c calm
	c.look(4000, 4000, 7, time.Time{}, 0, 1e-3)
	if c.look(50, 50, 0, time.Time{}, 0, 1e-3) != calmRest || c.look(60, 60, 0, time.Time{}, 0, 1e-3) != calmRest {
		t.Fatal("a new session, its counts beginning again, ended the rest")
	}
}

// gateTap carries datagrams between a client and a server, and drops as many
// of the client's next ones as it is told to.
type gateTap struct {
	conn     *net.UDPConn
	server   *net.UDPAddr
	drop     atomic.Int32
	up, down atomic.Int64 // datagrams carried each way
}

func (g *gateTap) run(ctx context.Context) {
	defer g.conn.Close()
	var client *net.UDPAddr
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = g.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := g.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if from.String() == g.server.String() {
			if client != nil {
				g.down.Add(1)
				_, _ = g.conn.WriteToUDP(buf[:n], client)
			}
			continue
		}
		client = from
		if g.drop.Load() > 0 {
			g.drop.Add(-1)
			continue
		}
		g.up.Add(1)
		_, _ = g.conn.WriteToUDP(buf[:n], g.server)
	}
}

// Two real ends with error correction on and no least redundancy set: once
// the server has had enough of the client's packets arrive with none missing
// it asks for no repairs, and the client sends none; a packet of the client's
// lost on the way, and it is sending repairs again within moments.
func TestRepairsStopOnACleanPathAndComeBackWithTheFirstLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK:     crypto.DerivePSK("calm test pre-shared key, long enough"),
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		FEC: FECConfig{
			Enabled:        true,
			MaxGen:         8,
			FlushInterval:  20 * time.Millisecond,
			AdaptInterval:  150 * time.Millisecond,
			ResidualTarget: 0.05, // a rest after 61 clean packets
			HARQ:           true, // as the commands have it: an end asks again for what it cannot decode
		},
	}
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	tap := &gateTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr)}
	go tap.run(ctx)
	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tap.conn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	go func() { // the echoes are read and dropped
		buf := make([]byte, maxDatagram)
		for {
			if _, err := app.Read(buf); err != nil {
				return
			}
		}
	}()
	sending := func() int { // the repairs the client sends to a generation, none while it rests
		cli.mu.Lock()
		l := cli.link
		cli.mu.Unlock()
		if l.Resting() {
			return 0
		}
		return l.Redundancy()
	}
	until := func(what string, ok func(int) bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
			_, _ = app.Write(make([]byte, 100))
			time.Sleep(2 * time.Millisecond)
			if ok(sending()) {
				return
			}
		}
		t.Fatalf("%s: the client sends %d repairs to a generation", what, sending())
	}
	if r := sending(); r < 1 {
		t.Fatalf("a new session begins with %d repairs to a generation", r)
	}
	until("after hundreds of datagrams with none lost", func(r int) bool { return r == 0 })
	// At rest a datagram costs a datagram, each way: no repairs, and nothing
	// asked for or answered about generations that got none.
	wire := func() (up, down int64) {
		u0, d0 := tap.up.Load(), tap.down.Load()
		for i := 0; i < 200; i++ {
			_, _ = app.Write(make([]byte, 100))
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		return tap.up.Load() - u0, tap.down.Load() - d0
	}
	var up, down int64
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); { // the way back comes to rest in its own time
		if up, down = wire(); up <= 210 && down <= 210 {
			break
		}
	}
	if up > 210 || down > 210 {
		t.Fatalf("200 datagrams and their echoes on a path at rest: %d datagrams went up the wire and %d down", up, down)
	}
	tap.drop.Store(2)
	began := time.Now()
	until("after two of its packets were lost", func(r int) bool { return r >= 1 })
	if d := time.Since(began); d > time.Second {
		t.Errorf("repairs came back %v after the loss", d)
	}
}

// A client sends what nobody answers -- a one-way stream -- to a server that
// has, by itself, nothing to say back. It asks with a keepalive, is answered,
// and keeps its session; before, it took the silence for a dead path and made
// a new session every few seconds, the datagrams of that moment lost. When
// the path is dead in truth nothing answers, and it gives it up as it did.
func TestAOneWayStreamDoesNotReadAsADeadPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK:      crypto.DerivePSK("calm test pre-shared key, long enough"),
		MaxWire:  1452,
		Policy:   sizing.Auto,
		Idle:     30 * time.Second,
		Failover: 3 * time.Second, // a path silent this long while in use is given up
	}
	sink := udpListen(t) // an upstream that takes datagrams and answers none
	defer sink.Close()
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, sink.LocalAddr().(*net.UDPAddr), cfg).Run(ctx)
	tap := &gateTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr)}
	go tap.run(ctx)
	var said lines
	cfg.Logger = log.New(&said, "", 0)
	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tap.conn.LocalAddr().(*net.UDPAddr), cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	session := func() uint32 {
		cli.mu.Lock()
		defer cli.mu.Unlock()
		return cli.link.ID()
	}
	first := session()
	for end := time.Now().Add(7500 * time.Millisecond); time.Now().Before(end); {
		_, _ = app.Write(make([]byte, 100))
		time.Sleep(5 * time.Millisecond)
	}
	if session() != first || said.said("silent") {
		t.Fatalf("seven seconds of a one-way stream: the session changed %v, the path was called silent %v", session() != first, said.said("silent"))
	}
	tap.drop.Store(1 << 30) // the path is gone
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end) && !said.said("silent"); {
		_, _ = app.Write(make([]byte, 100))
		time.Sleep(5 * time.Millisecond)
	}
	if !said.said("silent") {
		t.Fatal("a path that carries nothing was not given up")
	}
}
