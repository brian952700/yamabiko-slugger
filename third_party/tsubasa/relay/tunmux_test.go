// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

type fakeTun struct {
	in  chan []byte
	out chan []byte
}

func newFakeTun() *fakeTun { return &fakeTun{in: make(chan []byte, 64), out: make(chan []byte, 64)} }

func (f *fakeTun) ReadPacket() ([]byte, error) {
	select {
	case p := <-f.in:
		return p, nil
	case <-time.After(50 * time.Millisecond):
		return nil, errUpTimeout
	}
}
func (f *fakeTun) WritePacket(p []byte) error { f.out <- append([]byte(nil), p...); return nil }
func (f *fakeTun) Close() error               { return nil }

// muxPkt builds an IPv4 TCP (proto 6) or UDP (17) packet, or ICMP (1).
func muxPkt(proto byte, src, dst string, sp, dp uint16, tcpFlags byte, tag byte) []byte {
	p := make([]byte, 48)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 48)
	p[9] = proto
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(p[20:22], sp)
	binary.BigEndian.PutUint16(p[22:24], dp)
	if proto == 6 {
		p[32] = 5 << 4
		p[33] = tcpFlags
	}
	p[47] = tag
	return p
}

func readTag(t *testing.T, p *TunPort, want byte) {
	t.Helper()
	pkt, err := p.ReadPacket()
	if err != nil {
		t.Fatalf("packet %d did not come: %v", want, err)
	}
	if pkt[47] != want {
		t.Fatalf("got packet %d, want %d", pkt[47], want)
	}
}

func nothing(t *testing.T, p *TunPort, what string) {
	t.Helper()
	if pkt, err := p.ReadPacket(); err == nil {
		t.Fatalf("%s: got packet %d", what, pkt[47])
	}
}

// After a switch the connections under way stay with the client that carried
// them, new ones (and what has no connection, ICMP) go to the new one, and
// once the old client is retired its connections move too.
func TestTunMuxKeepsConnectionsWhereTheyBegan(t *testing.T) {
	dev := newFakeTun()
	m := newTunMux(dev)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Run(ctx) }()
	a, b := m.Port(), m.Port()
	m.Activate(a)

	dev.in <- muxPkt(6, "10.0.0.2", "1.1.1.1", 40000, 443, 0x02, 1) // a connection begins
	readTag(t, a, 1)
	m.Activate(b)
	dev.in <- muxPkt(6, "10.0.0.2", "1.1.1.1", 40000, 443, 0x10, 2) // and goes on
	readTag(t, a, 2)
	dev.in <- muxPkt(17, "10.0.0.2", "8.8.8.8", 50000, 443, 0, 3) // a new one
	readTag(t, b, 3)
	dev.in <- muxPkt(1, "10.0.0.2", "8.8.8.8", 0, 0, 0, 4) // ICMP
	readTag(t, b, 4)
	nothing(t, a, "the old client after the new connections")
	if n := m.Flows(a); n != 1 {
		t.Fatalf("the old client carries %d connections, want 1", n)
	}
	m.Retire(a)
	dev.in <- muxPkt(6, "10.0.0.2", "1.1.1.1", 40000, 443, 0x10, 5)
	readTag(t, b, 5)
	nothing(t, a, "a retired client")
}

// What any client writes reaches the device. A port is busy while the
// connections it carries go either way -- the answers of a download count --
// and quiet otherwise: a packet of no connection of its, such as the far
// end's router solicitation, does not count.
func TestTunMuxWritesFromEveryPortAndKnowsQuiet(t *testing.T) {
	dev := newFakeTun()
	m := newTunMux(dev)
	a, b := m.Port(), m.Port()
	for i, p := range []*TunPort{a, b} {
		if err := p.WritePacket([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if got := <-dev.out; got[0] != byte(i) {
			t.Fatalf("port %d wrote %v", i, got)
		}
	}
	m.Activate(a)
	m.portFor(muxPkt(6, "10.0.0.2", "1.1.1.1", 40000, 443, 0x02, 0), time.Now()) // a download begins on a
	m.Activate(b)
	a.lastUse.Store(time.Now().Add(-2 * time.Second).UnixNano())
	if !a.Quiet(time.Second) {
		t.Fatal("a port idle two seconds is not quiet for one")
	}
	_ = a.WritePacket(muxPkt(58, "10.0.0.1", "10.0.0.2", 0, 0, 0, 0)) // noise of no connection
	<-dev.out
	if !a.Quiet(time.Second) {
		t.Fatal("a packet of no connection woke the port")
	}
	_ = a.WritePacket(muxPkt(6, "1.1.1.1", "10.0.0.2", 443, 40000, 0x10, 0)) // the download's data
	<-dev.out
	if a.Quiet(time.Second) {
		t.Fatal("the answer of a connection it carries left the port quiet")
	}
	_ = b.WritePacket(muxPkt(6, "1.1.1.1", "10.0.0.2", 443, 40000, 0x10, 0))
	<-dev.out
	if !b.Quiet(time.Second) {
		t.Fatal("another port's connection woke b")
	}
}

// A closed TCP connection is forgotten half a minute on, an idle UDP one
// after two; until then they stay where they were.
func TestTunMuxForgetsClosedAndIdleConnections(t *testing.T) {
	m := newTunMux(newFakeTun())
	a, b := m.Port(), m.Port()
	m.Activate(a)
	now := time.Unix(1000, 0)
	m.portFor(muxPkt(6, "10.0.0.2", "1.1.1.1", 1, 443, 0x02, 0), now)
	m.portFor(muxPkt(6, "10.0.0.2", "1.1.1.1", 1, 443, 0x11, 0), now) // FIN
	m.portFor(muxPkt(17, "10.0.0.2", "8.8.8.8", 2, 53, 0, 0), now)
	m.Activate(b)
	now = now.Add(40 * time.Second)
	if p := m.portFor(muxPkt(17, "10.0.0.2", "8.8.8.8", 2, 53, 0, 0), now); p != a {
		t.Fatal("a UDP flow 40 s old moved")
	}
	if p := m.portFor(muxPkt(6, "10.0.0.2", "1.1.1.1", 1, 443, 0x10, 0), now); p != b {
		t.Fatal("a TCP connection closed 40 s ago is still kept on the old client")
	}
}

func TestFlowOf(t *testing.T) {
	syn := muxPkt(6, "10.0.0.2", "1.1.1.1", 1, 2, 0x02, 0)
	rst := muxPkt(6, "10.0.0.2", "1.1.1.1", 1, 2, 0x04, 0)
	frag := muxPkt(17, "10.0.0.2", "1.1.1.1", 1, 2, 0, 0)
	binary.BigEndian.PutUint16(frag[6:8], 10)
	if k, c, ok := flowOf(syn); !ok || c || k.src.Port() != 1 || k.dst.Port() != 2 || k.proto != 6 {
		t.Fatalf("SYN: %+v %v %v", k, c, ok)
	}
	if _, c, ok := flowOf(rst); !ok || !c {
		t.Fatal("RST not seen as closing")
	}
	if _, _, ok := flowOf(frag); ok {
		t.Fatal("a later fragment read as a flow")
	}
	if _, _, ok := flowOf(muxPkt(1, "10.0.0.2", "1.1.1.1", 0, 0, 0, 0)); ok {
		t.Fatal("ICMP read as a flow")
	}
	v6 := make([]byte, 48)
	v6[0], v6[6] = 0x60, 17
	copy(v6[8:24], net.ParseIP("fd00::2"))
	copy(v6[24:40], net.ParseIP("2001:db8::1"))
	binary.BigEndian.PutUint16(v6[40:], 5000)
	binary.BigEndian.PutUint16(v6[42:], 443)
	if k, _, ok := flowOf(v6); !ok || k.dst.Port() != 443 || !k.dst.Addr().Is6() {
		t.Fatalf("IPv6 UDP: %+v %v", k, ok)
	}
}

// With a placer, a new connection goes to the port it names, stays there
// whatever the placer says later, and is dropped where the placer names none;
// what it says nothing of goes to the active port. DNS questions and ICMP
// belong to no connection and are placed one by one.
func TestTunMuxPlacesNewConnections(t *testing.T) {
	dev := newFakeTun()
	m := newTunMux(dev)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Run(ctx) }()
	a, b := m.Port(), m.Port()
	m.Activate(a)
	asked := 0
	toB := map[byte]bool{1: true, 2: true, 7: true, 9: true} // by tag: what the placer sends to b
	m.Place(func(pkt []byte) (*TunPort, bool) {
		asked++
		switch {
		case net.IP(pkt[16:20]).String() == "203.0.113.7":
			return nil, true // a lane that is closed
		case toB[pkt[47]]:
			return b, true
		}
		return nil, false
	})

	dev.in <- muxPkt(6, "10.0.0.2", "203.0.113.9", 40000, 443, 0x02, 1) // placed on b
	readTag(t, b, 1)
	dev.in <- muxPkt(6, "10.0.0.2", "203.0.113.9", 40000, 443, 0x10, 3) // the same connection, which the placer would now leave to a
	readTag(t, b, 3)
	if asked != 1 {
		t.Fatalf("the placer was asked %d times about one connection", asked)
	}
	dev.in <- muxPkt(6, "10.0.0.2", "1.1.1.1", 40001, 443, 0x02, 4) // nothing said: the active port
	readTag(t, a, 4)
	dev.in <- muxPkt(6, "10.0.0.2", "203.0.113.7", 40002, 443, 0x02, 5) // nowhere
	dev.in <- muxPkt(17, "10.0.0.2", "8.8.8.8", 50000, 53, 0, 7)        // a DNS question, to b
	readTag(t, b, 7)
	dev.in <- muxPkt(17, "10.0.0.2", "8.8.8.8", 50000, 53, 0, 8) // the next from the same socket, to a
	readTag(t, a, 8)
	dev.in <- muxPkt(1, "10.0.0.2", "203.0.113.9", 0, 0, 0, 9) // ICMP, to b
	readTag(t, b, 9)
	nothing(t, a, "the active port, of what was placed elsewhere or nowhere")
	nothing(t, b, "the placed port, of what was not its")
	if n := m.Flows(b); n != 1 {
		t.Fatalf("the placed port carries %d connections, want 1", n)
	}
	// A port the placer names after it was retired has nothing: the active one does.
	m.Retire(b)
	dev.in <- muxPkt(6, "10.0.0.2", "203.0.113.9", 40003, 443, 0x02, 2)
	readTag(t, a, 2)
}
