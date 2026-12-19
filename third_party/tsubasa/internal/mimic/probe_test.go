// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"context"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Addresses from the documentation ranges, as the public texts require.
var (
	testSite    = netip.MustParseAddrPort("192.0.2.10:443")
	testProberA = netip.MustParseAddrPort("198.51.100.7:50000")
	testProberB = netip.MustParseAddrPort("198.51.100.8:50001")
	testProberC = netip.MustParseAddrPort("198.51.100.9:50002")
)

func filled(n int, fill byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = fill
	}
	return b
}

// fourDatagrams is a site's answer to a probe: four datagrams of 1000 bytes, the
// i-th filled with i.
func fourDatagrams() [][]byte {
	out := make([][]byte, 4)
	for i := range out {
		out[i] = filled(1000, byte(i))
	}
	return out
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// fakeClock is a clock the test moves itself.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// sendRecord is a Send that keeps what it sent, and to whom.
type sendRecord struct {
	mu   sync.Mutex
	sent []sentDatagram
}

type sentDatagram struct {
	to      netip.AddrPort
	payload []byte
}

func (s *sendRecord) send(to netip.AddrPort, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, sentDatagram{to: to, payload: append([]byte(nil), b...)})
	return nil
}

func (s *sendRecord) all() []sentDatagram {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sentDatagram(nil), s.sent...)
}

func (s *sendRecord) total() int {
	n := 0
	for _, d := range s.all() {
		n += len(d.payload)
	}
	return n
}

func (s *sendRecord) to(addr netip.AddrPort) int {
	n := 0
	for _, d := range s.all() {
		if d.to == addr {
			n++
		}
	}
	return n
}

// fakeConn is a site: what is written to it is answered by answer, and the
// answers are queued for the relay to read.
type fakeConn struct {
	answer func(in []byte) [][]byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeConn(answer func([]byte) [][]byte) *fakeConn {
	return &fakeConn{answer: answer, out: make(chan []byte, 1024), closed: make(chan struct{})}
}

func (c *fakeConn) Write(b []byte) (int, error) {
	for _, d := range c.answer(b) {
		select {
		case c.out <- d:
		case <-c.closed:
			return 0, io.EOF
		}
	}
	return len(b), nil
}

func (c *fakeConn) Read(b []byte) (int, error) {
	select {
	case d := <-c.out:
		return copy(b, d), nil
	case <-c.closed:
		return 0, io.EOF
	}
}

func (c *fakeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// siteRelay is a relay whose site answers as answer says. The number of times the
// site was dialled is returned by pointer; dialling happens inside Forward, on
// the test's own goroutine, so reading it there is safe.
func siteRelay(t *testing.T, answer func([]byte) [][]byte, rec *sendRecord, clock *fakeClock, maxFlows int) (*ProbeRelay, *int) {
	t.Helper()
	dials := new(int)
	cfg := ProbeRelayConfig{
		Target:   testSite,
		Send:     rec.send,
		MaxFlows: maxFlows,
		Dial: func(target netip.AddrPort) (ProbeConn, error) {
			if target != testSite {
				t.Errorf("dialled %v; the site is %v", target, testSite)
			}
			(*dials)++
			return newFakeConn(answer), nil
		},
	}
	if clock != nil {
		cfg.Now = clock.now
		cfg.Idle = 10 * time.Second
	}
	r, err := NewProbeRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, dials
}

// The limit holds whatever the order of receiving and sending: a send is allowed
// exactly when it fits within three times what has been received, and what has
// been sent never exceeds that. The test keeps its own count, with the factor
// written out, so that a changed factor in the code is seen.
func TestAmplificationNeverExceedsThreeTimesWhatWasReceived(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(11, 13))
	for run := 0; run < 200; run++ {
		var a amplification
		var received, sent uint64
		for step := 0; step < 200; step++ {
			n := rng.IntN(1500)
			if rng.IntN(2) == 0 {
				a.receive(n)
				received += uint64(n)
				continue
			}
			fits := sent+uint64(n) <= 3*received
			if got := a.sendTo(n); got != fits {
				t.Fatalf("a send of %d after %d received and %d sent: allowed %v, want %v", n, received, sent, got, fits)
			}
			if fits {
				sent += uint64(n)
			}
			if sent > 3*received {
				t.Fatalf("sent %d for %d received", sent, received)
			}
		}
	}
}

// A probe of 1200 bytes may draw 3600 bytes back. Of the site's four datagrams of
// 1000 bytes, three go out and the fourth waits. Nothing goes out until the
// prober's own datagrams make room for it, and then it goes out intact.
func TestProbeRelayHoldsWhatTheLimitForbids(t *testing.T) {
	var rec sendRecord
	answer := func(in []byte) [][]byte {
		if len(in) < 1000 {
			return nil
		}
		return fourDatagrams()
	}
	r, _ := siteRelay(t, answer, &rec, nil, 0)
	if err := r.Forward(testProberA, make([]byte, 1200)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first three answers", func() bool { return rec.total() == 3000 && r.Stats().Held == 1 })

	// 100 more bytes from the prober make room for 900 more, which is less than
	// the 1000 held. Forward sends synchronously, so the total is final when it
	// returns.
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if got := rec.total(); got != 3000 {
		t.Fatalf("%d bytes sent with room for 900 more and a 1000-byte datagram waiting", got)
	}
	// 100 more make room for 1200, and the waiting datagram goes out.
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 4 || rec.total() != 4000 {
		t.Fatalf("%d datagrams and %d bytes sent; want 4 and 4000", len(got), rec.total())
	}
	for i, d := range got {
		if len(d.payload) != 1000 || d.payload[0] != byte(i) || d.payload[999] != byte(i) {
			t.Fatalf("datagram %d is not the site's answer %d", i, i)
		}
	}
	if rec.total() > 3*1400 {
		t.Fatalf("%d bytes sent for 1400 received", rec.total())
	}
}

// A site that answers a flight with 100 datagrams of 1000 bytes: three go out, 65
// wait (65000 bytes fit in the 64 KiB a flow may hold), and 32 are dropped. When
// the prober makes room for all 65, they go out in order and intact.
func TestProbeRelayDropsWhatItCannotHold(t *testing.T) {
	var rec sendRecord
	answered := 0
	answer := func(in []byte) [][]byte {
		answered++
		if answered > 1 {
			return nil // only the first probe is answered
		}
		out := make([][]byte, 100)
		for i := range out {
			out[i] = filled(1000, byte(i))
		}
		return out
	}
	r, _ := siteRelay(t, answer, &rec, nil, 0)
	if err := r.Forward(testProberA, make([]byte, 1200)); err != nil {
		t.Fatal(err)
	}
	// Three of the 100 go out at once and are not counted as held or dropped, so the
	// wait is for the counts that only the last datagram completes.
	waitFor(t, "all 100 answers", func() bool { s := r.Stats(); return s.Held == 65 && s.Dropped == 32 })
	if s := r.Stats(); s.Held != 65 || s.Dropped != 32 || rec.total() != 3000 {
		t.Fatalf("held %d, dropped %d, sent %d bytes; want 65, 32 and 3000", s.Held, s.Dropped, rec.total())
	}
	// Room for all 65: 30000 more bytes from the prober.
	if err := r.Forward(testProberA, make([]byte, 30000)); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 68 {
		t.Fatalf("%d datagrams sent, want 68: three at once, then the 65 held", len(got))
	}
	for i, d := range got {
		if len(d.payload) != 1000 || d.payload[0] != byte(i) || d.payload[999] != byte(i) {
			t.Fatalf("datagram %d is not the site's answer %d: a held datagram was changed", i, i)
		}
	}
}

// Each prober's flow answers that prober, and only it.
func TestProbeRelayAnswersOnlyItsProber(t *testing.T) {
	var rec sendRecord
	answer := func([]byte) [][]byte { return [][]byte{filled(100, 1)} }
	r, _ := siteRelay(t, answer, &rec, nil, 0)
	for _, p := range []netip.AddrPort{testProberA, testProberB} {
		if err := r.Forward(p, make([]byte, 1200)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "both answers", func() bool { return rec.total() == 200 })
	if a, b, s := rec.to(testProberA), rec.to(testProberB), rec.to(testSite); a != 1 || b != 1 || s != 0 {
		t.Fatalf("answers to A %d, to B %d, to the site %d; want 1, 1 and 0", a, b, s)
	}
	if !r.Has(testProberA) || !r.Has(testProberB) || r.Has(testProberC) {
		t.Fatalf("flows: A %v, B %v, C %v; want A and B only", r.Has(testProberA), r.Has(testProberB), r.Has(testProberC))
	}
}

// A flow with no datagram either way for the idle time ends. The next datagram
// from its prober opens a new one, with a new socket to the site.
func TestProbeRelayEndsIdleFlows(t *testing.T) {
	var rec sendRecord
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	r, dials := siteRelay(t, func([]byte) [][]byte { return nil }, &rec, clock, 0)
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	clock.advance(5 * time.Second)
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil { // refreshes the flow
		t.Fatal(err)
	}
	clock.advance(9 * time.Second)
	r.Sweep()
	if r.Flows() != 1 {
		t.Fatalf("%d flows 9 seconds after the last datagram, with a 10-second idle time", r.Flows())
	}
	clock.advance(2 * time.Second)
	r.Sweep()
	if r.Flows() != 0 {
		t.Fatalf("%d flows 11 seconds after the last datagram", r.Flows())
	}
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if *dials != 2 {
		t.Fatalf("dialled %d times, want 2: one for each flow", *dials)
	}
}

// With room for two flows, a third prober is refused until an idle flow ends.
func TestProbeRelayRefusesNewProbersWhenFull(t *testing.T) {
	var rec sendRecord
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	r, _ := siteRelay(t, func([]byte) [][]byte { return nil }, &rec, clock, 2)
	for _, p := range []netip.AddrPort{testProberA, testProberB} {
		if err := r.Forward(p, make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Forward(testProberC, make([]byte, 100)); !errors.Is(err, ErrTooManyProbes) {
		t.Fatalf("a third prober with two flows open: %v", err)
	}
	if got := r.Stats().Refused; got != 1 {
		t.Fatalf("refused %d, want 1", got)
	}
	// Once the flows of A and B have been idle for the idle time, C has room.
	clock.advance(11 * time.Second)
	if err := r.Forward(testProberC, make([]byte, 100)); err != nil {
		t.Fatalf("a prober after the others went idle: %v", err)
	}
	if r.Flows() != 1 {
		t.Fatalf("%d flows, want 1", r.Flows())
	}
}

func TestProbeRelayRefusesAfterClose(t *testing.T) {
	var rec sendRecord
	r, _ := siteRelay(t, func([]byte) [][]byte { return nil }, &rec, nil, 0)
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if err := r.Forward(testProberA, make([]byte, 100)); !errors.Is(err, ErrProbeRelayClosed) {
		t.Fatalf("after Close: %v", err)
	}
	if r.Flows() != 0 {
		t.Fatalf("%d flows after Close", r.Flows())
	}
}

// The relay on real sockets over the loopback: a site, the server's own socket that
// the prober talks to, and the relay between them. A probe of 1200 bytes draws
// three datagrams and holds the fourth, until the prober's next two datagrams of
// 100 bytes make room for it.
func TestProbeRelayOverLoopbackUDP(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	site := listen()
	go func() { // a site: a datagram of a probe's size gets four of 1000 bytes back
		buf := make([]byte, 2048)
		for {
			n, from, err := site.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n >= 1000 {
				for i := 0; i < 4; i++ {
					site.WriteToUDPAddrPort(filled(1000, byte(i)), from)
				}
			}
		}
	}()
	server := listen()
	r, err := NewProbeRelay(ProbeRelayConfig{
		Target: site.LocalAddr().(*net.UDPAddr).AddrPort(),
		Send: func(to netip.AddrPort, b []byte) error {
			_, err := server.WriteToUDPAddrPort(b, to)
			return err
		},
	}) // no Dial: the relay's own, a UDP socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	go func() { // the server's receive loop: each datagram it does not answer goes to the relay
		buf := make([]byte, 2048)
		for {
			n, from, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			r.Forward(from, buf[:n])
		}
	}()

	prober := listen()
	toServer := server.LocalAddr().(*net.UDPAddr).AddrPort()
	sent := 0
	send := func(n int) {
		if _, err := prober.WriteToUDPAddrPort(make([]byte, n), toServer); err != nil {
			t.Fatal(err)
		}
		sent += n
	}
	// readFor reads what reaches the prober for d, and says how much.
	readFor := func(d time.Duration) (datagrams, bytes int) {
		buf := make([]byte, 2048)
		if err := prober.SetReadDeadline(time.Now().Add(d)); err != nil {
			t.Fatal(err)
		}
		for {
			n, _, err := prober.ReadFromUDPAddrPort(buf)
			if err != nil {
				return datagrams, bytes
			}
			datagrams++
			bytes += n
		}
	}

	send(1200)
	n, b := readFor(time.Second)
	if n != 3 || b != 3000 {
		t.Fatalf("%d datagrams and %d bytes for a probe of 1200; want 3 and 3000, the fourth waiting", n, b)
	}
	if b > 3*sent {
		t.Fatalf("%d bytes sent to the prober for %d sent by it", b, sent)
	}
	send(100)
	send(100)
	n, b = readFor(time.Second)
	if n != 1 || b != 1000 {
		t.Fatalf("%d datagrams and %d bytes once room was made; want the waiting datagram, 1 and 1000", n, b)
	}
	if got := 3000 + b; got > 3*sent {
		t.Fatalf("%d bytes sent to the prober for %d sent by it", got, sent)
	}
}

// A flow lives while either side speaks: a datagram from the site refreshes it,
// so a site that keeps answering keeps the flow open past the prober's idle time.
func TestProbeRelayKeepsAFlowTheSiteSpeaksOn(t *testing.T) {
	var rec sendRecord
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	var site *fakeConn
	cfg := ProbeRelayConfig{
		Target: testSite,
		Send:   rec.send,
		Idle:   10 * time.Second,
		Now:    clock.now,
		Dial: func(target netip.AddrPort) (ProbeConn, error) {
			site = newFakeConn(func([]byte) [][]byte { return nil })
			return site, nil
		},
	}
	r, err := NewProbeRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	clock.advance(9 * time.Second)
	site.out <- filled(100, 7) // the site speaks, nine seconds after the prober
	waitFor(t, "the site's datagram", func() bool { return rec.total() == 100 })
	clock.advance(9 * time.Second) // eighteen seconds after the prober's last datagram
	r.Sweep()
	if r.Flows() != 1 {
		t.Fatalf("the flow ended, though the site spoke nine seconds before the sweep")
	}
}

// Run sweeps the idle flows on its own, until its context is done.
func TestProbeRelayRunSweepsIdleFlows(t *testing.T) {
	var rec sendRecord
	r, err := NewProbeRelay(ProbeRelayConfig{
		Target: testSite,
		Send:   rec.send,
		Idle:   20 * time.Millisecond,
		Dial: func(netip.AddrPort) (ProbeConn, error) {
			return newFakeConn(func([]byte) [][]byte { return nil }), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if err := r.Forward(testProberA, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	waitFor(t, "the idle flow to be swept", func() bool { return r.Flows() == 0 })
	cancel()
	<-done
}

// longPacket is a long-header packet of n bytes, with the given version and
// connection IDs and nothing a relay reads after them.
func longPacket(n int, version uint32, dcid, scid []byte) []byte {
	b := []byte{0xc0, byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version), byte(len(dcid))}
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	for len(b) < n {
		b = append(b, 0xee)
	}
	return b
}

// shortPacket is a short-header packet of n bytes sent to a connection ID.
func shortPacket(n int, dcid []byte) []byte {
	b := append([]byte{0x40}, dcid...)
	for len(b) < n {
		b = append(b, 0xdd)
	}
	return b
}

// A download through the relay: the site answers the first flight with its own
// connection ID and fifty full datagrams, and anything after with fifty more. A
// prober that sends to the site's ID has shown that it receives at its address,
// and gets all of it (what was held for it, then what comes after), as from a
// QUIC server that has validated it; one that has not shown it stays within
// three times what it sent. Found on a real path: an HTTP/3 client
// fetching a page through the relay stopped at 18 kB, which no real site does.
func TestProbeRelayEndsTheLimitForAProberThatUsesTheSitesID(t *testing.T) {
	own := filled(8, 0x11)   // the ID the prober picks for its first flight
	site := filled(8, 0x55)  // the ID the site picks
	short := filled(7, 0x66) // an ID too short to prove anything
	const page = 50 * 1200
	cases := []struct {
		name      string
		siteID    []byte
		version   uint32 // of the site's first answer
		second    []byte // what the prober sends after the site's answer
		validated bool
	}{
		{"a short-header packet to the site's ID", site, 1, shortPacket(40, site), true},
		{"a long-header packet to the site's ID", site, 1, longPacket(60, 1, site, own), true},
		{"a packet to some other ID", site, 1, shortPacket(40, filled(8, 0x77)), false},
		{"an ID of seven bytes", short, 1, shortPacket(40, short), false},
		{"version negotiation, which repeats the prober's ID", own, 0, longPacket(60, 1, own, own), false},
		{"a site that answers with the prober's own ID", own, 1, shortPacket(40, own), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rec sendRecord
			first := true
			answer := func(in []byte) [][]byte {
				var out [][]byte
				if first {
					first = false
					out = append(out, longPacket(1200, tc.version, own, tc.siteID))
				}
				for i := 0; i < 50; i++ {
					out = append(out, shortPacket(1200, own))
				}
				return out
			}
			r, _ := siteRelay(t, answer, &rec, nil, 0)
			if err := r.Forward(testProberA, longPacket(1200, 1, own, own)); err != nil {
				t.Fatal(err)
			}
			// Three datagrams fit within three times the 1200 bytes; 48 wait.
			waitFor(t, "the site's first answer", func() bool { return rec.total() == 3600 && r.Stats().Held == 48 })
			if err := r.Forward(testProberA, tc.second); err != nil {
				t.Fatal(err)
			}
			received := 1200 + len(tc.second)
			if tc.validated {
				waitFor(t, "both pages", func() bool { return rec.total() == 1200+2*page })
				if st := r.Stats(); st.Validated != 1 || st.Dropped != 0 {
					t.Fatalf("stats %+v", st)
				}
				return
			}
			waitFor(t, "the site's pages to be held or dropped", func() bool { st := r.Stats(); return st.Held+st.Dropped >= 98 })
			if got := rec.total(); got > 3*received || r.Stats().Validated != 0 {
				t.Fatalf("%d bytes sent to a prober that sent %d and was not validated (validated: %d)", got, received, r.Stats().Validated)
			}
		})
	}
}

// errOnceConn is a site whose socket reports an error from the network before
// it gives what the site sent, as a connected UDP socket does after a datagram
// the path would not carry.
type errOnceConn struct {
	*fakeConn
	mu   sync.Mutex
	errs int
}

func (c *errOnceConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if c.errs > 0 {
		c.errs--
		c.mu.Unlock()
		return 0, errors.New("message too long")
	}
	c.mu.Unlock()
	return c.fakeConn.Read(b)
}

// A datagram the network refuses is lost, and the flow goes on. Found on a real
// path: an HTTP/3 client probes for a larger packet size with a datagram the
// path to the site did not carry, and the relay, taking the error for the end of
// the flow, never passed on another byte from the site. A socket that reports
// nothing but errors does end its flow.
func TestProbeRelayOutlivesAnErrorFromTheNetwork(t *testing.T) {
	for _, tc := range []struct {
		errs     int
		survives bool
	}{{1, true}, {probeMaxReadErrors, true}, {probeMaxReadErrors + 1, false}} {
		var rec sendRecord
		conn := &errOnceConn{fakeConn: newFakeConn(func(in []byte) [][]byte { return [][]byte{filled(300, 7)} }), errs: tc.errs}
		r, err := NewProbeRelay(ProbeRelayConfig{Target: testSite, Send: rec.send, Dial: func(netip.AddrPort) (ProbeConn, error) { return conn, nil }})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Forward(testProberA, make([]byte, 1200)); err != nil {
			t.Fatal(err)
		}
		if tc.survives {
			waitFor(t, "the site's answer after the errors", func() bool { return rec.total() == 300 })
			if st := r.Stats(); st.SiteErrors != tc.errs || !r.Has(testProberA) {
				t.Fatalf("after %d errors: stats %+v, flow open %v", tc.errs, st, r.Has(testProberA))
			}
		} else {
			waitFor(t, "the flow to end", func() bool { return !r.Has(testProberA) })
			if rec.total() != 0 {
				t.Fatalf("%d bytes sent from a flow that ended", rec.total())
			}
		}
		r.Close()
	}
}

// A prober that has used more IDs of its own than the relay remembers is not
// validated by any: the relay could no longer tell that an ID the site repeats
// was the prober's.
func TestProbeRelayDoesNotValidateAProberOfManyIDs(t *testing.T) {
	var rec sendRecord
	last := filled(8, byte(0x20+probeMaxCIDs))
	answer := func(in []byte) [][]byte { // the site repeats, as its own, the ID each packet was sent to
		if in[0]&0x80 == 0 {
			return [][]byte{filled(1200, 1), filled(1200, 2), filled(1200, 3), filled(1200, 4)}
		}
		dcid, _, _ := longHeaderCIDs(in)
		return [][]byte{longPacket(100, 1, nil, dcid)}
	}
	r, _ := siteRelay(t, answer, &rec, nil, 0)
	for i := 0; i <= probeMaxCIDs; i++ {
		if err := r.Forward(testProberA, longPacket(100, 1, filled(8, byte(0x20+i)), nil)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "the site's answers", func() bool { return rec.total() == 100*(probeMaxCIDs+1) })
	if err := r.Forward(testProberA, shortPacket(100, last)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the site's page to be held", func() bool { return r.Stats().Held >= 1 })
	if st := r.Stats(); st.Validated != 0 || rec.total() > 3*100*(probeMaxCIDs+2) {
		t.Fatalf("validated %d, %d bytes sent for %d received", st.Validated, rec.total(), 100*(probeMaxCIDs+2))
	}
}

// refusingConn is a site whose socket refuses a datagram of more than max bytes.
type refusingConn struct {
	*fakeConn
	max int
}

func (c *refusingConn) Write(b []byte) (int, error) {
	if len(b) > c.max {
		return 0, errors.New("message too long")
	}
	return c.fakeConn.Write(b)
}

// A datagram the socket will not take is lost and no more: Forward does not
// fail, so the datagrams that follow it still go to the site.
func TestProbeRelayLosesOnlyTheDatagramTheNetworkRefuses(t *testing.T) {
	var rec sendRecord
	conn := &refusingConn{fakeConn: newFakeConn(func(in []byte) [][]byte { return [][]byte{filled(len(in), 9)} }), max: 1300}
	r, err := NewProbeRelay(ProbeRelayConfig{Target: testSite, Send: rec.send, Dial: func(netip.AddrPort) (ProbeConn, error) { return conn, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, n := range []int{1200, 1444, 600} {
		if err := r.Forward(testProberA, make([]byte, n)); err != nil {
			t.Fatalf("forwarding %d bytes: %v", n, err)
		}
	}
	waitFor(t, "the answers to the two datagrams that went", func() bool { return rec.total() == 1800 })
	if st := r.Stats(); st.SiteErrors != 1 {
		t.Fatalf("stats %+v", st)
	}
}
