// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// pqLinks is a handshake between two ends that announce caps, and a link on
// each session.
func pqLinks(t *testing.T, caps crypto.Caps) (client, server *Link) {
	t.Helper()
	psk := bytes.Repeat([]byte{7}, crypto.PSKSize)
	i, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.NewResponder(psk)
	i.Announce(caps)
	r.Announce(caps)
	hello, err := i.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, ss, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(s *crypto.Session) *Link {
		l, err := New(s, sizing.Window{}, 1452, sizing.Auto)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	return mk(cs), mk(ss)
}

// pqWire carries datagrams between two links and loses those it is told to.
type pqWire struct {
	t              *testing.T
	client, server *Link
	// lose is asked about every datagram: up says the direction, i counts the
	// datagrams of that direction from 0.
	lose     func(up bool, i int) bool
	up, down int   // datagrams offered, by direction
	sizes    []int // every datagram's size
	// ticks is how many times the initiator's timer has fired so far: a datagram
	// offered while it is 0 belongs to a first flight, whose length is drawn.
	ticks, downAtFirstTick int
	toClient               [][]byte
	serverErrs             []error
}

// send delivers the client's datagrams to the server, and whatever each end
// answers with, until neither has anything more to say.
func (w *pqWire) send(fromClient [][]byte) {
	w.t.Helper()
	for len(fromClient) > 0 || len(w.toClient) > 0 {
		for _, d := range fromClient {
			w.sizes = append(w.sizes, len(d))
			lost := w.lose != nil && w.lose(true, w.up)
			w.up++
			if lost {
				continue
			}
			evs, err := w.server.Decode(d)
			if err != nil {
				w.serverErrs = append(w.serverErrs, err)
			}
			for _, ev := range evs {
				if ev.Type == EventReply {
					w.toClient = append(w.toClient, ev.Reply...)
				}
			}
		}
		fromClient = nil
		for _, d := range w.toClient {
			w.sizes = append(w.sizes, len(d))
			lost := w.lose != nil && w.lose(false, w.down)
			w.down++
			if lost {
				continue
			}
			evs, _ := w.client.Decode(d) // a datagram under keys the client does not have yet fails here, as on a real path
			for _, ev := range evs {
				if ev.Type == EventReply {
					fromClient = append(fromClient, ev.Reply...)
				}
			}
		}
		w.toClient = nil
	}
}

// exchange runs the whole exchange and returns how many times the initiator's
// timer had to fire.
func (w *pqWire) exchange() (ticks int) {
	w.t.Helper()
	first, err := w.client.PQInitiate()
	if err != nil {
		w.t.Fatal(err)
	}
	w.send(first)
	for w.client.PQPending() {
		if ticks++; ticks > 60 {
			w.t.Fatalf("the exchange did not finish in %d timer rounds", ticks-1)
		}
		if w.ticks = ticks; ticks == 1 {
			w.downAtFirstTick = w.down
		}
		w.send(w.client.PQTick())
	}
	return ticks
}

// carries checks that an application datagram crosses in both directions.
func carries(t *testing.T, a, b *Link) {
	t.Helper()
	for _, dir := range []struct {
		name     string
		from, to *Link
	}{{"client to server", a, b}, {"server to client", b, a}} {
		wires, err := dir.from.Encode([]byte("application data"))
		if err != nil {
			t.Fatalf("%s: encode: %v", dir.name, err)
		}
		var got []byte
		for _, w := range wires {
			evs, err := dir.to.Decode(w)
			if err != nil {
				t.Fatalf("%s: decode: %v", dir.name, err)
			}
			for _, ev := range evs {
				if ev.Type == EventData {
					got = ev.Data
				}
			}
		}
		if string(got) != "application data" {
			t.Fatalf("%s: delivered %q", dir.name, got)
		}
	}
}

// With nothing lost the exchange is one flight each way, every datagram of it
// the size of a handshake datagram (from HSPadTo to HSMax, of many lengths), and
// no timer fires.
func TestPQExchangeOnACleanPath(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	if !c.PQPending() || !s.PQPending() {
		t.Fatal("a session that announced the exchange is not waiting for it")
	}
	w := &pqWire{t: t, client: c, server: s}
	if ticks := w.exchange(); ticks != 0 {
		t.Fatalf("the initiator's timer fired %d times on a path that lost nothing", ticks)
	}
	if c.PQPending() || s.PQPending() {
		t.Fatal("still waiting after the exchange")
	}
	if w.up < 2*pqKeySymbols+1 || w.up > 2*pqKeySymbols+1+pqExtra/2 ||
		w.down < 2*pqCipherSymbols || w.down > 2*pqCipherSymbols+pqExtra/2 {
		t.Fatalf("%d datagrams up and %d down, want %d to %d (the key twice over and a few more, and one under the new keys) and %d to %d",
			w.up, w.down, 2*pqKeySymbols+1, 2*pqKeySymbols+1+pqExtra/2, 2*pqCipherSymbols, 2*pqCipherSymbols+pqExtra/2)
	}
	lengths := map[int]bool{}
	for i, n := range w.sizes[:len(w.sizes)-1] { // the last is the first packet under the new keys
		if n < crypto.HSPadTo || n > crypto.HSMax {
			t.Fatalf("exchange datagram %d is %d bytes; a handshake datagram is %d to %d", i, n, crypto.HSPadTo, crypto.HSMax)
		}
		lengths[n] = true
	}
	// Over fifty draws from 153 lengths: a fixed length, or a handful, fails this.
	if len(lengths) < 20 {
		t.Fatalf("the exchange's %d datagrams came in %d lengths", len(w.sizes)-1, len(lengths))
	}
	if len(w.serverErrs) != 0 {
		t.Fatalf("the server refused datagrams of the exchange: %v", w.serverErrs)
	}
	carries(t, c, s)
}

// Any n symbols of a flight rebuild it: with every source of both flights lost,
// the repairs alone finish the exchange, still without a timer.
func TestPQExchangeFromRepairsAlone(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	w := &pqWire{t: t, client: c, server: s, lose: func(up bool, i int) bool {
		if up {
			return i < pqKeySymbols
		}
		return i < pqCipherSymbols
	}}
	if ticks := w.exchange(); ticks != 0 {
		t.Fatalf("the timer fired %d times though half of each flight arrived", ticks)
	}
	carries(t, c, s)
}

// The whole first flight of the key is lost: the timer sends more of it until
// the responder can rebuild it.
func TestPQExchangeWhenTheKeyFlightIsLost(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	w := &pqWire{t: t, client: c, server: s}
	w.lose = func(up bool, i int) bool { return up && w.ticks == 0 }
	ticks := w.exchange()
	if ticks == 0 || ticks > 3 {
		t.Fatalf("finished after %d timer rounds, want 1 to 3", ticks)
	}
	carries(t, c, s)
}

// The whole first flight of the ciphertext is lost: the initiator says it holds
// none of it and the responder sends it again.
func TestPQExchangeWhenTheCiphertextFlightIsLost(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	w := &pqWire{t: t, client: c, server: s}
	w.lose = func(up bool, i int) bool { return !up && w.ticks == 0 }
	if ticks := w.exchange(); ticks != 1 {
		t.Fatalf("finished after %d timer rounds, want 1: one count, one answer", ticks)
	}
	carries(t, c, s)
}

// The responder sends what the initiator's count says is missing, and two to
// spare -- not the whole ciphertext again.
func TestPQResponderSendsWhatIsMissing(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	// Of the ciphertext's first flight all but the first n-2 symbols are lost.
	w := &pqWire{t: t, client: c, server: s}
	w.lose = func(up bool, i int) bool { return !up && w.ticks == 0 && i >= pqCipherSymbols-2 }
	if ticks := w.exchange(); ticks != 1 {
		t.Fatalf("finished after %d timer rounds, want 1", ticks)
	}
	if again := w.down - w.downAtFirstTick; again != 2+2 {
		t.Fatalf("the responder sent %d symbols for a count 2 short, want 4", again)
	}
	carries(t, c, s)
}

// On a path that loses two datagrams in five at random the exchange still
// finishes, in a handful of rounds, whatever the pattern.
func TestPQExchangeUnderHeavyRandomLoss(t *testing.T) {
	worst, total := 0, 0
	const runs = 300
	for seed := int64(1); seed <= runs; seed++ {
		c, s := pqLinks(t, crypto.CapPQ)
		rng := rand.New(rand.NewSource(seed))
		w := &pqWire{t: t, client: c, server: s, lose: func(bool, int) bool { return rng.Float64() < 0.4 }}
		ticks := w.exchange()
		total += ticks
		worst = max(worst, ticks)
		// The path is clean from here: what the exchange left must work.
		w.lose = nil
		carries(t, c, s)
	}
	t.Logf("40%% loss, %d runs: %.2f timer rounds on average, %d at worst", runs, float64(total)/runs, worst)
	if worst > 12 {
		t.Fatalf("an exchange took %d timer rounds", worst)
	}
}

// Before the exchange has finished, neither end seals application data, and
// neither takes a frame that is not the exchange's under the first keys.
func TestNothingButTheExchangeUnderTheFirstKeys(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	for name, l := range map[string]*Link{"client": c, "server": s} {
		if _, err := l.Encode([]byte("early")); !errors.Is(err, ErrNotReady) {
			t.Fatalf("%s sealed application data before the exchange: %v", name, err)
		}
	}
	data, err := frame.BuildData([]byte("early"), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if evs, err := s.Decode(c.sess.SealInitial(data)); !errors.Is(err, ErrFirstKeys) || len(evs) != 0 {
		t.Fatalf("a data frame under the first keys, before the exchange: %v, %d events", err, len(evs))
	}

	w := &pqWire{t: t, client: c, server: s}
	w.exchange()
	if evs, err := s.Decode(c.sess.SealInitial(data)); !errors.Is(err, ErrFirstKeys) || len(evs) != 0 {
		t.Fatalf("a data frame under the first keys, after the exchange: %v, %d events", err, len(evs))
	}
	// And a frame of the exchange under the second keys is not one.
	kem, err := frame.BuildKEM(frame.KEMHave, 0, 200, 0, nil, pqFrame)
	if err != nil {
		t.Fatal(err)
	}
	if evs, err := s.Decode(c.sess.Seal(kem)); !errors.Is(err, ErrFirstKeys) || len(evs) != 0 {
		t.Fatalf("an exchange frame under the second keys: %v, %d events", err, len(evs))
	}
	carries(t, c, s)
}

// The responder answers each of the initiator's counts once, and forgets the
// ciphertext as soon as a datagram arrives under the new keys.
func TestPQResponderAnswersACountOnceAndForgets(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	// Everything the server sends is lost, so the exchange stays open on the
	// client and the server keeps its ciphertext.
	w := &pqWire{t: t, client: c, server: s, lose: func(up bool, i int) bool { return !up }}
	first, err := c.PQInitiate()
	if err != nil {
		t.Fatal(err)
	}
	w.send(first)
	if s.PQPending() || s.pq.out == nil {
		t.Fatal("the server has the whole key and has not answered it")
	}
	count := func(try uint8) int {
		kem, err := frame.BuildKEM(frame.KEMHave, uint8(pqCipherSymbols-3), try, 0, nil, pqFrame)
		if err != nil {
			t.Fatal(err)
		}
		evs, err := s.Decode(c.sess.SealInitial(kem))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range evs {
			n += len(ev.Reply)
		}
		return n
	}
	if n := count(201); n != 3+2 {
		t.Fatalf("a count 3 short of the ciphertext was answered with %d symbols, want 5", n)
	}
	if n := count(201); n != 0 {
		t.Fatalf("the same count again was answered with %d symbols", n)
	}
	if n := count(202); n != 3+2 {
		t.Fatalf("the next count was answered with %d symbols, want 5", n)
	}

	// Now let the client finish, and its first datagram under the new keys arrive.
	w.lose = nil
	w.send(c.PQTick())
	if c.PQPending() {
		t.Fatal("the client did not finish")
	}
	if s.pq.out != nil || !s.pq.confirmed.Load() {
		t.Fatal("the server still keeps the ciphertext after a datagram under the new keys")
	}
	carries(t, c, s)
}

// Symbols that do not fit the exchange are ignored: they neither finish it nor
// break it.
func TestPQIgnoresSymbolsThatDoNotFit(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	sym := make([]byte, pqSymbol)
	for name, build := range map[string]func() ([]byte, error){
		"another source count": func() ([]byte, error) { return frame.BuildKEM(frame.KEMKeySource, 5, 0, 0, sym, pqFrame) },
		"an index past the end": func() ([]byte, error) {
			return frame.BuildKEM(frame.KEMKeySource, pqKeySymbols, pqKeySymbols, 0, sym, pqFrame)
		},
		"a short source": func() ([]byte, error) {
			return frame.BuildKEM(frame.KEMKeySource, pqKeySymbols, 0, 0, sym[:10], pqFrame)
		},
		"a short repair":  func() ([]byte, error) { return frame.BuildKEM(frame.KEMKeyRepair, pqKeySymbols, 0, 77, sym, pqFrame) },
		"an unknown kind": func() ([]byte, error) { return frame.BuildKEM(99, pqKeySymbols, 0, 0, sym, pqFrame) },
		"a ciphertext symbol sent to the responder": func() ([]byte, error) {
			return frame.BuildKEM(frame.KEMCipherSource, pqCipherSymbols, 0, 0, sym, pqFrame)
		},
		"a count before there is a ciphertext": func() ([]byte, error) { return frame.BuildKEM(frame.KEMHave, 0, 1, 0, nil, pqFrame) },
	} {
		f, err := build()
		if err != nil {
			t.Fatal(err)
		}
		evs, err := s.Decode(c.sess.SealInitial(f))
		if err != nil || len(evs) != 0 {
			t.Fatalf("%s: %v, %d events", name, err, len(evs))
		}
	}
	if !s.PQPending() {
		t.Fatal("the server finished the exchange on symbols that do not fit it")
	}
	w := &pqWire{t: t, client: c, server: s}
	w.exchange()
	carries(t, c, s)
}

// A session whose ends did not both announce the exchange does none: data
// crosses at once, there is nothing to initiate, and a stray exchange frame is
// nothing.
func TestNoPQExchangeWhereNotAnnounced(t *testing.T) {
	c, s := pqLinks(t, 0)
	if c.PQPending() || s.PQPending() {
		t.Fatal("waiting for an exchange nobody announced")
	}
	if first, err := c.PQInitiate(); err != nil || first != nil {
		t.Fatalf("PQInitiate: %d datagrams, %v", len(first), err)
	}
	if c.PQTick() != nil {
		t.Fatal("the timer has something to send")
	}
	carries(t, c, s)
	kem, err := frame.BuildKEM(frame.KEMKeySource, pqKeySymbols, 0, 0, make([]byte, pqSymbol), pqFrame)
	if err != nil {
		t.Fatal(err)
	}
	if evs, err := s.Decode(c.sess.Seal(kem)); err != nil || len(evs) != 0 {
		t.Fatalf("an exchange frame on a session without the exchange: %v, %d events", err, len(evs))
	}
}

// Over a stream each flight is its sources and nothing more: there is no loss
// for repairs to make up, and an end that kept sending while the other had
// begun to answer could block a stream with no buffer.
func TestPQExchangeOverALosslessWire(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	c.SetLossless()
	s.SetLossless()
	w := &pqWire{t: t, client: c, server: s}
	if ticks := w.exchange(); ticks != 0 {
		t.Fatalf("the timer fired %d times", ticks)
	}
	if w.up != pqKeySymbols+1 || w.down != pqCipherSymbols {
		t.Fatalf("%d datagrams up and %d down, want %d and %d", w.up, w.down, pqKeySymbols+1, pqCipherSymbols)
	}
	carries(t, c, s)
}

// The first flights are not of one length either: over a few dozen clean
// exchanges, each direction's flight comes in more than one count.
func TestPQFlightLengthsVary(t *testing.T) {
	ups, downs := map[int]bool{}, map[int]bool{}
	for n := 0; n < 40; n++ {
		c, s := pqLinks(t, crypto.CapPQ)
		w := &pqWire{t: t, client: c, server: s}
		if ticks := w.exchange(); ticks != 0 {
			t.Fatalf("the timer fired %d times on a clean path", ticks)
		}
		ups[w.up], downs[w.down] = true, true
	}
	// Five counts each, drawn 40 times: one count throughout is about 5^-39 likely.
	if len(ups) < 2 || len(downs) < 2 {
		t.Fatalf("40 exchanges sent %d different counts up and %d down", len(ups), len(downs))
	}
}

// A session of the hybrid handshake has its second keys from the start: the
// link over it waits for no exchange, begins none, carries data at once, and
// says it is secured.
func TestLinkOverAHybridSessionNeedsNoExchange(t *testing.T) {
	psk := bytes.Repeat([]byte{7}, crypto.PSKSize)
	i, err := crypto.NewHybridInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init, err := i.Init(176)
	if err != nil {
		t.Fatal(err)
	}
	reply, ss, _, err := crypto.NewResponder(psk).AcceptHybrid(init, -1, 200)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := i.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	var links []*Link
	for _, s := range []*crypto.Session{cs, ss} {
		l, err := New(s, sizing.Window{}, 1452, sizing.Auto)
		if err != nil {
			t.Fatal(err)
		}
		if l.PQPending() || !l.Secured() {
			t.Fatalf("a link over a hybrid session: waiting for the exchange %v, secured %v", l.PQPending(), l.Secured())
		}
		first, err := l.PQInitiate()
		if err != nil || first != nil {
			t.Fatalf("PQInitiate on a hybrid session gave %d datagrams and %v", len(first), err)
		}
		if l.PQTick() != nil {
			t.Fatal("the exchange's timer sent something on a hybrid session")
		}
		links = append(links, l)
	}
	carries(t, links[0], links[1])
	// The first application datagram is under the second keys.
	wires, err := links[0].Encode([]byte("x"))
	if err != nil || len(wires) == 0 {
		t.Fatalf("encode: %v", err)
	}
	if pk := crypto.ParseCounter(binary.BigEndian.Uint64(wires[0][4:12])); !pk.Upgraded {
		t.Fatal("a hybrid session's data went out under the first keys")
	}
}

// A plain session that announced the exchange still waits for it: the change
// for hybrid sessions took nothing from the others.
func TestLinkOverAPlainSessionStillWaitsForTheExchange(t *testing.T) {
	c, s := pqLinks(t, crypto.CapPQ)
	if !c.PQPending() || !s.PQPending() || c.Secured() || s.Secured() {
		t.Fatalf("pending %v and %v, secured %v and %v", c.PQPending(), s.PQPending(), c.Secured(), s.Secured())
	}
	if _, err := c.Encode([]byte("too early")); !errors.Is(err, ErrNotReady) {
		t.Fatalf("data before the exchange: %v", err)
	}
	w := &pqWire{t: t, client: c, server: s}
	w.exchange()
	if !c.Secured() || !s.Secured() {
		t.Fatal("not secured after the exchange")
	}
}
