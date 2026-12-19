// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"errors"
	mrand "math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

var (
	clientAddr = netip.MustParseAddrPort("198.51.100.20:40000")
	otherAddr  = netip.MustParseAddrPort("198.51.100.21:40001")
)

func testAcceptor(psk []byte, shape Shape, clock *fakeClock) *Acceptor {
	var now func() time.Time
	if clock != nil {
		now = clock.now
	}
	return NewAcceptor(NewServer([][]byte{psk}, shape), now)
}

func totalLen(ds [][]byte) int {
	n := 0
	for _, d := range ds {
		n += len(d)
	}
	return n
}

// A flight is gathered, answered, and answered again when it comes again: the
// same answer, byte for byte, and not sooner than a moment after the last.
func TestAcceptorAnswersAFlightAndItsRepeats(t *testing.T) {
	psk := crypto.DerivePSK("acceptor test password, long enough")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	a := testAcceptor(psk, DefaultShape, clock)
	client, flight := start(t, psk, newRNG())

	o := a.Offer(clientAddr, flight[0])
	if o.Verdict != FlightWait || o.Out != nil || o.Session != nil {
		t.Fatalf("half a flight: verdict %d, %d datagrams out", o.Verdict, len(o.Out))
	}
	o = a.Offer(clientAddr, flight[1])
	if o.Verdict != FlightAnswered || len(o.Out) != 2 || o.Session == nil || o.Err != nil {
		t.Fatalf("the whole flight: verdict %d, %d datagrams out, session %v, %v", o.Verdict, len(o.Out), o.Session != nil, o.Err)
	}
	answer := o.Out
	srvSess := o.Session

	// The client did not get it and sends its flight again, in new packets.
	again, err := client.Resend()
	if err != nil {
		t.Fatal(err)
	}
	clock.advance(300 * time.Millisecond)
	o = a.Offer(clientAddr, again[0])
	if o.Verdict != FlightRepeat || len(o.Out) != 2 || !bytes.Equal(o.Out[0], answer[0]) || !bytes.Equal(o.Out[1], answer[1]) || o.Session != nil {
		t.Fatalf("the flight again: verdict %d, %d datagrams out, the same answer %v", o.Verdict, len(o.Out), len(o.Out) == 2 && bytes.Equal(o.Out[0], answer[0]))
	}
	// Its second datagram arrives with the first: one answer for the pair.
	o = a.Offer(clientAddr, again[1])
	if o.Verdict != FlightRepeat || o.Out != nil {
		t.Fatalf("the second datagram of the same transmission: verdict %d, %d datagrams out", o.Verdict, len(o.Out))
	}
	clock.advance(99 * time.Millisecond)
	if o = a.Offer(clientAddr, again[0]); o.Out != nil {
		t.Fatalf("99 ms after an answer: %d datagrams out", len(o.Out))
	}
	clock.advance(2 * time.Millisecond)
	if o = a.Offer(clientAddr, again[0]); len(o.Out) != 2 {
		t.Fatalf("101 ms after an answer: %d datagrams out, want the answer", len(o.Out))
	}
	// The client finishes on the answer it was sent again.
	carriesBothWays(t, receiveAll(t, client, answer), srvSess)
}

// What an Acceptor sends an address is at most three times what the address
// has sent it, whatever the shape asks for: an answer of eight datagrams to a
// flight of two goes out six at first, the ServerHello and the reply among them.
func TestAcceptorKeepsToThreeTimesWhatItReceived(t *testing.T) {
	psk := crypto.DerivePSK("acceptor limit password, long enough")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	a := testAcceptor(psk, Shape{Datagram: 1250, Filler: 6}, clock)
	client, flight := start(t, psk, newRNG())
	received, sent := 0, 0
	a.Offer(clientAddr, flight[0])
	received += len(flight[0])
	o := a.Offer(clientAddr, flight[1])
	received += len(flight[1])
	sent += totalLen(o.Out)
	if o.Verdict != FlightAnswered || len(o.Out) != 6 {
		t.Fatalf("an answer of 8 datagrams to 2500 bytes: %d datagrams out, want 6 (7500 bytes)", len(o.Out))
	}
	if sess := receiveAll(t, client, o.Out); sess == nil {
		t.Fatal("the part of the answer the limit let out does not complete the handshake")
	}
	rng := mrand.New(mrand.NewPCG(5, 8))
	answered, whole := 0, 0
	for n := 0; n < 200; n++ {
		clock.advance(time.Duration(rng.IntN(250)) * time.Millisecond)
		d := flight[rng.IntN(2)]
		o := a.Offer(clientAddr, d)
		received += len(d)
		sent += totalLen(o.Out)
		if sent > 3*received {
			t.Fatalf("after %d repeats: %d bytes sent for %d received", n+1, sent, received)
		}
		if len(o.Out) > 0 {
			answered++
		}
		if len(o.Out) == 8 {
			whole++
		}
	}
	// The limit is a ceiling, not a refusal: repeats that come a moment apart are
	// answered, and once the address has sent enough, with the whole answer.
	if answered < 50 || whole == 0 {
		t.Fatalf("of 200 repeats %d were answered, %d with the whole answer of 8 datagrams", answered, whole)
	}
}

// A flight that is not a handshake of this build is handed back whole, in the
// order it came, and so is every datagram of it that follows.
func TestAcceptorHandsBackWhatIsNotOurs(t *testing.T) {
	psk := crypto.DerivePSK("acceptor refusal password, long enough")
	a := testAcceptor(psk, DefaultShape, nil)
	_, flight := start(t, crypto.DerivePSK("another password, long enough"), newRNG())
	if o := a.Offer(clientAddr, flight[1]); o.Verdict != FlightWait {
		t.Fatalf("half a stranger's flight: verdict %d", o.Verdict)
	}
	o := a.Offer(clientAddr, flight[0])
	if o.Verdict != FlightNotOurs || len(o.Held) != 2 || !bytes.Equal(o.Held[0], flight[1]) || !bytes.Equal(o.Held[1], flight[0]) || o.Out != nil || !errors.Is(o.Err, crypto.ErrAuth) {
		t.Fatalf("a stranger's flight: verdict %d, %d held, %d out, %v", o.Verdict, len(o.Held), len(o.Out), o.Err)
	}
	o = a.Offer(clientAddr, flight[0])
	if o.Verdict != FlightNotOurs || len(o.Held) != 1 || !bytes.Equal(o.Held[0], flight[0]) {
		t.Fatalf("a later datagram of it: verdict %d, %d held", o.Verdict, len(o.Held))
	}
	for name, d := range map[string][]byte{
		"a short-header packet": append([]byte{0x41}, randBytes(60)...),
		"a Handshake packet":    append([]byte{0xe3, 0, 0, 0, 1}, randBytes(60)...),
		"another QUIC version":  append([]byte{0xc3, 0, 0, 0, 2}, randBytes(1200)...),
		"nothing":               nil,
	} {
		if o := a.Offer(clientAddr, d); o.Verdict != FlightNotInitial {
			t.Errorf("%s: verdict %d, want FlightNotInitial", name, o.Verdict)
		}
	}
}

// A genuine flight replayed from another address while the first is remembered
// is not answered: the handshake was accepted once.
func TestAcceptorDoesNotAnswerAReplayFromElsewhere(t *testing.T) {
	psk := crypto.DerivePSK("acceptor replay password, long enough")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	a := testAcceptor(psk, DefaultShape, clock)
	_, flight := start(t, psk, newRNG())
	a.Offer(clientAddr, flight[0])
	if o := a.Offer(clientAddr, flight[1]); o.Verdict != FlightAnswered {
		t.Fatalf("verdict %d", o.Verdict)
	}
	a.Offer(otherAddr, flight[0])
	o := a.Offer(otherAddr, flight[1])
	if o.Verdict != FlightNotOurs || o.Out != nil || o.Session != nil || !errors.Is(o.Err, crypto.ErrReplay) {
		t.Fatalf("the flight from another address: verdict %d, %d out, %v", o.Verdict, len(o.Out), o.Err)
	}
	// And from the first address once the flight is forgotten: the same.
	clock.advance(11 * time.Second)
	a.Offer(clientAddr, flight[0])
	o = a.Offer(clientAddr, flight[1])
	if o.Verdict != FlightNotOurs || !errors.Is(o.Err, crypto.ErrReplay) {
		t.Fatalf("the flight again after it was forgotten: verdict %d, %v", o.Verdict, o.Err)
	}
}

// More datagrams than a flight can need, and no ClientHello among them: handed
// back, not gathered for ever.
func TestAcceptorGathersOnlySoMuch(t *testing.T) {
	psk := crypto.DerivePSK("acceptor bound password, long enough")
	a := testAcceptor(psk, DefaultShape, nil)
	_, flight := start(t, psk, newRNG())
	var o Offered
	for n := 0; n <= acceptorMaxHeld; n++ {
		o = a.Offer(clientAddr, flight[0]) // the first half, over and over
		if n < acceptorMaxHeld && o.Verdict != FlightWait {
			t.Fatalf("copy %d of half a flight: verdict %d", n+1, o.Verdict)
		}
	}
	if o.Verdict != FlightNotOurs || len(o.Held) != acceptorMaxHeld+1 {
		t.Fatalf("copy %d: verdict %d, %d held", acceptorMaxHeld+1, o.Verdict, len(o.Held))
	}
}

// With every place taken by half-flights of strangers, a new client is still
// gathered and answered, at the cost of the oldest stranger; and a client that
// has been answered keeps its place, so that its repeats are answered too.
func TestAcceptorMakesRoomForNewFlights(t *testing.T) {
	psk := crypto.DerivePSK("acceptor room password, long enough")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	a := testAcceptor(psk, DefaultShape, clock)
	first, firstFlight := start(t, psk, newRNG())
	a.Offer(clientAddr, firstFlight[0])
	if o := a.Offer(clientAddr, firstFlight[1]); o.Verdict != FlightAnswered {
		t.Fatalf("verdict %d", o.Verdict)
	}
	_, stranger := start(t, psk, newRNG())
	for n := 0; n < acceptorMaxFlights+50; n++ {
		clock.advance(time.Millisecond)
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(n % 250)}), uint16(1024+n))
		a.Offer(from, stranger[0])
	}
	if got := a.Flights(); got != acceptorMaxFlights {
		t.Fatalf("%d flights remembered, want the bound of %d", got, acceptorMaxFlights)
	}
	_, newFlight := start(t, psk, newRNG())
	a.Offer(otherAddr, newFlight[0])
	if o := a.Offer(otherAddr, newFlight[1]); o.Verdict != FlightAnswered {
		t.Fatalf("a new client with every place taken: verdict %d", o.Verdict)
	}
	again, err := first.Resend()
	if err != nil {
		t.Fatal(err)
	}
	if o := a.Offer(clientAddr, again[0]); o.Verdict != FlightRepeat || len(o.Out) != 2 {
		t.Fatalf("the first client's repeat after 1074 strangers: verdict %d, %d out", o.Verdict, len(o.Out))
	}
	clock.advance(11 * time.Second)
	a.Sweep()
	if got := a.Flights(); got != 0 {
		t.Fatalf("%d flights remembered 11 seconds on", got)
	}
}

// lossyHandshake runs a handshake over a path that loses each datagram with
// probability p, in either direction. The client sends its flight again each
// round it has no session; the server answers through an Acceptor. It returns
// how many rounds the client needed and whether both ends hold one session.
func lossyHandshake(t *testing.T, psk []byte, a *Acceptor, clock *fakeClock, rng *mrand.Rand, p float64, from netip.AddrPort) (rounds int, ok bool) {
	t.Helper()
	client, flight := start(t, psk, rng)
	var srvSess, cliSess *crypto.Session
	for rounds = 1; rounds <= 40; rounds++ {
		var back [][]byte
		for _, d := range flight {
			if rng.Float64() < p {
				continue
			}
			o := a.Offer(from, d)
			if o.Session != nil {
				srvSess = o.Session
			}
			back = append(back, o.Out...)
		}
		for _, d := range back {
			if rng.Float64() < p {
				continue
			}
			sess, err := client.Receive(d)
			if err != nil {
				t.Fatalf("Receive: %v", err)
			}
			if sess != nil {
				cliSess = sess
			}
		}
		if cliSess != nil {
			break
		}
		clock.advance(300 * time.Millisecond) // a client's wait before it sends again
		var err error
		if flight, err = client.Resend(); err != nil {
			t.Fatal(err)
		}
	}
	if cliSess == nil || srvSess == nil || cliSess.ID() != srvSess.ID() {
		return rounds, false
	}
	pt, err := srvSess.Open(cliSess.Seal([]byte("x")))
	return rounds, err == nil && string(pt) == "x"
}

// On a path that loses one datagram in five, and on one that loses two in
// five, every handshake completes, in a few rounds; on a clean path, in one.
// What one transmission lost another supplies: a round needs only what is still
// missing to arrive.
func TestHandshakeCompletesOnALossyPath(t *testing.T) {
	psk := crypto.DerivePSK("lossy handshake password, long enough")
	for _, tc := range []struct {
		loss       float64
		worst      int     // no handshake may need more rounds
		meanAtMost float64 // nor the mean exceed this
	}{
		{0, 1, 1},
		{0.2, 12, 2.6},
		{0.4, 25, 5.5},
	} {
		clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
		a := testAcceptor(psk, DefaultShape, clock)
		rng := mrand.New(mrand.NewPCG(uint64(tc.loss*100)+1, 99))
		const runs = 300
		total, worst := 0, 0
		for n := 0; n < runs; n++ {
			from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(n % 200)}), uint16(20000+n))
			rounds, ok := lossyHandshake(t, psk, a, clock, rng, tc.loss, from)
			if !ok {
				t.Fatalf("loss %.0f%%: handshake %d did not complete in %d rounds", tc.loss*100, n, rounds)
			}
			total += rounds
			worst = max(worst, rounds)
			clock.advance(time.Second)
		}
		mean := float64(total) / runs
		t.Logf("loss %.0f%%: %d handshakes, %.2f rounds on average, %d at worst", tc.loss*100, runs, mean, worst)
		if worst > tc.worst || mean > tc.meanAtMost {
			t.Errorf("loss %.0f%%: %.2f rounds on average and %d at worst; want at most %.1f and %d", tc.loss*100, mean, worst, tc.meanAtMost, tc.worst)
		}
	}
}

func FuzzAcceptorOffer(f *testing.F) {
	psk := crypto.DerivePSK("fuzz acceptor password, long enough")
	a := testAcceptor(psk, DefaultShape, nil)
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xc0}, 1250))
	f.Fuzz(func(t *testing.T, b []byte) {
		o := a.Offer(clientAddr, b)
		if o.Session != nil || len(o.Out) != 0 {
			t.Fatalf("a fuzzed datagram was answered: verdict %d", o.Verdict)
		}
	})
}

// A receive loop reads every datagram into one buffer. What the Acceptor has
// gathered of a flight must not change when that buffer is written again.
func TestAcceptorKeepsItsOwnCopyOfWhatItGathers(t *testing.T) {
	psk := crypto.DerivePSK("acceptor buffer password, long enough")
	a := testAcceptor(psk, DefaultShape, nil)
	_, flight := start(t, psk, newRNG())
	buf := make([]byte, 2048)
	n := copy(buf, flight[0])
	if o := a.Offer(clientAddr, buf[:n]); o.Verdict != FlightWait {
		t.Fatalf("verdict %d", o.Verdict)
	}
	n = copy(buf, flight[1]) // the same buffer, the next datagram
	if o := a.Offer(clientAddr, buf[:n]); o.Verdict != FlightAnswered {
		t.Fatalf("the second datagram, read into the buffer the first was in: verdict %d (%v)", o.Verdict, o.Err)
	}
}

// A second handshake from the same address is a handshake of its own: it has
// another connection ID, and gets a session of its own, not the first one's
// answer again.
func TestAcceptorTellsHandshakesOfOneAddressApart(t *testing.T) {
	psk := crypto.DerivePSK("acceptor two handshakes password, long enough")
	a := testAcceptor(psk, DefaultShape, nil)
	_, first := start(t, psk, newRNG())
	a.Offer(clientAddr, first[0])
	o1 := a.Offer(clientAddr, first[1])
	second, flight := start(t, psk, mrand.New(mrand.NewPCG(8, 9)))
	a.Offer(clientAddr, flight[0])
	o2 := a.Offer(clientAddr, flight[1])
	if o1.Verdict != FlightAnswered || o2.Verdict != FlightAnswered || o2.Session == nil || o1.Session.ID() == o2.Session.ID() {
		t.Fatalf("two handshakes from one address: verdicts %d and %d", o1.Verdict, o2.Verdict)
	}
	carriesBothWays(t, receiveAll(t, second, o2.Out), o2.Session)
}

// A handshake under a password the server refuses gets no answer -- not at
// first, and not when the client, unanswered, sends its flight again.
func TestAcceptorDoesNotAnswerARefusedPassword(t *testing.T) {
	kept := crypto.DerivePSK("acceptor kept password, long enough")
	gone := crypto.DerivePSK("acceptor refused password, long enough")
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	a := NewAcceptor(NewServer([][]byte{kept, gone}, DefaultShape), clock.now)
	a.Refuse = func(key int) bool { return key == 1 }

	client, flight := start(t, gone, newRNG())
	a.Offer(clientAddr, flight[0])
	o := a.Offer(clientAddr, flight[1])
	if o.Verdict != FlightRefused || o.Key != 1 || o.Out != nil || o.Session != nil {
		t.Fatalf("a flight under the refused password: verdict %d, key %d, %d out, session %v", o.Verdict, o.Key, len(o.Out), o.Session != nil)
	}
	for n := 0; n < 3; n++ {
		clock.advance(300 * time.Millisecond)
		again, err := client.Resend()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range again {
			if o := a.Offer(clientAddr, d); o.Verdict != FlightRefused || o.Out != nil || o.Key != 1 {
				t.Fatalf("the flight again: verdict %d, %d out", o.Verdict, len(o.Out))
			}
		}
	}
	// The other password is answered as ever.
	_, ok := start(t, kept, newRNG())
	a.Offer(otherAddr, ok[0])
	if o := a.Offer(otherAddr, ok[1]); o.Verdict != FlightAnswered || o.Key != 0 || len(o.Out) != 2 {
		t.Fatalf("the password that is kept: verdict %d, key %d", o.Verdict, o.Key)
	}
}
