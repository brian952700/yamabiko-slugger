// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

func newRNG() *mrand.Rand { return mrand.New(mrand.NewPCG(3, 5)) }

func testTemplate(t *testing.T) *Template {
	t.Helper()
	tmpl, err := NewTemplate(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

// randBytes is n random bytes. A failed random source is a panic: nothing a test
// can do about it, and no test should go on with zeros in place of keys.
func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// start is a client's handshake under psk and its first flight.
func start(t *testing.T, psk []byte, rng *mrand.Rand) (*ClientHandshake, [][]byte) {
	t.Helper()
	c, flight, err := StartHandshake(testTemplate(t), psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	return c, flight
}

// receiveAll gives the client every datagram, and returns the session if one
// came of them.
func receiveAll(t *testing.T, c *ClientHandshake, ds [][]byte) *crypto.Session {
	t.Helper()
	for _, d := range ds {
		sess, err := c.Receive(d)
		if err != nil {
			t.Fatalf("Receive: %v", err)
		}
		if sess != nil {
			return sess
		}
	}
	return nil
}

func carriesBothWays(t *testing.T, cli, srv *crypto.Session) {
	t.Helper()
	if cli == nil || srv == nil {
		t.Fatalf("sessions: client %v, server %v", cli != nil, srv != nil)
	}
	if cli.ID() != srv.ID() || !cli.Upgraded() || !srv.Upgraded() {
		t.Fatalf("sessions %d and %d, upgraded %v and %v", cli.ID(), srv.ID(), cli.Upgraded(), srv.Upgraded())
	}
	for _, dir := range []struct {
		name     string
		from, to *crypto.Session
	}{{"client to server", cli, srv}, {"server to client", srv, cli}} {
		pt, err := dir.to.Open(dir.from.Seal([]byte("after the handshake")))
		if err != nil || string(pt) != "after the handshake" {
			t.Fatalf("%s: %q, %v", dir.name, pt, err)
		}
	}
}

// The whole handshake on a path that loses nothing: two datagrams each way, of
// the browser's size, and one session at both ends.
func TestHandshakeOverTheCarrier(t *testing.T) {
	psk := crypto.DerivePSK("carrier test password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	client, flight := start(t, psk, newRNG())
	if len(flight) != 2 {
		t.Fatalf("the client's flight is %d datagrams; a Chrome-sized hello takes 2", len(flight))
	}
	out, srvSess, key, err := server.Answer(flight, randBytes(8))
	if err != nil || key != 0 {
		t.Fatalf("the server did not answer its own client: key %d, %v", key, err)
	}
	if len(out) != 2 {
		t.Fatalf("the server's flight is %d datagrams, want 2: a ServerHello and the reply", len(out))
	}
	for i, d := range append(append([][]byte(nil), flight...), out...) {
		if len(d) != 1250 {
			t.Fatalf("datagram %d is %d bytes, want 1250", i, len(d))
		}
	}
	carriesBothWays(t, receiveAll(t, client, out), srvSess)

	// With filler the answer is longer, and the client needs none of it.
	filled := NewServer([][]byte{psk}, Shape{Datagram: 1250, Filler: 3})
	client, flight = start(t, psk, newRNG())
	out, srvSess, _, err = filled.Answer(flight, randBytes(8))
	if err != nil || len(out) != 5 {
		t.Fatalf("with three filler datagrams the flight is %d datagrams (%v), want 5", len(out), err)
	}
	carriesBothWays(t, receiveAll(t, client, out[:2]), srvSess)
}

// The client takes the answer in any order, with copies and strays among it.
func TestClientTakesTheAnswerInAnyOrder(t *testing.T) {
	psk := crypto.DerivePSK("carrier order password, long enough")
	server := NewServer([][]byte{psk}, Shape{Datagram: 1250, Filler: 2})
	short := append([]byte{0x40}, randBytes(1249)...) // a short-header packet of the same size
	for name, order := range map[string]func(o [][]byte) [][]byte{
		"reversed":             func(o [][]byte) [][]byte { return [][]byte{o[3], o[2], o[1], o[0]} },
		"the reply first":      func(o [][]byte) [][]byte { return [][]byte{o[1], o[0]} },
		"filler first":         func(o [][]byte) [][]byte { return [][]byte{o[2], o[3], o[0], o[1]} },
		"every datagram twice": func(o [][]byte) [][]byte { return [][]byte{o[0], o[0], o[1], o[1]} },
		"strays among it": func(o [][]byte) [][]byte {
			return [][]byte{randBytes(1250), short, o[0], randBytes(40), nil, randBytes(1250), o[1]}
		},
	} {
		client, flight := start(t, psk, newRNG())
		out, srvSess, _, err := server.Answer(flight, randBytes(8))
		if err != nil {
			t.Fatal(err)
		}
		sess := receiveAll(t, client, order(out))
		if sess == nil {
			t.Fatalf("%s: no session", name)
		}
		carriesBothWays(t, sess, srvSess)
	}
	// Half an answer is no answer, whichever half.
	for _, half := range []int{0, 1} {
		client, flight := start(t, psk, newRNG())
		out, _, _, err := server.Answer(flight, randBytes(8))
		if err != nil {
			t.Fatal(err)
		}
		if sess := receiveAll(t, client, [][]byte{out[half], out[2], out[3]}); sess != nil {
			t.Fatalf("a session from datagram %d and filler alone", half)
		}
	}
}

// forgedServerHello is an Initial datagram for client c holding a well-formed
// ServerHello with keys of the forger's own: anyone on the path can make one,
// since the Initial keys come from the connection ID in the clear.
func forgedServerHello(t *testing.T, c *ClientHandshake) []byte {
	t.Helper()
	var random [32]byte
	copy(random[:], randBytes(32))
	sh, err := BuildServerHello(ServerHelloFill{Random: random, Suite: SuiteAES128GCMSHA256, Group: GroupX25519MLKEM768, KeyExchange: randBytes(hybridServerShareLen)})
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := DeriveInitialSecrets(c.dcid)
	if err != nil {
		t.Fatal(err)
	}
	first, err := assembleInitial(secrets.Server, sh, FlightParams{SCID: randBytes(8), DatagramSize: c.shape.Datagram}, nil)
	if err != nil || len(first) != 1 {
		t.Fatalf("forging a ServerHello: %d datagrams, %v", len(first), err)
	}
	return first[0]
}

// A forged ServerHello, and forged Handshake packets, arriving before the
// genuine answer do not end the handshake: the genuine answer completes it.
func TestAForgedAnswerDoesNotEndTheHandshake(t *testing.T) {
	psk := crypto.DerivePSK("carrier forgery password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	client, flight := start(t, psk, newRNG())
	out, srvSess, _, err := server.Answer(flight, randBytes(8))
	if err != nil {
		t.Fatal(err)
	}
	forgedHS := append([]byte(nil), out[1]...)
	copy(forgedHS[40:], randBytes(200)) // the genuine header, a body of the forger's
	var arrivals [][]byte
	for n := 0; n < 3; n++ {
		arrivals = append(arrivals, forgedServerHello(t, client))
	}
	arrivals = append(arrivals, forgedHS, out[1], out[0])
	sess := receiveAll(t, client, arrivals)
	if sess == nil {
		t.Fatal("the genuine answer did not complete the handshake after forged ones")
	}
	carriesBothWays(t, sess, srvSess)

	// Forged ones alone complete nothing.
	client, _ = start(t, psk, newRNG())
	if sess := receiveAll(t, client, [][]byte{forgedServerHello(t, client), forgedHS}); sess != nil {
		t.Fatal("a session from a forged answer")
	}
}

// A flight sent again is the same ClientHello in new packets, numbered on from
// the last, and a server reads it whichever transmission each half came in.
func TestResendIsTheSameHelloInNewPackets(t *testing.T) {
	psk := crypto.DerivePSK("carrier resend password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	client, first := start(t, psk, newRNG())
	second, err := client.Resend()
	if err != nil {
		t.Fatal(err)
	}
	third, err := client.Resend()
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 2 || bytes.Equal(first[0], second[0]) || bytes.Equal(first[1], second[1]) {
		t.Fatal("a flight sent again is not new packets")
	}
	secrets, err := DeriveInitialSecrets(client.dcid)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range [][]byte{first[0], first[1], second[0], second[1], third[0], third[1]} {
		h, err := ParseInitialHeader(d)
		if err != nil {
			t.Fatal(err)
		}
		_, pn, _, err := secrets.Client.Open(d[:h.End], h.PNOffset, int64(i))
		if err != nil || pn != uint64(i+1) {
			t.Fatalf("datagram %d carries packet number %d (%v), want %d", i, pn, err, i+1)
		}
	}
	for _, f := range [][][]byte{first, second, third} {
		got, _, err := ReadClientInitial(f)
		if err != nil || !bytes.Equal(got, client.hello) {
			t.Fatalf("a transmission does not carry the handshake's ClientHello: %v", err)
		}
	}
	// The first half of one transmission and the second of another, with a copy.
	out, srvSess, _, err := server.Answer([][]byte{third[1], first[0], third[1]}, randBytes(8))
	if err != nil {
		t.Fatalf("halves of two transmissions: %v", err)
	}
	carriesBothWays(t, receiveAll(t, client, out), srvSess)
}

// What the server says of a flight it does not answer, and that it sends
// nothing for it.
func TestServerAnswersOnlyAuthenticFlights(t *testing.T) {
	psk := crypto.DerivePSK("server test password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	refused := func(name string, flight [][]byte, want error) {
		t.Helper()
		out, sess, _, err := server.Answer(flight, randBytes(8))
		if !errors.Is(err, want) || out != nil || sess != nil {
			t.Errorf("%s: %d datagrams, session %v, error %v; want %v and nothing sent", name, len(out), sess != nil, err, want)
		}
	}
	_, wrong := start(t, crypto.DerivePSK("wrong password, long enough"), newRNG())
	refused("another password", wrong, crypto.ErrAuth)

	client, flight := start(t, psk, newRNG())
	refused("the first datagram alone", flight[:1], ErrIncomplete)
	refused("the second datagram alone", flight[1:], ErrIncomplete)
	if _, _, _, err := server.Answer(flight, randBytes(8)); err != nil {
		t.Fatalf("the whole flight: %v", err)
	}
	refused("the same flight again", flight, crypto.ErrReplay)

	// The RFC's client Initial: a ClientHello with an X25519 share only.
	secrets, err := DeriveInitialSecrets(rfcDCID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := secrets.AssembleClientInitial(unhex(t, rfcClientFrames)[4:245], FlightParams{DCID: rfcDCID, DatagramSize: 1250, FirstPacket: 1})
	if err != nil {
		t.Fatal(err)
	}
	refused("a hello without the hybrid share", plain, ErrNotOurs)

	withHello := func(mutate func(*ClientHello), trailer []byte) [][]byte {
		c, _ := start(t, psk, newRNG())
		ch, _, err := ParseClientHello(c.hello)
		if err != nil {
			t.Fatal(err)
		}
		mutate(ch)
		secrets, err := DeriveInitialSecrets(c.dcid)
		if err != nil {
			t.Fatal(err)
		}
		f, err := secrets.AssembleClientInitial(append(ch.Marshal(), trailer...), FlightParams{DCID: c.dcid, DatagramSize: 1250, FirstPacket: 1})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	setExt := func(typ uint16, body func([]byte) []byte) func(*ClientHello) {
		return func(ch *ClientHello) {
			for i, e := range ch.Extensions {
				if e.Type == typ {
					ch.Extensions[i].Data = body(e.Data)
				}
			}
		}
	}
	if _, _, _, err := server.Answer(withHello(func(*ClientHello) {}, nil), randBytes(8)); err != nil {
		t.Fatalf("a hello rebuilt unchanged by the test: %v", err)
	}
	refused("a byte after the hello", withHello(func(*ClientHello) {}, []byte{0}), ErrNotOurs)
	refused("no TLS 1.3 suite", withHello(func(ch *ClientHello) { ch.CipherSuites = []uint16{0xc02f} }, nil), ErrNotOurs)
	refused("an ECH payload one byte longer than a browser's", withHello(setExt(ExtEncryptedClientHello, func(b []byte) []byte {
		payload, err := parseECHBody(b)
		if err != nil {
			t.Fatal(err)
		}
		return echBody(1, randBytes(32), append(payload, 0))
	}), nil), ErrNotOurs)
	refused("an ECH extension in its inner form", withHello(setExt(ExtEncryptedClientHello, func(b []byte) []byte {
		c := append([]byte(nil), b...)
		c[0] = 1
		return c
	}), nil), ErrNotOurs)
	refused("an X25519 share that is not the hybrid's", withHello(setExt(ExtKeyShare, func(b []byte) []byte {
		c := append([]byte(nil), b...)
		c[len(c)-1] ^= 1 // the last byte of the standalone X25519 share
		return c
	}), nil), ErrNotOurs)
	_ = client

	// Not a ClientHello at all, said at once rather than waited for.
	c2, _ := start(t, psk, newRNG())
	s2, _ := DeriveInitialSecrets(c2.dcid)
	notHello, err := s2.AssembleClientInitial([]byte{2, 0, 0, 1, 0}, FlightParams{DCID: c2.dcid, DatagramSize: 1250, FirstPacket: 1})
	if err != nil {
		t.Fatal(err)
	}
	refused("a handshake message that is not a ClientHello", notHello, ErrNotOurs)
	// One that says it is longer than what has come is refused at once too: no
	// amount of what follows makes it a ClientHello.
	partial, err := s2.AssembleClientInitial([]byte{2, 0, 4, 0, 9, 9}, FlightParams{DCID: c2.dcid, DatagramSize: 1250, FirstPacket: 1})
	if err != nil {
		t.Fatal(err)
	}
	refused("the start of a longer message that is not a ClientHello", partial, ErrNotOurs)
	huge, err := s2.AssembleClientInitial([]byte{1, 0xff, 0xff, 0xff, 0}, FlightParams{DCID: c2.dcid, DatagramSize: 1250, FirstPacket: 1})
	if err != nil {
		t.Fatal(err)
	}
	refused("a ClientHello that says it is 16 MiB long", huge, ErrNotOurs)
}

// Every length a browser's placeholder ECH payload takes is used by a client
// and taken by a server.
func TestClientUsesABrowsersECHLengths(t *testing.T) {
	psk := crypto.DerivePSK("ech length password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	rng := newRNG()
	seen := map[int]int{}
	for n := 0; n < 60; n++ {
		c, flight := start(t, psk, rng)
		ech, ok := c.ch.Extension(ExtEncryptedClientHello)
		if !ok {
			t.Fatal("no ECH extension")
		}
		payload, err := parseECHBody(ech)
		if err != nil {
			t.Fatal(err)
		}
		seen[len(payload)]++
		// As the capture's: 10 bytes of fields, a 32-byte key, the payload.
		if len(ech) != 10+32+len(payload) {
			t.Fatalf("ECH extension of %d bytes for a payload of %d", len(ech), len(payload))
		}
		if _, _, _, err := server.Answer(flight, randBytes(8)); err != nil {
			t.Fatalf("a payload of %d bytes: %v", len(payload), err)
		}
	}
	for _, l := range []int{144, 176, 208, 240} {
		if seen[l] == 0 {
			t.Errorf("no handshake in 60 used a payload of %d bytes", l)
		}
	}
	if len(seen) != 4 {
		t.Errorf("payload lengths used: %v; a browser's are 144, 176, 208 and 240", seen)
	}
}

// The server's first packet acknowledges the client's, as a server's does: its
// first frame is an ACK of the largest packet number the flight carried.
func TestServerAcknowledgesTheFlight(t *testing.T) {
	psk := crypto.DerivePSK("ack test password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	client, _ := start(t, psk, newRNG())
	again, err := client.Resend() // packets 3 and 4
	if err != nil {
		t.Fatal(err)
	}
	out, _, _, err := server.Answer(again, randBytes(8))
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := DeriveInitialSecrets(client.dcid)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseInitialHeader(out[0])
	if err != nil {
		t.Fatal(err)
	}
	_, _, payload, err := secrets.Server.Open(out[0][:h.End], h.PNOffset, -1)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := ParseFrames(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) < 2 || frames[0].Type != FrameAck || frames[0].Largest != 4 || frames[1].Type != FrameCrypto {
		t.Fatalf("the server's Initial begins with frames %+v; want an ACK of packet 4, then CRYPTO", frames[:min(2, len(frames))])
	}
	if len(h.SCID) != 8 || len(h.DCID) != 0 {
		t.Fatalf("the server's Initial has a %d-byte destination and %d-byte source connection ID; want 0 and 8", len(h.DCID), len(h.SCID))
	}
}

// What an observer sees of the flights.
func TestTheFlightsLookLikeAHandshake(t *testing.T) {
	psk := crypto.DerivePSK("carrier shape password, long enough")
	server := NewServer([][]byte{psk}, Shape{Datagram: 1250, Filler: 1})
	_, flight := start(t, psk, newRNG())
	hello, _, err := ReadClientInitial(flight)
	if err != nil {
		t.Fatalf("an observer holding the connection ID cannot read the flight: %v", err)
	}
	ch, _, err := ParseClientHello(hello)
	if err != nil {
		t.Fatal(err)
	}
	if share, ok := hybridShareOf(ch); !ok || len(share) != 1216 {
		t.Fatalf("hybrid share of %d bytes, want Chrome's 1216", len(share))
	}
	if ch.ServerName() != "www.example.org" {
		t.Fatalf("server name %q", ch.ServerName())
	}
	if bytes.Contains(hello, []byte("tsubasa")) {
		t.Fatal("the name of the protocol is in the clear")
	}
	out, _, _, err := server.Answer(flight, randBytes(8))
	if err != nil {
		t.Fatal(err)
	}
	if out[0][0]&0xf0 != 0xc0 {
		t.Fatalf("the server's first datagram begins %#02x; an Initial begins 0xc.", out[0][0])
	}
	for i, d := range out[1:] {
		if d[0]&0xf0 != 0xe0 {
			t.Fatalf("datagram %d of the answer begins %#02x; a Handshake packet begins 0xe.", i+1, d[0])
		}
	}
}

// hpOf is the header key of an answer, as the client derives it.
func hpOf(t *testing.T, psk []byte, c *ClientHandshake, out [][]byte) (cipher.Block, []byte) {
	t.Helper()
	stream, _, _, _, err := openInitial(out[:1], c.dcid, func(s InitialSecrets) InitialKeys { return s.Server })
	if err != nil {
		t.Fatal(err)
	}
	sh, _, err := ParseServerHello(stream)
	if err != nil {
		t.Fatal(err)
	}
	ks, ok := sh.ServerKeyShare()
	if !ok {
		t.Fatal("no key share")
	}
	ephS := ks.Key[crypto.HybridKEMCipherSize:]
	hp, err := handshakeHP(psk, c.x25519, ephS)
	if err != nil {
		t.Fatal(err)
	}
	return hp, ephS
}

// The packet numbers of the Handshake packets are read only with the password
// and both ephemeral keys: the reply is packet 0 and the filler 1, 2, ... under
// the right key, and under another the numbers are noise.
func TestHandshakeHeadersNeedThePasswordAndTheKeys(t *testing.T) {
	psk := crypto.DerivePSK("header key password, long enough")
	server := NewServer([][]byte{psk}, Shape{Datagram: 1250, Filler: 3})
	client, flight := start(t, psk, newRNG())
	out, _, _, err := server.Answer(flight, randBytes(8))
	if err != nil {
		t.Fatal(err)
	}
	good, ephS := hpOf(t, psk, client, out)
	for i, d := range out[1:] {
		pn, body, err := openHandshakePacket(good, d)
		if err != nil || pn != uint32(i) || len(body) != 1250-handshakeHeaderLen(nil, make([]byte, 8)) {
			t.Fatalf("handshake datagram %d: number %d, %d bytes, %v", i, pn, len(body), err)
		}
	}
	wrongPSK, err := handshakeHP(crypto.DerivePSK("not the password, long enough"), client.x25519, ephS)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeys, err := handshakeHP(psk, client.x25519, randBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	for name, hp := range map[string]cipher.Block{"another password": wrongPSK, "other ephemeral keys": wrongKeys} {
		right := 0
		for i, d := range out[1:] {
			if pn, _, err := openHandshakePacket(hp, d); err == nil && pn == uint32(i) {
				right++
			}
		}
		if right != 0 {
			t.Errorf("under %s, %d of 4 packet numbers read right", name, right)
		}
	}
}

// Ends with no protocol version in common: the server answers, with no session,
// and the client's error names the server's range.
func TestNoCommonVersionIsSaidThroughTheCarrier(t *testing.T) {
	psk := crypto.DerivePSK("version test password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	server.Responder().Speak(5, 6)
	client, flight := start(t, psk, newRNG())
	out, sess, _, err := server.Answer(flight, randBytes(8))
	var ve *crypto.VersionError
	if sess != nil || len(out) != 2 || !errors.As(err, &ve) {
		t.Fatalf("server: session %v, %d datagrams, error %v", sess != nil, len(out), err)
	}
	var got error
	for _, d := range out {
		if _, got = client.Receive(d); got != nil {
			break
		}
	}
	if !errors.As(got, &ve) || ve.PeerMin != 5 || ve.PeerMax != 6 {
		t.Fatalf("client: %v; want an error naming versions 5 to 6", got)
	}
}

// A handshake packet's parts are checked: its type, its version, its length,
// the length of its connection IDs, and that it fills its datagram.
func TestHandshakePacketChecks(t *testing.T) {
	hp, err := handshakeHP(randBytes(32), randBytes(32), randBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	scid := randBytes(8)
	const size = 1250
	body := randBytes(size - handshakeHeaderLen(nil, scid))
	good, err := handshakePacket(hp, nil, scid, 7, body, size)
	if err != nil {
		t.Fatal(err)
	}
	if pn, got, err := openHandshakePacket(hp, good); err != nil || pn != 7 || !bytes.Equal(got, body) {
		t.Fatalf("the genuine packet: number %d, %v", pn, err)
	}
	change := func(f func(c []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	for name, tc := range map[string]struct {
		pkt  []byte
		want error
	}{
		"an Initial packet's type": {change(func(c []byte) []byte { c[0] = 0xc0 | c[0]&0x0f; return c }), ErrNotLong},
		"another version":          {change(func(c []byte) []byte { c[4] = 2; return c }), ErrNotLong},
		"one byte short":           {good[:size-1], ErrShortPacket},
		"a length one byte less":   {change(func(c []byte) []byte { c[16]--; return c }), ErrShortPacket}, // the length field's low byte
		"a 21-byte source connection ID": {change(func(c []byte) []byte {
			c[6] = 21
			return c
		}), ErrShortPacket},
		"a 21-byte destination connection ID": {change(func(c []byte) []byte {
			c[5] = 21
			return c
		}), ErrShortPacket},
	} {
		if _, _, err := openHandshakePacket(hp, tc.pkt); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v; want %v", name, err, tc.want)
		}
	}
	// Connection IDs are at most 20 bytes, as QUIC version 1 has them: a packet
	// well formed in every other way opens with 20 and not with 21.
	for _, tc := range []struct {
		name       string
		dcid, scid []byte
		opens      bool
	}{
		{"a 20-byte destination connection ID", randBytes(20), scid, true},
		{"a 20-byte source connection ID", nil, randBytes(20), true},
		{"a well-formed packet with a 21-byte destination connection ID", randBytes(21), scid, false},
		{"a well-formed packet with a 21-byte source connection ID", nil, randBytes(21), false},
	} {
		pkt, err := handshakePacket(hp, tc.dcid, tc.scid, 1, randBytes(size-handshakeHeaderLen(tc.dcid, tc.scid)), size)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = openHandshakePacket(hp, pkt)
		if tc.opens && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.opens && !errors.Is(err, ErrShortPacket) {
			t.Errorf("%s: %v; want ErrShortPacket", tc.name, err)
		}
	}
	// A length that cannot hold a packet number and a sample.
	tiny := []byte{0xe3, 0, 0, 0, 1, 0, 8}
	tiny = append(tiny, scid...)
	tiny = appendVarint(tiny, 10, 2)
	tiny = append(tiny, randBytes(10)...)
	if _, _, _, _, err := parseHandshakeHeader(tiny); !errors.Is(err, ErrShortPacket) {
		t.Errorf("a packet of length 10: %v; want ErrShortPacket", err)
	}
	// A payload that does not fill the datagram is not made.
	if _, err := handshakePacket(hp, nil, scid, 0, body[:len(body)-1], size); err == nil {
		t.Error("a packet that does not fill its datagram was made")
	}
}

// The ECH extension is read only in its outer form and whole.
func TestECHBodyIsReadOnlyWhole(t *testing.T) {
	outer := echBody(1, randBytes(32), []byte("payload"))
	if p, err := parseECHBody(outer); err != nil || string(p) != "payload" {
		t.Fatalf("the outer form: %q, %v", p, err)
	}
	inner := append([]byte(nil), outer...)
	inner[0] = 1
	for name, b := range map[string][]byte{
		"an inner form":                  inner,
		"a payload running past the end": outer[:len(outer)-1],
		"no payload field":               outer[:len(outer)-len("payload")-2],
		"a byte after the payload":       append(append([]byte(nil), outer...), 0),
		"nothing":                        nil,
	} {
		if _, err := parseECHBody(b); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%s: %v; want ErrNotOurs", name, err)
		}
	}
}

func FuzzServerAnswer(f *testing.F) {
	psk := crypto.DerivePSK("fuzz server password, long enough")
	server := NewServer([][]byte{psk}, DefaultShape)
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xc0}, 1250))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, sess, _, _ := server.Answer([][]byte{b}, make([]byte, 8))
		if out != nil || sess != nil {
			t.Fatalf("a fuzzed flight was answered: %d datagrams, session %v", len(out), sess != nil)
		}
	})
}

func FuzzClientReceive(f *testing.F) {
	psk := crypto.DerivePSK("fuzz client password, long enough")
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xc0}, 1250))
	f.Add(bytes.Repeat([]byte{0xe3}, 1250))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, _, err := StartHandshake(testTemplateF(), psk, "www.example.org", nil, DefaultShape, newRNG())
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n < 3; n++ {
			if sess, _ := c.Receive(b); sess != nil {
				t.Fatal("a session from a fuzzed datagram")
			}
		}
	})
}

// testTemplateF is the template for fuzz targets, which have no *testing.T at
// the point they need it.
func testTemplateF() *Template {
	tmpl, err := ChromeQUIC()
	if err != nil {
		panic(err)
	}
	return tmpl
}

// siteFlight is a site's first flight as a probe reports it: here one measured
// from a real site, which acknowledges each of the client's two datagrams in an
// Initial packet of its own before the one with its ServerHello, and sends its
// certificate in three and a half Handshake datagrams.
func siteFlight() []SiteDatagram {
	return []SiteDatagram{
		{Size: 40, Packets: []SitePacket{{Kind: 'i', Size: 40, Ack: true}}},
		{Size: 1250, Packets: []SitePacket{{Kind: 'i', Size: 1250, Ack: true}}},
		{Size: 1250, Packets: []SitePacket{{Kind: 'i', Size: 1250, Crypto: [][2]int{{0, 1178}}}}},
		{Size: 1250, Packets: []SitePacket{{Kind: 'h', Size: 1250}}},
		{Size: 1250, Packets: []SitePacket{{Kind: 'h', Size: 1250}}},
		{Size: 1250, Packets: []SitePacket{{Kind: 'h', Size: 1250}}},
		{Size: 604, Packets: []SitePacket{{Kind: 'h', Size: 604}}},
	}
}

// A server that has been given its site's first flight answers datagram for
// datagram as the site does: the same sizes, the same kinds, Initial packets that
// open, for anyone, to an acknowledgement where the site's do and to the whole
// ServerHello where the site's begins; and within three times what the client
// sent. The client needs two of the seven, the ServerHello's and the reply's,
// and completes from those alone or from all in any order.
func TestServerFlightFollowsItsSites(t *testing.T) {
	psk := crypto.DerivePSK("site flight password, long enough")
	rng := mrand.New(mrand.NewPCG(11, 11))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer([][]byte{psk}, DefaultShape)
	if !srv.SetQUICFlights([]SiteQUIC{{Hello: quicServerHelloLen(), Datagrams: siteFlight()}}) {
		t.Fatal("the site's flight was not taken")
	}
	answerTo := func() (*ClientHandshake, [][]byte, *crypto.Session, int) {
		cl, flight, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
		if err != nil {
			t.Fatal(err)
		}
		sent := 0
		for _, d := range flight {
			sent += len(d)
		}
		answer, sess, _, err := srv.Answer(flight, bytes.Repeat([]byte{1}, connIDLen))
		if err != nil {
			t.Fatal(err)
		}
		return cl, answer, sess, sent
	}
	cl, answer, ssess, sent := answerTo()
	var sizes []int
	kinds, total := "", 0
	for _, d := range answer {
		sizes = append(sizes, len(d))
		total += len(d)
		if d[0]&0xf0 == 0xc0 {
			kinds += "i"
		} else if d[0]&0xf0 == 0xe0 {
			kinds += "h"
		} else {
			kinds += "?"
		}
	}
	if !slices.Equal(sizes, []int{40, 1250, 1250, 1250, 1250, 1250, 604}) || kinds != "iiihhhh" || total > 3*sent {
		t.Fatalf("the answer: sizes %v kinds %s, %d bytes for %d received", sizes, kinds, total, sent)
	}
	// What the Initial packets hold, read as an observer reads them.
	secrets, err := DeriveInitialSecrets(cl.dcid)
	if err != nil {
		t.Fatal(err)
	}
	var hello CryptoStream
	for i, want := range []string{"ack", "ack", "crypto"} {
		got, _, _ := sitePackets(answer[i], secrets.Server, &hello)
		if len(got) != 1 || got[0].Kind != 'i' || got[0].Ack != (want == "ack") || (len(got[0].Crypto) == 1) != (want == "crypto") {
			t.Fatalf("Initial packet %d: %+v; want %s", i, got, want)
		}
	}
	if sh, n, err := ParseServerHello(hello.Contiguous()); err != nil || n != len(hello.Contiguous()) || sh == nil {
		t.Fatalf("the ServerHello from the third packet: %v", err)
	}
	// The client: all seven, backwards.
	var csess *crypto.Session
	for i := len(answer) - 1; i >= 0 && csess == nil; i-- {
		if csess, err = cl.Receive(answer[i]); err != nil {
			t.Fatal(err)
		}
	}
	if csess == nil || csess.ID() != ssess.ID() {
		t.Fatal("no session from the whole flight in reverse")
	}
	// And from the two it needs alone: the third datagram and the fourth.
	cl, answer, ssess, _ = answerTo()
	csess = nil
	for _, i := range []int{3, 2} {
		if csess, err = cl.Receive(answer[i]); err != nil {
			t.Fatal(err)
		}
	}
	if csess == nil || csess.ID() != ssess.ID() {
		t.Fatal("no session from the ServerHello's datagram and the reply's alone")
	}
	// Each of the other five, alone or together, gives nothing.
	cl, answer, _, _ = answerTo()
	for _, i := range []int{0, 1, 4, 5, 6} {
		if sess, err := cl.Receive(answer[i]); sess != nil || err != nil {
			t.Fatalf("datagram %d alone gave a session or an error (%v)", i, err)
		}
	}
}

// A flight the server cannot follow is not taken, and it answers as before: one
// with no ServerHello in it, one with no Handshake packet a reply fits, none.
func TestServerKeepsItsOwnFlightWhenItCannotFollowTheSites(t *testing.T) {
	psk := crypto.DerivePSK("site flight fallback password, long enough")
	rng := mrand.New(mrand.NewPCG(12, 12))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	for name, site := range map[string][]SiteDatagram{
		"only acknowledgements": siteFlight()[:2],
		"no Handshake packets":  siteFlight()[:3],
		"nothing":               nil,
	} {
		srv := NewServer([][]byte{psk}, DefaultShape)
		if srv.SetQUICFlights([]SiteQUIC{{Hello: quicServerHelloLen(), Datagrams: site}}) {
			t.Fatalf("%s: taken", name)
		}
		cl, flight, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
		if err != nil {
			t.Fatal(err)
		}
		answer, _, _, err := srv.Answer(flight, bytes.Repeat([]byte{1}, connIDLen))
		if err != nil || len(answer) != 2 || len(answer[0]) != 1250 || len(answer[1]) != 1250 {
			t.Fatalf("%s: the answer is %d datagrams (%v)", name, len(answer), err)
		}
		var sess *crypto.Session
		for _, d := range answer {
			if sess, err = cl.Receive(d); err != nil {
				t.Fatal(err)
			}
		}
		if sess == nil {
			t.Fatalf("%s: no session", name)
		}
	}
}

// When it has the server's flight a client sends the rest of a QUIC client's
// handshake: a datagram of the first flight's size whose Initial packet anyone
// can open to an acknowledgement, with a Handshake packet after it, and a short
// datagram with one more Handshake packet. All are addressed to the connection
// ID the server gave itself. The server's front takes them for what they are:
// it answers nothing, starts no flight for them, and does not call them a
// stranger's, which would send a client's own packets to the site.
func TestClientSendsTheRestOfAHandshakeAndTheServerLetsItPass(t *testing.T) {
	psk := crypto.DerivePSK("second flight password, long enough")
	rng := mrand.New(mrand.NewPCG(21, 21))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	acc := NewAcceptor(NewServer([][]byte{psk}, DefaultShape), nil)
	from := netip.MustParseAddrPort("198.51.100.20:40000")
	cl, flight, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := cl.SecondFlight(); second != nil || err != nil {
		t.Fatal("a second flight before the answer")
	}
	var answer [][]byte
	for _, d := range flight {
		if o := acc.Offer(from, d); o.Verdict == FlightAnswered {
			answer = o.Out
		}
	}
	var sess *crypto.Session
	for _, d := range answer {
		if sess, err = cl.Receive(d); err != nil {
			t.Fatal(err)
		}
	}
	if sess == nil {
		t.Fatal("no session")
	}
	second, err := cl.SecondFlight()
	if err != nil || len(second) != 2 || len(second[0]) != 1250 || len(second[1]) < 60 || len(second[1]) > 120 {
		t.Fatalf("the second flight: %d datagrams (%v)", len(second), err)
	}
	// The first datagram: an Initial packet under the client's Initial keys that
	// acknowledges, then a Handshake packet; both to the server's connection ID.
	serverID, err := ParseInitialHeader(answer[0])
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseInitialHeader(second[0])
	if err != nil || !bytes.Equal(h.DCID, serverID.SCID) || len(h.SCID) != 0 {
		t.Fatalf("the Initial packet's header: %+v, %v; the server's connection ID is %x", h, err, serverID.SCID)
	}
	secrets, err := DeriveInitialSecrets(cl.dcid)
	if err != nil {
		t.Fatal(err)
	}
	var none CryptoStream
	packets, _, _ := sitePackets(second[0], secrets.Client, &none)
	if len(packets) != 2 || packets[0].Kind != 'i' || !packets[0].Ack || len(packets[0].Crypto) != 0 || packets[1].Kind != 'h' {
		t.Fatalf("the first datagram's packets: %+v", packets)
	}
	if dcid, _, _, end, err := parseHandshakeHeader(second[1]); err != nil || end != len(second[1]) || !bytes.Equal(dcid, serverID.SCID) {
		t.Fatalf("the second datagram is not one Handshake packet to the server's connection ID (%v)", err)
	}
	// The server's front: nothing sent, nothing begun, nothing called a stranger's.
	flights := acc.Flights()
	for i, d := range second {
		if o := acc.Offer(from, d); o.Verdict != FlightRepeat || len(o.Out) != 0 || len(o.Held) != 0 {
			t.Fatalf("datagram %d of the second flight: verdict %v, %d datagrams out, %d held for the site", i, o.Verdict, len(o.Out), len(o.Held))
		}
	}
	if acc.Flights() != flights {
		t.Fatalf("the second flight began %d flights", acc.Flights()-flights)
	}
	// The same packets to a connection ID the server did not give are a stranger's.
	stray := append([]byte(nil), second[1]...)
	stray[6] ^= 0xff
	if o := acc.Offer(from, stray); o.Verdict == FlightRepeat {
		t.Fatal("a Handshake packet to some other connection ID was taken for a client's")
	}
}

// Shorthand for a site's packets, as a probe reports them.
func ini(size int, ack bool, crypto ...[2]int) SitePacket {
	return SitePacket{Kind: 'i', Size: size, Ack: ack, Crypto: crypto}
}
func hsk(size int) SitePacket              { return SitePacket{Kind: 'h', Size: size} }
func other(kind byte, size int) SitePacket { return SitePacket{Kind: kind, Size: size} }
func dgram(packets ...SitePacket) SiteDatagram {
	d := SiteDatagram{Packets: packets}
	for _, p := range packets {
		d.Size += p.Size
	}
	return d
}

// The first flights of four real sites, as measured, each a different way of
// sending one: a ServerHello cut in two with the second piece beside a Handshake
// packet; the same with zero bytes after it; cut in two across full datagrams,
// with a short-header packet after the last Handshake packet; and whole, in a
// packet that shares its datagram. The server follows each to the packet and to
// the byte where the ServerHello is cut, and a client completes from two
// datagrams of the answer, the one where the ServerHello begins and the one with
// the reply, without the piece that was cut off.
func TestServerFollowsEverySiteAndTheClientNeedsTwoDatagrams(t *testing.T) {
	psk := crypto.DerivePSK("every site password, long enough")
	rng := mrand.New(mrand.NewPCG(31, 31))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	n := quicServerHelloLen()
	for _, tc := range []struct {
		name   string
		flight []SiteDatagram
		needed [2]int // the two datagrams a client completes from
	}{
		{"cut in two, the second piece beside a Handshake packet", []SiteDatagram{
			dgram(ini(1200, true, [2]int{0, n - 35})),
			dgram(ini(86, false, [2]int{n - 35, 35}), hsk(1114)),
			dgram(hsk(1200)), dgram(hsk(1200)), dgram(hsk(1200)), dgram(hsk(243)),
		}, [2]int{0, 1}},
		{"cut in two, zero bytes after the second piece", []SiteDatagram{
			dgram(ini(1200, true, [2]int{0, n - 35})),
			dgram(ini(87, false, [2]int{n - 35, 35}), other('z', 1113)),
			dgram(hsk(1200)), dgram(hsk(1014)),
		}, [2]int{0, 2}},
		{"cut in two across full datagrams, a short-header packet at the end", []SiteDatagram{
			dgram(ini(40, true)), dgram(ini(1250, true)),
			dgram(ini(1250, false, [2]int{0, n - 7})),
			dgram(ini(1250, false, [2]int{n - 7, 7})),
			dgram(hsk(1250)),
			dgram(hsk(736), other('s', 382)),
		}, [2]int{2, 4}},
		{"whole, in a packet that shares its datagram", []SiteDatagram{
			dgram(ini(1280, true)),
			dgram(ini(1233, true, [2]int{0, n}), hsk(47)),
			dgram(hsk(1280)), dgram(hsk(1280)), dgram(hsk(1280)), dgram(hsk(202)),
		}, [2]int{1, 2}},
	} {
		srv := NewServer([][]byte{psk}, DefaultShape)
		if !srv.SetQUICFlights([]SiteQUIC{{Hello: n, Datagrams: tc.flight}}) {
			t.Fatalf("%s: the flight was not taken", tc.name)
		}
		handshake := func() (*ClientHandshake, [][]byte, *crypto.Session) {
			cl, flight, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
			if err != nil {
				t.Fatal(err)
			}
			answer, sess, _, err := srv.Answer(flight, bytes.Repeat([]byte{1}, connIDLen))
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			return cl, answer, sess
		}
		cl, answer, ssess := handshake()
		if len(answer) != len(tc.flight) {
			t.Fatalf("%s: %d datagrams answered, the site sent %d", tc.name, len(answer), len(tc.flight))
		}
		// Read as an observer reads it, the answer is the site's flight: every
		// datagram's packets in kind, in size and in what of the ServerHello
		// each Initial packet carries.
		secrets, err := DeriveInitialSecrets(cl.dcid)
		if err != nil {
			t.Fatal(err)
		}
		var hello CryptoStream
		for i, d := range answer {
			got, _, _ := sitePackets(d, secrets.Server, &hello)
			want := tc.flight[i].Packets
			if len(d) != tc.flight[i].Size || len(got) != len(want) {
				t.Fatalf("%s, datagram %d: %d bytes in %d packets; the site's was %d in %d", tc.name, i, len(d), len(got), tc.flight[i].Size, len(want))
			}
			for j := range want {
				if got[j].Kind != want[j].Kind || got[j].Size != want[j].Size || got[j].Ack != want[j].Ack || !slices.Equal(got[j].Crypto, want[j].Crypto) {
					t.Fatalf("%s, datagram %d packet %d: %+v; the site's was %+v", tc.name, i, j, got[j], want[j])
				}
			}
		}
		if sh, used, err := ParseServerHello(hello.Contiguous()); err != nil || used != n || sh == nil {
			t.Fatalf("%s: the pieces do not make the ServerHello (%v)", tc.name, err)
		}
		// The ServerHello's end is in the reply's packet a second time, and not
		// to be read there: its bytes as they are appear nowhere in that datagram.
		if tail := hello.Contiguous()[n-helloTail:]; bytes.Contains(answer[tc.needed[1]], tail) || bytes.Contains(answer[tc.needed[1]], tail[helloTail-16:]) {
			t.Fatalf("%s: the reply's datagram holds the end of the ServerHello in the clear", tc.name)
		}
		// The client: the whole answer backwards, then the two it needs alone.
		var csess *crypto.Session
		for i := len(answer) - 1; i >= 0 && csess == nil; i-- {
			if csess, err = cl.Receive(answer[i]); err != nil {
				t.Fatal(err)
			}
		}
		if csess == nil || csess.ID() != ssess.ID() {
			t.Fatalf("%s: no session from the whole answer", tc.name)
		}
		cl, answer, ssess = handshake()
		csess = nil
		for _, i := range []int{tc.needed[1], tc.needed[0]} {
			if csess, err = cl.Receive(answer[i]); err != nil {
				t.Fatal(err)
			}
		}
		if csess == nil || csess.ID() != ssess.ID() {
			t.Fatalf("%s: no session from datagrams %v alone", tc.name, tc.needed)
		}
		// One of the two alone is not enough.
		cl, answer, _ = handshake()
		if sess, err := cl.Receive(answer[tc.needed[0]]); sess != nil || err != nil {
			t.Fatalf("%s: a session from one datagram", tc.name)
		}
	}
}

// A ServerHello cut where the server cannot follow (more of it in the second
// piece than the reply's packet carries again) goes whole in the packet the
// site's begins in, which is made as large as that needs; the rest of the
// flight is still the site's, and a client still needs two datagrams.
func TestServerSendsItsHelloWholeWhereItCannotFollowTheCut(t *testing.T) {
	psk := crypto.DerivePSK("unfollowable cut password, long enough")
	rng := mrand.New(mrand.NewPCG(32, 32))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	n := quicServerHelloLen()
	site := []SiteDatagram{
		dgram(ini(700, true, [2]int{0, 600})),
		dgram(ini(700, false, [2]int{600, n - 600})),
		dgram(hsk(1200)), dgram(hsk(900)),
	}
	srv := NewServer([][]byte{psk}, DefaultShape)
	if !srv.SetQUICFlights([]SiteQUIC{{Hello: n, Datagrams: site}}) {
		t.Fatal("the flight was not taken")
	}
	cl, flight, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	answer, ssess, _, err := srv.Answer(flight, bytes.Repeat([]byte{1}, connIDLen))
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := DeriveInitialSecrets(cl.dcid)
	if err != nil {
		t.Fatal(err)
	}
	var hello CryptoStream
	first, _, _ := sitePackets(answer[0], secrets.Server, &hello)
	second, _, _ := sitePackets(answer[1], secrets.Server, &hello)
	if len(answer) != 4 || len(first) != 1 || !slices.Equal(first[0].Crypto, [][2]int{{0, n}}) || len(answer[0]) < n ||
		len(second) != 1 || len(second[0].Crypto) != 0 || len(answer[1]) != 700 || len(answer[2]) != 1200 || len(answer[3]) != 900 {
		t.Fatalf("the answer: %d datagrams; the first %+v in %d bytes, the second %+v in %d", len(answer), first, len(answer[0]), second, len(answer[1]))
	}
	var csess *crypto.Session
	for _, i := range []int{2, 0} {
		if csess, err = cl.Receive(answer[i]); err != nil {
			t.Fatal(err)
		}
	}
	if csess == nil || csess.ID() != ssess.ID() {
		t.Fatal("no session from the first datagram and the reply's")
	}
}

// The handshake a further path of a session opens with is answered like any
// other and makes no session: the server's front says which path it was for,
// and the connection ID in its answer is the one that path's data packets
// carry, so that the path's own flow reads as a connection's.
func TestPathHandshakeIsAnsweredAndMakesNoSession(t *testing.T) {
	psk := crypto.DerivePSK("path handshake password, long enough")
	rng := mrand.New(mrand.NewPCG(41, 41))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	acc := NewAcceptor(NewServer([][]byte{psk}, DefaultShape), nil)
	from := netip.MustParseAddrPort("198.51.100.21:40001")
	join := crypto.PathJoin{SID: 0x0badcafe, Path: 3}
	cl, flight, err := StartPathHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng, join)
	if err != nil {
		t.Fatal(err)
	}
	var o Offered
	for _, d := range flight {
		o = acc.Offer(from, d)
	}
	if o.Verdict != FlightAnswered || o.Path == nil || *o.Path != join || o.Session != nil || len(o.Out) < 2 {
		t.Fatalf("the front: verdict %v, path %+v, session %v, %d datagrams", o.Verdict, o.Path, o.Session != nil, len(o.Out))
	}
	h, err := ParseInitialHeader(o.Out[0])
	want := ConnID(psk, join.SID, join.Path)
	if err != nil || !bytes.Equal(h.SCID, want[:]) {
		t.Fatalf("the answer's connection ID is %x; the path's data packets carry %x", h.SCID, want)
	}
	// The client finds its handshake answered, and what it sends to end it
	// passes the front in silence.
	var sess *crypto.Session
	for _, d := range o.Out {
		if sess, err = cl.Receive(d); err != nil {
			t.Fatal(err)
		}
	}
	if sess == nil {
		t.Fatal("the client did not find its path's handshake answered")
	}
	second, err := cl.SecondFlight()
	if err != nil || len(second) != 2 {
		t.Fatal(err)
	}
	for _, d := range second {
		if got := acc.Offer(from, d); got.Verdict != FlightRepeat || len(got.Out) != 0 {
			t.Fatalf("the end of the path's handshake: verdict %v", got.Verdict)
		}
	}
	// A handshake that does not say it is for a path is for a session.
	cl2, flight2, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
	if err != nil || cl2 == nil {
		t.Fatal(err)
	}
	for _, d := range flight2 {
		o = acc.Offer(netip.MustParseAddrPort("198.51.100.22:40002"), d)
	}
	if o.Verdict != FlightAnswered || o.Path != nil || o.Session == nil {
		t.Fatalf("a session's handshake: verdict %v, path %+v, session %v", o.Verdict, o.Path, o.Session != nil)
	}
}
