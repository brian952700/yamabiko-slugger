// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/aes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// dataPacket is a data packet with the given session id and counter and n
// sealed bytes, each of them fill: the form the shaper is handed.
func dataPacket(sid uint32, counter uint64, n int, fill byte) []byte {
	p := make([]byte, 12+n)
	binary.BigEndian.PutUint32(p[0:4], sid)
	binary.BigEndian.PutUint64(p[4:12], counter)
	for i := 12; i < len(p); i++ {
		p[i] = fill
	}
	return p
}

// The format, worked out here from the description alone with the standard
// library: the keys by HKDF from the password, the connection ID as AES of the
// session id and path, the mask as AES of the first sixteen sealed bytes. What
// the shaper writes, apart from the six free bits of the first byte, is that.
func TestDataShaperWritesTheDescribedFormat(t *testing.T) {
	psk := bytes.Repeat([]byte{0x42}, 32)
	derive := func(label string) []byte {
		k, err := hkdf.Expand(sha256.New, psk, label, 16)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	hp, err := aes.NewCipher(derive("tsubasa quic data hp v1"))
	if err != nil {
		t.Fatal(err)
	}
	cidKey, err := aes.NewCipher(derive("tsubasa quic data cid v1"))
	if err != nil {
		t.Fatal(err)
	}
	const sid, path = 0xa1b2c3d4, 5
	counter := uint64(1)<<63 | uint64(path)<<56 | 0x1234 // second keys, path 5, packet 0x1234
	sealed := make([]byte, 40)
	for i := range sealed {
		sealed[i] = byte(0x80 + i)
	}
	pkt := append(dataPacket(sid, counter, 0, 0), sealed...)

	var block, mask, idBlock [16]byte
	binary.BigEndian.PutUint32(block[0:4], sid)
	block[4] = path
	cidKey.Encrypt(idBlock[:], block[:])
	hp.Encrypt(mask[:], sealed[:16])
	var want []byte
	want = append(want, idBlock[:8]...)
	for i := 0; i < 12; i++ {
		want = append(want, pkt[i]^mask[i])
	}
	want = append(want, sealed...)

	got := NewDataShaper(psk, true).Wrap(pkt)
	if len(got) != 1+len(want) || got[0]&0xc0 != 0x40 {
		t.Fatalf("client packet is %d bytes beginning %#02x; want %d beginning 0b01", len(got), got[0], 1+len(want))
	}
	if !bytes.Equal(got[1:], want) {
		t.Fatalf("client packet after its first byte\n got %x\nwant %x", got[1:], want)
	}
	// A server's packet is the same without the connection ID.
	got = NewDataShaper(psk, false).Wrap(pkt)
	if len(got) != 1+len(want)-8 || got[0]&0xc0 != 0x40 || !bytes.Equal(got[1:], want[8:]) {
		t.Fatalf("server packet\n got %x\nwant first byte and %x", got, want[8:])
	}
}

// Packets of a real session cross both ways and open at the other end.
func TestDataShaperCarriesASessionBothWays(t *testing.T) {
	psk := crypto.DerivePSK("data shaper session password, long enough")
	i, err := crypto.NewHybridInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init, err := i.Init(176)
	if err != nil {
		t.Fatal(err)
	}
	reply, srv, _, err := crypto.NewResponder(psk).AcceptHybrid(init, -1, 200)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := i.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	cs, ss := NewDataShaper(psk, true), NewDataShaper(psk, false)
	for n := 0; n < 50; n++ {
		msg := bytes.Repeat([]byte{byte(n)}, n*20)
		up := cli.SealPath(uint8(n%4), msg)
		wire := cs.Wrap(up)
		if len(wire) != len(up)+cs.Overhead() || cs.Overhead() != 9 {
			t.Fatalf("a client's packet grew by %d bytes; its shaper says %d, and a first byte and a connection ID are 9", len(wire)-len(up), cs.Overhead())
		}
		if sid, ok := ss.PeekSID(wire); !ok || sid != srv.ID() {
			t.Fatalf("PeekSID: %#x, %v; the session is %#x", sid, ok, srv.ID())
		}
		inner, err := ss.Unwrap(wire)
		if err != nil || !bytes.Equal(inner, up) {
			t.Fatalf("server unwrap: %v, equal %v", err, bytes.Equal(inner, up))
		}
		if pt, err := srv.Open(inner); err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("server open: %v", err)
		}

		down := srv.Seal(msg)
		wire = ss.Wrap(down)
		if len(wire) != len(down)+ss.Overhead() || ss.Overhead() != 1 {
			t.Fatalf("a server's packet grew by %d bytes; its shaper says %d, and a first byte is 1", len(wire)-len(down), ss.Overhead())
		}
		if sid, ok := cs.PeekSID(wire); !ok || sid != cli.ID() {
			t.Fatalf("client PeekSID: %#x, %v", sid, ok)
		}
		inner, err = cs.Unwrap(wire)
		if err != nil || !bytes.Equal(inner, down) {
			t.Fatalf("client unwrap: %v, equal %v", err, bytes.Equal(inner, down))
		}
		if pt, err := cli.Open(inner); err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("client open: %v", err)
		}
	}
}

// What an observer sees: a first byte that says short header and otherwise
// varies; a connection ID that is one value for a path, another for another path
// or session, and is not the session id; and no header in the clear.
func TestDataShaperShowsNothingOfTheHeader(t *testing.T) {
	psk := crypto.DerivePSK("data shaper observer password, long enough")
	cs := NewDataShaper(psk, true)
	const sid = 0x5eed1234
	firsts := map[byte]bool{}
	ids := map[string]bool{}
	var sidBytes [4]byte
	binary.BigEndian.PutUint32(sidBytes[:], sid)
	for n := 0; n < 300; n++ {
		pkt := dataPacket(sid, uint64(n), 64, byte(n)) // path 0, packets 0..299; the sealed bytes differ
		pkt[12+3] ^= byte(n >> 8)
		wire := cs.Wrap(pkt)
		if wire[0]&0xc0 != 0x40 {
			t.Fatalf("first byte %#02x is not a short header's", wire[0])
		}
		firsts[wire[0]] = true
		ids[string(wire[1:9])] = true
		if bytes.Equal(wire[9:13], sidBytes[:]) || bytes.Contains(wire[:21], sidBytes[:]) {
			t.Fatalf("packet %d shows the session id", n)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("%d connection IDs on one path of one session", len(ids))
	}
	if len(firsts) < 40 { // 64 values possible; 300 draws leave almost none out
		t.Fatalf("the first byte took only %d values in 300 packets", len(firsts))
	}
	id := func(sid uint32, path uint64) string {
		return string(cs.Wrap(dataPacket(sid, path<<56, 64, 1))[1:9])
	}
	if id(sid, 0) == id(sid, 1) || id(sid, 1) == id(sid, 2) {
		t.Fatal("two paths of a session share a connection ID")
	}
	if id(sid, 0) == id(sid+1, 0) {
		t.Fatal("two sessions share a connection ID")
	}
	// The key phase bit is not part of the path: a session keeps its connection ID
	// when its keys change.
	if string(cs.Wrap(dataPacket(sid, 1<<63|3<<56, 64, 1))[1:9]) != id(sid, 3) {
		t.Fatal("the connection ID changed with the key phase")
	}
	// Two packets of consecutive counters do not differ in their masked headers by
	// a counter's one bit: the mask is new for each.
	a := cs.Wrap(dataPacket(sid, 100, 64, 0xaa))
	b := cs.Wrap(dataPacket(sid, 101, 64, 0xbb))
	differ := 0
	for k := 9; k < 21; k++ {
		if a[k] != b[k] {
			differ++
		}
	}
	if differ < 6 {
		t.Fatalf("headers of consecutive packets differ in only %d of 12 bytes", differ)
	}
}

// A server refuses what is not a data packet under its password: another
// password's, a changed connection ID, a long header, a packet cut short.
func TestDataShaperRefusesWhatIsNotItsOwn(t *testing.T) {
	psk := crypto.DerivePSK("data shaper refusal password, long enough")
	cs, ss := NewDataShaper(psk, true), NewDataShaper(psk, false)
	pkt := dataPacket(0x01020304, 7, 48, 0x33)
	good := cs.Wrap(pkt)
	if _, err := ss.Unwrap(good); err != nil {
		t.Fatalf("the genuine packet: %v", err)
	}
	other := NewDataShaper(crypto.DerivePSK("another password altogether, long enough"), false)
	flip := func(at int) []byte {
		c := append([]byte(nil), good...)
		c[at] ^= 0x01
		return c
	}
	long := append([]byte(nil), good...)
	long[0] = 0xc3
	for name, b := range map[string][]byte{
		"a changed connection ID":       flip(4),
		"a changed masked session id":   flip(10),
		"a changed sample":              flip(22),
		"a long header":                 long,
		"a packet one byte short":       good[:1+8+12+15],
		"an empty datagram":             nil,
		"a first byte with the top bit": append([]byte{0x80}, good[1:]...),
	} {
		if _, err := ss.Unwrap(b); !errors.Is(err, ErrNotData) {
			t.Errorf("%s: %v; want ErrNotData", name, err)
		}
		if _, ok := ss.PeekSID(b); ok {
			t.Errorf("%s: PeekSID gave a session id", name)
		}
	}
	if _, err := other.Unwrap(good); !errors.Is(err, ErrNotData) {
		t.Errorf("under another password: %v; want ErrNotData", err)
	}
	if _, ok := other.PeekSID(good); ok {
		t.Error("PeekSID under another password gave a session id")
	}
	// The shortest packet there is, a header and a tag, crosses.
	short := dataPacket(9, 9, 16, 0x77)
	if got, err := ss.Unwrap(cs.Wrap(short)); err != nil || !bytes.Equal(got, short) {
		t.Fatalf("the shortest packet: %v", err)
	}
}

func FuzzDataShaperUnwrap(f *testing.F) {
	psk := crypto.DerivePSK("data shaper fuzz password, long enough")
	cs, ss := NewDataShaper(psk, true), NewDataShaper(psk, false)
	f.Add(cs.Wrap(dataPacket(1, 2, 32, 3)))
	f.Add([]byte{0x40})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, d := range []*DataShaper{cs, ss} {
			out, err := d.Unwrap(b)
			if err == nil && len(out) < 12+16 {
				t.Fatalf("unwrapped to %d bytes, less than a header and a tag", len(out))
			}
			d.PeekSID(b)
		}
	})
}

// The connection ID a server gives itself in its handshake is the one its
// client's data packets are then sent to, as with QUIC: an observer who reads the
// first from the server's Initial packet finds it at the front of the client's
// packets. A second path of the session carries another.
func TestServerHandshakeConnIDIsTheClientsDataConnID(t *testing.T) {
	psk := crypto.DerivePSK("conn id consistency password, long enough")
	rng := mrand.New(mrand.NewPCG(7, 7))
	tm, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	cl, flight, err := StartHandshake(tm, psk, "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	answer, ssess, _, err := NewServer([][]byte{psk}, DefaultShape).Answer(flight, bytes.Repeat([]byte{0xee}, connIDLen))
	if err != nil {
		t.Fatal(err)
	}
	var csess *crypto.Session
	for _, d := range answer {
		if csess, err = cl.Receive(d); err != nil {
			t.Fatal(err)
		}
	}
	if csess == nil || csess.ID() != ssess.ID() {
		t.Fatal("no session")
	}
	h, err := ParseInitialHeader(answer[0])
	if err != nil {
		t.Fatal(err)
	}
	_, hsSCID, _, _, err := parseHandshakeHeader(answer[1])
	if err != nil {
		t.Fatal(err)
	}
	wire := NewDataShaper(psk, true).Wrap(csess.Seal([]byte("data")))
	if !bytes.Equal(h.SCID, wire[1:1+connIDLen]) || !bytes.Equal(hsSCID, h.SCID) {
		t.Fatalf("the server's connection ID is %x in its Initial and %x in its Handshake packet; the client's data packets go to %x", h.SCID, hsSCID, wire[1:1+connIDLen])
	}
	other := NewDataShaper(psk, true).Wrap(csess.SealPath(1, []byte("data")))
	if bytes.Equal(other[1:1+connIDLen], h.SCID) {
		t.Fatal("a second path carries the first path's connection ID")
	}
}
