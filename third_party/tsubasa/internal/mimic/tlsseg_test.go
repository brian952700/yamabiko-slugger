// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

var segClient = netip.MustParseAddrPort("198.51.100.30:41000")

// Over a wire of segments a session opens as the TLS look's does: the hello in
// two segments, in either order; an answer of the site's records cut into
// segments, of which the client needs the first alone; then one data packet to
// a record, either way. A hello sent again gets the same answer again.
func TestTLSSegmentsHandshake(t *testing.T) {
	psk := testPSK(1)
	srv := NewServer([][]byte{testPSK(9), psk}, DefaultShape)
	srv.SetTLSFlights([]TLSFlight{{Suite: SuiteAES256GCMSHA384, Records: []int{36, 5018, 96, 69}}})
	for _, order := range [][2]int{{0, 1}, {1, 0}} {
		acc := NewSegAcceptor(srv, nil)
		cl, hello, err := StartTLSSegments(tlsTemplate(t), psk, "www.example.org")
		if err != nil {
			t.Fatal(err)
		}
		if len(hello) != 2 || len(hello[0]) != TLSSegment || hello[0][0] != recHandshake {
			t.Fatalf("the hello: %d segments, the first of %d bytes", len(hello), len(hello[0]))
		}
		if o := acc.Offer(segClient, hello[order[0]]); o.Verdict != SegWait || len(o.Out) != 0 {
			t.Fatalf("one segment of the hello: verdict %v", o.Verdict)
		}
		o := acc.Offer(segClient, hello[order[1]])
		if o.Verdict != SegAnswered || o.Session == nil || o.Key != 1 {
			t.Fatalf("the whole hello in order %v: verdict %v, key %d", order, o.Verdict, o.Key)
		}
		// The answer: a ServerHello, a ChangeCipherSpec and the site's records,
		// as one stream cut into segments.
		var stream []byte
		for i, seg := range o.Out {
			if len(seg) > TLSSegment || (i < len(o.Out)-1 && len(seg) != TLSSegment) {
				t.Fatalf("segment %d of the answer is %d bytes", i, len(seg))
			}
			stream = append(stream, seg...)
		}
		types, sizes := wholeRecords(stream)
		if string(types) != "\x16\x14\x17\x17\x17\x17" || sizes[1] != 1 || sizes[2] != 36 || sizes[3] != 5018 || sizes[4] != 96 || sizes[5] != 69 {
			t.Fatalf("the answer's records: types %v sizes %v", types, sizes)
		}
		// The client: nothing from the later segments, the session from the first.
		for _, seg := range o.Out[1:] {
			if sess, err := cl.Receive(seg); sess != nil || err != nil {
				t.Fatal("a later segment of the answer gave a session or an error")
			}
		}
		sess, err := cl.Receive(o.Out[0])
		if err != nil || sess == nil || sess.ID() != o.Session.ID() || !sess.Upgraded() {
			t.Fatalf("the first segment of the answer: %v", err)
		}
		fin, err := cl.Finished()
		if err != nil {
			t.Fatal(err)
		}
		if types, sizes := wholeRecords(fin); string(types) != "\x14\x17" || sizes[1] != 69 {
			t.Fatalf("the client's last segment: types %v sizes %v; want a ChangeCipherSpec and a Finished of 69", types, sizes)
		}
		if got := acc.Offer(segClient, fin); got.Verdict != SegRepeat || len(got.Out) != 0 {
			t.Fatalf("the client's last segment: verdict %v with %d segments out", got.Verdict, len(got.Out))
		}
		// The hello again at once gets nothing: the answer has only just gone.
		if got := acc.Offer(segClient, hello[0]); got.Verdict != SegRepeat || len(got.Out) != 0 {
			t.Fatalf("the hello again at once: verdict %v with %d segments out", got.Verdict, len(got.Out))
		}
		// A moment later the client's last segment still gets nothing, being no
		// hello, and the hello gets the same answer again.
		acc.now = func() func() time.Time { t0 := time.Now().Add(time.Second); return func() time.Time { return t0 } }()
		if got := acc.Offer(segClient, fin); got.Verdict != SegRepeat || len(got.Out) != 0 {
			t.Fatalf("the client's last segment, later: verdict %v with %d segments out", got.Verdict, len(got.Out))
		}
		again := acc.Offer(segClient, hello[0])
		if again.Verdict != SegRepeat || len(again.Out) != len(o.Out) || !bytes.Equal(again.Out[0], o.Out[0]) {
			t.Fatalf("the hello again: verdict %v, %d segments", again.Verdict, len(again.Out))
		}
	}
}

// What is not a hello of ours gets nothing: a hello under another password, a
// hello played again from elsewhere, a real client's hello, bytes of no form;
// and a hello under a refused password is said to be one.
func TestTLSSegmentsAnswerNothingElse(t *testing.T) {
	psk := testPSK(1)
	srv := NewServer([][]byte{psk, testPSK(2)}, DefaultShape)
	acc := NewSegAcceptor(srv, nil)
	acc.Refuse = func(key int) bool { return key == 1 }
	offer := func(from string, segs [][]byte) SegOffered {
		var o SegOffered
		for _, s := range segs {
			o = acc.Offer(netip.MustParseAddrPort(from), s)
		}
		return o
	}
	_, other, err := StartTLSSegments(tlsTemplate(t), testPSK(7), "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if o := offer("198.51.100.31:1", other); o.Verdict != SegWait || len(o.Out) != 0 || o.Session != nil {
		t.Fatalf("a hello under another password: verdict %v", o.Verdict)
	}
	_, ours, err := StartTLSSegments(tlsTemplate(t), psk, "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if o := offer("198.51.100.32:1", ours); o.Verdict != SegAnswered {
		t.Fatalf("a hello of ours: verdict %v", o.Verdict)
	}
	if o := offer("198.51.100.33:1", ours); o.Verdict != SegWait || len(o.Out) != 0 {
		t.Fatalf("the same hello from another address: verdict %v", o.Verdict)
	}
	_, refused, err := StartTLSSegments(tlsTemplate(t), testPSK(2), "www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if o := offer("198.51.100.34:1", refused); o.Verdict != SegRefused || o.Key != 1 || len(o.Out) != 0 {
		t.Fatalf("a hello under a refused password: verdict %v, key %d", o.Verdict, o.Key)
	}
	for name, seg := range map[string][]byte{
		"an HTTP request": []byte("GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n"),
		"random bytes":    bytes.Repeat([]byte{0xa7}, 900),
		"a short record":  {recHandshake, 3, 1, 0, 2, 1, 0},
	} {
		if o := offer("198.51.100.35:1", [][]byte{seg}); o.Verdict != SegWait || len(o.Out) != 0 {
			t.Fatalf("%s: verdict %v", name, o.Verdict)
		}
	}
}

// A data packet goes on a wire of segments as one application-data record, its
// session id and counter not to be read; it comes back as it was, the session id
// can be had without the rest, and a segment that is not such a record is not a
// data packet.
func TestRecordShaper(t *testing.T) {
	r := NewRecordShaper(testPSK(1))
	pkt := append([]byte{0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 9}, bytes.Repeat([]byte{0x5c}, 300)...)
	wire := r.Wrap(pkt)
	if len(wire) != len(pkt)+RecordOverhead || r.Overhead() != RecordOverhead {
		t.Fatalf("%d bytes on the wire for a packet of %d", len(wire), len(pkt))
	}
	if types, sizes := wholeRecords(wire); string(types) != "\x17" || sizes[0] != len(pkt) {
		t.Fatalf("on the wire: types %v sizes %v", types, sizes)
	}
	if bytes.Contains(wire, pkt[:12]) || bytes.Contains(wire, pkt[:4]) {
		t.Fatal("the session id and counter are on the wire as they are")
	}
	got, err := r.Unwrap(wire)
	if err != nil || !bytes.Equal(got, pkt) {
		t.Fatalf("unwrapped: %v", err)
	}
	if sid, ok := r.PeekSID(wire); !ok || sid != 0xdeadbeef {
		t.Fatalf("the session id peeked: %#x, %v", sid, ok)
	}
	if got, err := NewRecordShaper(testPSK(2)).Unwrap(wire); err != nil || bytes.Equal(got[:12], pkt[:12]) {
		t.Fatal("another password's shaper read the header")
	}
	for name, b := range map[string][]byte{
		"a handshake record": append([]byte{recHandshake}, wire[1:]...),
		"a record cut short": wire[:len(wire)-1],
		"two records":        append(append([]byte(nil), wire...), wire...),
		"a record too small": appendRecord(nil, recApplicationData, 0x0303, make([]byte, 20)),
		"no record at all":   bytes.Repeat([]byte{1}, 40),
	} {
		if _, err := r.Unwrap(b); err != ErrNotData {
			t.Errorf("%s: unwrapped (%v)", name, err)
		}
		if _, ok := r.PeekSID(b); ok {
			t.Errorf("%s: a session id peeked", name)
		}
	}
}

var _ = crypto.PSKSize
