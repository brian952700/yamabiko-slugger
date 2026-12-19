// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// The TLS look where the wire is segments and not a stream: datagrams under TCP
// headers, with a TCP handshake before them and no retransmission after. What a
// segment carries is the tunnel's business, and without a look it is a data
// packet from the first: a flow that has TCP's handshake and then, where a
// browser's ClientHello would be, application data.
//
// Under the look the flow opens as the TLS look's does over a real connection.
// The client's hello is one record, cut in two segments as TCP cuts it. The
// server's answer is its ServerHello, a ChangeCipherSpec and records of the
// sizes its site sends, cut into segments likewise; the sealed reply is at the
// front of the first of those records that begins in the first segment with room
// for it, and runs to that record's end or the segment's, whichever comes first.
// So a client needs the first segment of the answer and no other: the rest are
// there to be seen, and a path that loses one loses nothing. The client then
// sends a segment with a ChangeCipherSpec and a record of a Finished's size, and
// every segment after, either way, is one application-data record holding one
// data packet.
//
// Nothing is retransmitted with its sequence number, as TCP would: a hello that
// is not answered is sent again as new segments, and an answer is sent again when
// the hello comes again. And nothing carries a stranger's connection to a site:
// under TCP headers there is no TCP to hand over. A segment that is not a hello
// of ours gets no answer, as before.

// TLSSegment is the most a segment of the hello or of its answer carries: what a
// TCP sender puts in a segment on a path of 1440 bytes less the header's
// timestamps.
const TLSSegment = 1400

// SegClient is a client's side of one handshake over segments.
type SegClient struct {
	psk    []byte
	hi     *crypto.HybridInitiator
	ch     *ClientHello
	x25519 []byte
	hello  [][]byte // the hello's segments, the same whenever they are sent
	suite  uint16   // the server's, once its answer has come
}

// StartTLSSegments makes a client's handshake for the password psk and returns
// it with the hello's segments, which Hello gives again.
func StartTLSSegments(tmpl *Template, psk []byte, serverName string) (*SegClient, [][]byte, error) {
	hi, record, ch, x, err := buildTLSHello(tmpl, psk, serverName, true)
	if err != nil {
		return nil, nil, err
	}
	c := &SegClient{psk: psk, hi: hi, ch: ch, x25519: x}
	for len(record) > 0 {
		n := min(len(record), TLSSegment)
		c.hello = append(c.hello, record[:n])
		record = record[n:]
	}
	return c, c.Hello(), nil
}

// Hello is the hello's segments: to send first, and again when no answer has
// come.
func (c *SegClient) Hello() [][]byte { return slices.Clone(c.hello) }

// Receive takes one segment from the server. It returns the session when the
// segment is the first of an answer whose reply authenticates; nil and no error
// for any other, which is ignored: a later segment of the answer, a stray, a
// forgery. An error is an answer that authenticated and says no.
func (c *SegClient) Receive(seg []byte) (*crypto.Session, error) {
	typ, body, rest, ok := cutRecord(seg)
	if !ok || typ != recHandshake {
		return nil, nil
	}
	sh, n, err := ParseServerHello(body)
	if err != nil || n != len(body) || CheckServerHello(c.ch, sh) != nil {
		return nil, nil
	}
	ks, ok := sh.ServerKeyShare()
	if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
		return nil, nil
	}
	ct, ephS := ks.Key[:crypto.HybridKEMCipherSize], ks.Key[crypto.HybridKEMCipherSize:]
	// The records after the ServerHello, as far as the segment goes: the reply
	// is at the front of the first that has room for it here.
	for len(rest) > recHeaderLen {
		typ, size := rest[0], int(rest[3])<<8|int(rest[4])
		if rest[1] != 3 || size == 0 {
			return nil, nil
		}
		body := rest[recHeaderLen:min(len(rest), recHeaderLen+size)]
		rest = rest[recHeaderLen+len(body):]
		if typ != recApplicationData || len(body) < tlsReplyMin {
			continue
		}
		sess, err := c.hi.Finish(&crypto.HybridReply{X25519: ephS, KEMCipher: ct, Nonce: body[:echNonceLen], Sealed: body[echNonceLen:]})
		if err == nil {
			c.suite = sh.Suite
			return sess, nil
		}
		if !errors.Is(err, crypto.ErrAuth) && !errors.Is(err, crypto.ErrShort) {
			return nil, err // it authenticated, and says no
		}
	}
	return nil, nil
}

// Finished is the segment a client sends when it has the server's answer: a
// ChangeCipherSpec, and a record of the size a Finished has under the server's
// suite. The server needs neither.
func (c *SegClient) Finished() ([]byte, error) {
	fin := make([]byte, tlsFinishedLen(c.suite))
	if _, err := rand.Read(fin); err != nil {
		return nil, err
	}
	out := appendRecord(nil, recChangeCipherSpec, 0x0303, []byte{1})
	return appendRecord(out, recApplicationData, 0x0303, fin), nil
}

// cutRecord takes the record that begins b, if it is all there.
func cutRecord(b []byte) (typ byte, body, rest []byte, ok bool) {
	if len(b) < recHeaderLen || b[1] != 3 {
		return 0, nil, nil, false
	}
	size := int(b[3])<<8 | int(b[4])
	if size == 0 || recHeaderLen+size > len(b) {
		return 0, nil, nil, false
	}
	return b[0], b[recHeaderLen : recHeaderLen+size], b[recHeaderLen+size:], true
}

// buildTLSHello makes the hello record of a client's handshake over TCP, with
// the handshake's keys in it and, if sealed, the sealed init in its placeholder
// (a probe of a site sends random bytes there, as a browser does).
func buildTLSHello(tmpl *Template, psk []byte, serverName string, sealed bool) (hi *crypto.HybridInitiator, record []byte, ch *ClientHello, x25519 []byte, err error) {
	if hi, err = crypto.NewHybridInitiator(psk); err != nil {
		return nil, nil, nil, nil, err
	}
	init, err := hi.Init(echPayloadLens[mrand.IntN(len(echPayloadLens))] - echNonceLen)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var random [32]byte
	sessionID, enc, cfg := make([]byte, 32), make([]byte, 32), make([]byte, 1)
	payload := append(append([]byte(nil), init.Nonce...), init.Sealed...)
	fill := [][]byte{random[:], sessionID, enc, cfg}
	if !sealed {
		fill = append(fill, payload)
	}
	for _, b := range fill {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	hello, err := tmpl.Build(Fill{
		Random:     random,
		SessionID:  sessionID,
		ServerName: serverName,
		HybridKey:  append(append([]byte(nil), init.KEMKey...), init.X25519...),
		X25519Key:  init.X25519,
		ECHPayload: echBody(cfg[0], enc, payload),
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if ch, _, err = ParseClientHello(hello); err != nil {
		return nil, nil, nil, nil, err
	}
	return hi, appendRecord(nil, recHandshake, 0x0301, hello), ch, init.X25519, nil
}

// answerTLSSegments answers a hello record that holds a hybrid init under one of
// the server's passwords: the answer's segments, the session and which password.
// ErrNotOurs is any other record; ErrRefusedKey a hello under a refused password.
func (s *Server) answerTLSSegments(record []byte, refuse func(key int) bool) (segments [][]byte, sess *crypto.Session, key int, err error) {
	typ, body, rest, ok := cutRecord(record)
	if !ok || len(rest) != 0 || typ != recHandshake || len(body) < 4 || body[0] != 1 || 4+(int(body[1])<<16|int(body[2])<<8|int(body[3])) != len(body) {
		return nil, nil, 0, ErrNotOurs
	}
	ch, _, err := ParseClientHello(body)
	if err != nil {
		return nil, nil, 0, ErrNotOurs
	}
	init, suite, ok := hybridInitOf(ch)
	if !ok || len(ch.SessionID) != 32 {
		return nil, nil, 0, ErrNotOurs
	}
	// The records after the ServerHello and the ChangeCipherSpec: the site's, if
	// the reply fits the first segment in one of them, else one of a drawn size.
	const helloLen = recHeaderLen + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 6 + 4 + 4 + hybridServerShareLen // a ServerHello record with the hybrid share
	front := helloLen + recHeaderLen + 1
	sizes, at, room := []int{tlsFlightMin + mrand.IntN(tlsFlightMax-tlsFlightMin+1)}, 0, 0
	if shapes := s.tlsFlights.Load(); shapes != nil && len(*shapes) > 0 {
		shape := (*shapes)[mrand.IntN(len(*shapes))]
		if isTLS13Suite(shape.Suite) && slices.Contains(ch.CipherSuites, shape.Suite) {
			suite = shape.Suite
		}
		off := front
		for i, n := range shape.Records {
			off += recHeaderLen
			if r := min(n, TLSSegment-off); r >= tlsReplyMin {
				sizes, at, room = shape.Records, i, r
				break
			}
			off += n
		}
	}
	if room == 0 {
		room = min(sizes[0], TLSSegment-front-recHeaderLen)
	}
	reply, sess, key, err := s.resp.AcceptHybrid(init, -1, room-echNonceLen)
	if reply == nil {
		return nil, nil, 0, fmt.Errorf("%w: %v", ErrNotOurs, err)
	}
	if refuse != nil && refuse(key) {
		return nil, nil, key, ErrRefusedKey
	}
	refusal := err
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, 0, err
	}
	sh, err := BuildServerHello(ServerHelloFill{
		Random:      random,
		SessionID:   ch.SessionID,
		Suite:       suite,
		Group:       GroupX25519MLKEM768,
		KeyExchange: append(append([]byte(nil), reply.KEMCipher...), reply.X25519...),
	})
	if err != nil {
		return nil, nil, 0, err
	}
	stream := appendRecord(nil, recHandshake, 0x0303, sh)
	if len(stream) != helloLen {
		return nil, nil, 0, errors.New("mimic: the ServerHello record is not the length the answer was laid out for")
	}
	stream = appendRecord(stream, recChangeCipherSpec, 0x0303, []byte{1})
	for i, n := range sizes {
		body := make([]byte, n)
		if _, err := rand.Read(body); err != nil {
			return nil, nil, 0, err
		}
		if i == at {
			copy(body, reply.Nonce)
			copy(body[echNonceLen:], reply.Sealed)
		}
		stream = appendRecord(stream, recApplicationData, 0x0303, body)
	}
	for len(stream) > 0 {
		n := min(len(stream), TLSSegment)
		segments = append(segments, stream[:n])
		stream = stream[n:]
	}
	if refusal != nil {
		return segments, nil, key, refusal
	}
	return segments, sess, key, nil
}

// SegVerdict is what became of a segment offered to a SegAcceptor.
type SegVerdict int

const (
	SegWait     SegVerdict = iota // part of a hello, perhaps: more is needed
	SegAnswered                   // it completed a hello of ours: Out is the answer, Session the session
	SegRepeat                     // a hello answered before: Out is the answer again, or nothing if it went out a moment ago
	SegRefused                    // a hello under a password that is not answered
)

// SegOffered is what a SegAcceptor says of a segment.
type SegOffered struct {
	Verdict SegVerdict
	Out     [][]byte
	Session *crypto.Session
	Key     int
	Err     error // the refusal an answer carries, for a log
}

// SegAcceptor gathers the two segments of a hello from each address and answers
// it. A hello's first segment says how long the hello is; the second is whatever
// segment of the right length comes with it, before or after. It is safe for
// concurrent use.
type SegAcceptor struct {
	srv    *Server
	now    func() time.Time
	Refuse func(key int) bool // as an Acceptor's

	mu      sync.Mutex
	flights map[netip.AddrPort]*segFlight
}

type segFlight struct {
	born   time.Time
	head   []byte   // the segment a hello begins with
	others [][]byte // segments that came without one, the hello's second among them perhaps
	answer [][]byte
	sentAt time.Time
	hello  []byte // the hello that was answered
	done   bool   // refused, or not ours: nothing more is tried
}

// NewSegAcceptor makes the front of srv for a wire of segments. now is the clock;
// nil is time.Now.
func NewSegAcceptor(srv *Server, now func() time.Time) *SegAcceptor {
	if now == nil {
		now = time.Now
	}
	return &SegAcceptor{srv: srv, now: now, flights: make(map[netip.AddrPort]*segFlight)}
}

// Offer takes a segment that is no data packet of a session and says what
// became of it.
func (a *SegAcceptor) Offer(from netip.AddrPort, seg []byte) SegOffered {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flights[from]
	if f != nil && now.Sub(f.born) > acceptorRemember {
		delete(a.flights, from)
		f = nil
	}
	if f == nil {
		if len(a.flights) >= acceptorMaxFlights {
			for addr, old := range a.flights {
				if now.Sub(old.born) > acceptorRemember {
					delete(a.flights, addr)
				}
			}
			if len(a.flights) >= acceptorMaxFlights {
				return SegOffered{Verdict: SegWait}
			}
		}
		f = &segFlight{born: now}
		a.flights[from] = f
	}
	if f.answer != nil {
		// The hello again, or the rest of the client's handshake: the answer goes
		// out again for the first, when it has not just gone.
		if !isHelloHead(seg) || !bytes.HasPrefix(f.hello, seg) || now.Sub(f.sentAt) < acceptorResendGap {
			return SegOffered{Verdict: SegRepeat}
		}
		f.sentAt = now
		return SegOffered{Verdict: SegRepeat, Out: f.answer}
	}
	if f.done {
		return SegOffered{Verdict: SegWait}
	}
	if isHelloHead(seg) {
		f.head = append([]byte(nil), seg...)
	} else if len(f.others) < 2 {
		f.others = append(f.others, append([]byte(nil), seg...))
	}
	if f.head == nil {
		return SegOffered{Verdict: SegWait}
	}
	want := recHeaderLen + (int(f.head[3])<<8 | int(f.head[4])) - len(f.head)
	var record []byte
	switch {
	case want == 0:
		record = f.head
	case want > 0:
		for _, o := range f.others {
			if len(o) == want {
				record = append(append([]byte(nil), f.head...), o...)
			}
		}
	}
	if record == nil {
		return SegOffered{Verdict: SegWait}
	}
	segments, sess, key, err := a.srv.answerTLSSegments(record, a.Refuse)
	f.head, f.others = nil, nil
	switch {
	case errors.Is(err, ErrRefusedKey):
		f.done = true
		return SegOffered{Verdict: SegRefused, Key: key}
	case segments == nil:
		f.done = true
		return SegOffered{Verdict: SegWait, Err: err}
	}
	f.answer, f.hello, f.sentAt = segments, record, now
	return SegOffered{Verdict: SegAnswered, Out: segments, Session: sess, Key: key, Err: err}
}

// isHelloHead reports whether a segment begins as a hello's record does.
func isHelloHead(seg []byte) bool {
	return len(seg) >= recHeaderLen+4 && seg[0] == recHandshake && seg[1] == 3 && seg[2] <= 3 && seg[recHeaderLen] == 1
}

// Sweep forgets the hellos that are old.
func (a *SegAcceptor) Sweep() {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for addr, f := range a.flights {
		if now.Sub(f.born) > acceptorRemember {
			delete(a.flights, addr)
		}
	}
}

// RecordOverhead is what a RecordShaper adds to a data packet, either way: a
// record's header.
const RecordOverhead = recHeaderLen

// RecordShaper gives data packets the form of TLS application-data records, one
// packet to a record, for a wire of segments: the record's header, then the
// packet with its session id and counter masked as a DataShaper masks them, so
// that after the header an observer sees bytes that look random.
type RecordShaper struct {
	hp cipher.Block
}

// NewRecordShaper makes the shaper for the password psk. The two ends' are the
// same.
func NewRecordShaper(psk []byte) *RecordShaper {
	k, err := hkdf.Expand(sha256.New, psk, "tsubasa tls record hp v1", 16)
	if err != nil {
		panic(err) // unreachable: 16 bytes is far below HKDF's limit
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err) // unreachable: 16 bytes is an AES key
	}
	return &RecordShaper{hp: b}
}

// Overhead is the bytes Wrap adds.
func (r *RecordShaper) Overhead() int { return RecordOverhead }

func (r *RecordShaper) mask(sample []byte) [aes.BlockSize]byte {
	var m [aes.BlockSize]byte
	r.hp.Encrypt(m[:], sample[:shortSample])
	return m
}

// Wrap returns pkt as it goes on the wire. pkt must be a data packet: twelve
// bytes of header and at least sixteen sealed.
func (r *RecordShaper) Wrap(pkt []byte) []byte {
	if len(pkt) < shortHdrInner+shortSample {
		panic("mimic: a data packet shorter than its header and tag")
	}
	out := appendRecord(make([]byte, 0, recHeaderLen+len(pkt)), recApplicationData, 0x0303, pkt)
	m := r.mask(out[recHeaderLen+shortHdrInner:])
	for i := 0; i < shortHdrInner; i++ {
		out[recHeaderLen+i] ^= m[i]
	}
	return out
}

// Unwrap returns the data packet a segment carries: ErrNotData for a segment
// that is not one application-data record of a packet's size.
func (r *RecordShaper) Unwrap(b []byte) ([]byte, error) {
	typ, body, rest, ok := cutRecord(b)
	if !ok || len(rest) != 0 || typ != recApplicationData || len(body) < shortHdrInner+shortSample {
		return nil, ErrNotData
	}
	out := append([]byte(nil), body...)
	m := r.mask(out[shortHdrInner:])
	for i := 0; i < shortHdrInner; i++ {
		out[i] ^= m[i]
	}
	return out, nil
}

// PeekSID is the session id of a segment's data packet, without unwrapping the
// rest.
func (r *RecordShaper) PeekSID(b []byte) (sid uint32, ok bool) {
	typ, body, rest, ok := cutRecord(b)
	if !ok || len(rest) != 0 || typ != recApplicationData || len(body) < shortHdrInner+shortSample {
		return 0, false
	}
	m := r.mask(body[shortHdrInner:])
	var hdr [4]byte
	for i := range hdr {
		hdr[i] = body[i] ^ m[i]
	}
	return uint32(hdr[0])<<24 | uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3]), true
}

var _ = subtle.ConstantTimeCompare // the shaper compares nothing: a record's session id is checked by what opens it
