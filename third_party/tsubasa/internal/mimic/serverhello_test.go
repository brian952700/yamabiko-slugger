// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// expectedServerHello is a ServerHello written out by hand, field by field: the
// random 0x11 repeated, an empty session id, TLS_AES_128_GCM_SHA256, and an
// X25519 share of 0x22 repeated. Nothing here is produced by the code under
// test; the lengths are the ones a reader of RFC 8446 section 4.1.3 adds up.
func expectedServerHello() string {
	return "02000056" + // handshake type 2, body of 86 bytes
		"0303" + // legacy_version
		strings.Repeat("11", 32) + // random
		"00" + // legacy_session_id: empty
		"1301" + // TLS_AES_128_GCM_SHA256
		"00" + // legacy_compression_method
		"002e" + // extensions: 46 bytes
		"002b0002" + "0304" + // supported_versions: TLS 1.3, 6 bytes
		"00330024" + "001d0020" + strings.Repeat("22", 32) // key_share: X25519, 36 bytes after its header
}

// withKeyShare replaces the key_share extension's entry of a parsed ServerHello.
func withKeyShare(s *ServerHello, group uint16, key []byte) {
	for i, e := range s.Extensions {
		if e.Type == ExtKeyShare {
			s.Extensions[i].Data = keyShareEntry(group, key)
		}
	}
}

// answerTo builds the hybrid answer to the Chrome ClientHello and parses it back,
// as the client receiving it would.
func answerTo(t *testing.T, ch *ClientHello) *ServerHello {
	t.Helper()
	group, ok := ChooseGroup(ch)
	if !ok {
		t.Fatal("ChooseGroup: no hybrid share in the Chrome hello")
	}
	suite, ok := ChooseSuite(ch.CipherSuites)
	if !ok {
		t.Fatal("ChooseSuite: no TLS 1.3 suite in the Chrome hello")
	}
	var random [32]byte
	random[0] = 0x01
	key := append(bytes.Repeat([]byte{0x33}, mlkem.CiphertextSize768), bytes.Repeat([]byte{0x44}, x25519ShareLen)...)
	wire, err := BuildServerHello(ServerHelloFill{Random: random, SessionID: ch.SessionID, Suite: suite, Group: group, KeyExchange: key})
	if err != nil {
		t.Fatal(err)
	}
	sh, n, err := ParseServerHello(wire)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(wire) {
		t.Fatalf("parsed %d of %d bytes", n, len(wire))
	}
	return sh
}

// The builder writes exactly the bytes worked out by hand above.
func TestServerHelloKnownAnswer(t *testing.T) {
	var random [32]byte
	for i := range random {
		random[i] = 0x11
	}
	got, err := BuildServerHello(ServerHelloFill{
		Random: random, Suite: SuiteAES128GCMSHA256, Group: GroupX25519, KeyExchange: bytes.Repeat([]byte{0x22}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(expectedServerHello())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ServerHello differs from the hand-written bytes\n got %x\nwant %x", got, want)
	}
}

// The hybrid answer is 1178 bytes: the fixed fields, the supported_versions
// extension (6), a key_share header (4), its group and length (4) and the
// 1120-byte share. A ServerHello of that size fits in one QUIC datagram beside
// its packet headers.
func TestHybridServerHelloLength(t *testing.T) {
	if hybridServerShareLen != 1120 || hybridClientShareLen != 1216 {
		t.Fatalf("hybrid shares are %d and %d bytes, want 1120 (ciphertext and X25519) and 1216 (encapsulation key and X25519)",
			hybridServerShareLen, hybridClientShareLen)
	}
	var random [32]byte
	got, err := BuildServerHello(ServerHelloFill{
		Random: random, Suite: SuiteAES128GCMSHA256, Group: GroupX25519MLKEM768,
		KeyExchange: bytes.Repeat([]byte{0x5a}, hybridServerShareLen),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := 4 + 2 + 32 + 1 + 2 + 1 + 2 + 6 + 4 + 4 + 1120; len(got) != want || want != 1178 {
		t.Fatalf("hybrid ServerHello is %d bytes, want %d", len(got), want)
	}
	// A share of the client's length is not a server's, and the builder says so.
	if _, err := BuildServerHello(ServerHelloFill{
		Random: random, Suite: SuiteAES128GCMSHA256, Group: GroupX25519MLKEM768,
		KeyExchange: bytes.Repeat([]byte{0x5a}, hybridClientShareLen),
	}); err == nil {
		t.Fatal("a share of the client's length was accepted as the server's")
	}
}

func TestServerHelloRoundTrip(t *testing.T) {
	ch, _, err := ParseClientHello(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	sh := answerTo(t, ch)
	if sh.Suite != SuiteAES128GCMSHA256 || len(sh.Random) != 32 || sh.Random[0] != 0x01 {
		t.Fatalf("parsed suite %#04x, random %x", sh.Suite, sh.Random)
	}
	if v, ok := sh.SelectedVersion(); !ok || v != versionTLS13 {
		t.Fatalf("selected version %#04x, %v", v, ok)
	}
	ks, ok := sh.ServerKeyShare()
	if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
		t.Fatalf("server share group %#04x, %d bytes, ok %v", ks.Group, len(ks.Key), ok)
	}
	// A parsed ServerHello marshals back to the bytes it came from.
	if !bytes.Equal(sh.Marshal(), BuildAgain(t, sh)) {
		t.Fatal("a parsed ServerHello does not marshal back to its bytes")
	}
}

// BuildAgain rebuilds the wire bytes of a parsed ServerHello from its fields,
// through the builder, so that Marshal is compared with an independent path.
func BuildAgain(t *testing.T, sh *ServerHello) []byte {
	t.Helper()
	ks, ok := sh.ServerKeyShare()
	if !ok {
		t.Fatal("no key share to rebuild from")
	}
	var random [32]byte
	copy(random[:], sh.Random)
	out, err := BuildServerHello(ServerHelloFill{Random: random, SessionID: sh.SessionID, Suite: sh.Suite, Group: ks.Group, KeyExchange: ks.Key})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A ServerHello answering Chrome's real ClientHello is one Chrome accepts: the
// session id it sent, a suite and a group it offered, TLS 1.3, and a share of
// the group's length.
func TestChromesClientHelloIsAnsweredAndAccepted(t *testing.T) {
	ch, _, err := ParseClientHello(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckServerHello(ch, answerTo(t, ch)); err != nil {
		t.Fatalf("a client that sent this ClientHello rejects its answer: %v", err)
	}
}

// CheckServerHello refuses each way a ServerHello can disagree with the
// ClientHello it answers. Each case changes one thing from a good answer.
func TestCheckServerHelloRefusesWhatAClientRefuses(t *testing.T) {
	ch, _, err := ParseClientHello(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*ServerHello)
	}{
		{"a session id not echoed", func(s *ServerHello) { s.SessionID = []byte{1} }},
		{"a suite not offered", func(s *ServerHello) { s.Suite = 0x1304 }},
		{"TLS 1.2 selected", func(s *ServerHello) { s.Extensions[0].Data = []byte{0x03, 0x03} }},
		{"a group not offered", func(s *ServerHello) { withKeyShare(s, 0x0017, bytes.Repeat([]byte{1}, 65)) }},
		{"a hybrid share one byte short", func(s *ServerHello) {
			withKeyShare(s, GroupX25519MLKEM768, bytes.Repeat([]byte{1}, hybridServerShareLen-1))
		}},
		{"an X25519 share of the wrong length", func(s *ServerHello) { withKeyShare(s, GroupX25519, bytes.Repeat([]byte{1}, 31)) }},
		// 13 (signature_algorithms) is in Chrome's hello, so an extension the client
		// did not send must be one it does not have: 0x1234 is not in the capture.
		{"an extension the client did not send", func(s *ServerHello) {
			s.Extensions = append(s.Extensions, Extension{Type: 0x1234, Data: []byte{0, 0}})
		}},
		{"an extension twice", func(s *ServerHello) {
			s.Extensions = append(s.Extensions, s.Extensions[0])
		}},
		{"no key share", func(s *ServerHello) {
			for i, e := range s.Extensions {
				if e.Type == ExtKeyShare {
					s.Extensions = append(s.Extensions[:i:i], s.Extensions[i+1:]...)
					return
				}
			}
		}},
	}
	for _, tc := range cases {
		sh := answerTo(t, ch)
		tc.change(sh)
		if err := CheckServerHello(ch, sh); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	if err := CheckServerHello(ch, answerTo(t, ch)); err != nil {
		t.Fatalf("the unchanged answer was refused: %v", err)
	}
}

// A HelloRetryRequest is recognised by its random, which is the SHA-256 of
// "HelloRetryRequest": the constant is checked against that derivation, and a
// ServerHello carrying it is refused.
func TestHelloRetryRequestIsRefused(t *testing.T) {
	sum := sha256.Sum256([]byte("HelloRetryRequest"))
	if !bytes.Equal(sum[:], hrrRandom[:]) {
		t.Fatalf("hrrRandom is %x, the SHA-256 of \"HelloRetryRequest\" is %x", hrrRandom, sum)
	}
	raw, err := hex.DecodeString(strings.Replace(expectedServerHello(), strings.Repeat("11", 32), hex.EncodeToString(hrrRandom[:]), 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseServerHello(raw); !errors.Is(err, ErrHelloRetryRequest) {
		t.Fatalf("a HelloRetryRequest parsed with error %v", err)
	}
	var random [32]byte
	copy(random[:], hrrRandom[:])
	if _, err := BuildServerHello(ServerHelloFill{Random: random, Suite: SuiteAES128GCMSHA256, Group: GroupX25519, KeyExchange: bytes.Repeat([]byte{1}, 32)}); !errors.Is(err, ErrHelloRetryRequest) {
		t.Fatalf("the builder wrote a HelloRetryRequest: %v", err)
	}
}

// ChooseGroup answers only a hybrid share of the hybrid's length: a client whose
// hybrid share is one byte short is not answered, and a client with only an
// X25519 share is not answered by this build either.
func TestChooseGroupNeedsTheHybridShare(t *testing.T) {
	ch, _, err := ParseClientHello(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := ChooseGroup(ch); !ok || g != GroupX25519MLKEM768 {
		t.Fatalf("the Chrome hello: group %#04x, %v", g, ok)
	}
	short := clientWithShares(t, ch, KeyShare{Group: GroupX25519MLKEM768, Key: make([]byte, hybridClientShareLen-1)})
	if _, ok := ChooseGroup(short); ok {
		t.Fatal("a hybrid share one byte short was answered")
	}
	x := clientWithShares(t, ch, KeyShare{Group: GroupX25519, Key: make([]byte, 32)})
	if _, ok := ChooseGroup(x); ok {
		t.Fatal("a client with only an X25519 share was answered by a hybrid-only build")
	}
}

// clientWithShares returns the ClientHello with its key_share extension replaced
// by the given entries, as a client would have sent them.
func clientWithShares(t *testing.T, ch *ClientHello, shares ...KeyShare) *ClientHello {
	t.Helper()
	var list []byte
	for _, s := range shares {
		list = append(list, keyShareEntry(s.Group, s.Key)...)
	}
	body := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	out := &ClientHello{Version: ch.Version, Random: ch.Random, SessionID: ch.SessionID, CipherSuites: ch.CipherSuites, Compression: ch.Compression}
	for _, e := range ch.Extensions {
		if e.Type == ExtKeyShare {
			e.Data = body
		}
		out.Extensions = append(out.Extensions, e)
	}
	return out
}

func TestChooseSuite(t *testing.T) {
	if s, ok := ChooseSuite([]uint16{0xc02f, SuiteAES256GCMSHA384, SuiteCHACHA20POLY1305SHA256}); !ok || s != SuiteAES256GCMSHA384 {
		t.Fatalf("chose %#04x, %v; want the first TLS 1.3 suite offered in server order", s, ok)
	}
	if _, ok := ChooseSuite([]uint16{0xc02f, 0xc030}); ok {
		t.Fatal("a TLS 1.2-only client was answered")
	}
}

func FuzzParseServerHello(f *testing.F) {
	b, _ := hex.DecodeString(expectedServerHello())
	f.Add(b)
	f.Fuzz(func(t *testing.T, p []byte) {
		sh, n, err := ParseServerHello(p)
		if err != nil {
			return
		}
		if !bytes.Equal(sh.Marshal(), p[:n]) {
			t.Fatal("a ServerHello that parsed does not marshal back to its bytes")
		}
		_, _ = sh.SelectedVersion()
		_, _ = sh.ServerKeyShare()
	})
}

// The server answers with a group the client actually offered: a hybrid share
// is refused for a client whose only share is X25519, though this build speaks
// both groups. (checkShare alone would not catch it: it accepts the hybrid.)
func TestServerChoosesOnlyAGroupTheClientOffered(t *testing.T) {
	ch, _, err := ParseClientHello(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	onlyX := clientWithShares(t, ch, KeyShare{Group: GroupX25519, Key: make([]byte, x25519ShareLen)})
	var random [32]byte
	random[0] = 0x02
	wire, err := BuildServerHello(ServerHelloFill{
		Random: random, SessionID: ch.SessionID, Suite: SuiteAES128GCMSHA256, Group: GroupX25519MLKEM768,
		KeyExchange: bytes.Repeat([]byte{0x44}, hybridServerShareLen),
	})
	if err != nil {
		t.Fatal(err)
	}
	sh, _, err := ParseServerHello(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckServerHello(onlyX, sh); err == nil || !strings.Contains(err.Error(), "not offered") {
		t.Fatalf("a hybrid answer to an X25519-only client: %v", err)
	}
}

// Parsing refuses what TLS 1.3 fixes: the legacy_version of 0x0303 and a zero
// legacy_compression_method. The offsets are those of expectedServerHello: the
// version at 4, the compression byte at 41 (after the header, the version, the
// random, the empty session id and the suite).
func TestParseRefusesFixedFieldsOfTheWrongValue(t *testing.T) {
	good, err := hex.DecodeString(expectedServerHello())
	if err != nil {
		t.Fatal(err)
	}
	if good[41] != 0x00 || good[4] != 0x03 || good[5] != 0x03 {
		t.Fatalf("the offsets are wrong: bytes %x %x %x", good[4], good[5], good[41])
	}
	if _, _, err := ParseServerHello(good); err != nil {
		t.Fatalf("the unchanged ServerHello was refused: %v", err)
	}
	for _, c := range []struct {
		name string
		at   int
		v    byte
	}{
		{"legacy_version 0x0301", 5, 0x01},
		{"legacy_version 0x0304", 5, 0x04},
		{"a legacy_compression_method of 1", 41, 0x01},
	} {
		bad := append([]byte(nil), good...)
		bad[c.at] = c.v
		if _, _, err := ParseServerHello(bad); err == nil {
			t.Errorf("%s: parsed", c.name)
		}
	}
}
