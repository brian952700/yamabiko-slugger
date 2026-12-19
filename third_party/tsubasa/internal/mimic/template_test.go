// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func loadChromeHello(t *testing.T) []byte {
	t.Helper()
	raw, err := hex.DecodeString(string(bytes.TrimSpace(chromeQUICHelloHex)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A template built from the captured Chrome QUIC ClientHello, filled with our
// own values, produces a ClientHello that: parses; keeps Chrome's cipher
// suites, groups, versions, ALPN and the rest byte for byte; carries our server
// name and our key material; and comes out in a different extension order from
// one Build to the next, the way Chrome draws one per connection.
func TestTemplateFromChromeCapture(t *testing.T) {
	raw := loadChromeHello(t)
	orig, _, err := ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := NewTemplate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.HybridKeyLen() != 1216 {
		t.Fatalf("hybrid key share is %d bytes, want 1216 (ML-KEM-768 1184 + X25519 32)", tmpl.HybridKeyLen())
	}
	hybrid := bytes.Repeat([]byte{0xab}, 1216)
	x := bytes.Repeat([]byte{0xcd}, 32)
	fill := Fill{
		ServerName: "www.example.org",
		HybridKey:  hybrid,
		X25519Key:  x,
		QUICParams: []byte{0x01, 0x02, 0x03},
		ECHPayload: []byte("GREASE ech payload bytes"),
	}
	fill.Random[0] = 0x5a

	orders := map[string]int{}
	var first []byte
	for n := 0; n < 40; n++ {
		out, err := tmpl.Build(fill)
		if err != nil {
			t.Fatal(err)
		}
		h, consumed, err := ParseClientHello(out)
		if err != nil {
			t.Fatalf("Build produced a hello that does not parse: %v", err)
		}
		if consumed != len(out) {
			t.Fatalf("Build left %d trailing bytes", len(out)-consumed)
		}
		// Fixed parts match Chrome's.
		if fmtU(h.CipherSuites) != fmtU(orig.CipherSuites) {
			t.Fatalf("cipher suites %x, Chrome's %x", h.CipherSuites, orig.CipherSuites)
		}
		if h.Version != orig.Version || !bytes.Equal(h.Compression, orig.Compression) || len(h.SessionID) != len(orig.SessionID) {
			t.Fatal("version, compression or session-id length differs from Chrome's")
		}
		for _, typ := range []uint16{ExtALPN, ExtSupportedGroups, ExtSupportedVersions, 13, 27, 45, 17613} {
			a, oka := h.Extension(typ)
			b, okb := orig.Extension(typ)
			if oka != okb || !bytes.Equal(a, b) {
				t.Fatalf("extension %d differs from Chrome's: %x vs %x", typ, a, b)
			}
		}
		// Our values made it in.
		if h.ServerName() != "www.example.org" {
			t.Fatalf("server name %q", h.ServerName())
		}
		ks := h.KeyShares()
		if len(ks) != 2 || ks[0].Group != GroupX25519MLKEM768 || !bytes.Equal(ks[0].Key, hybrid) || ks[1].Group != GroupX25519 || !bytes.Equal(ks[1].Key, x) {
			t.Fatalf("key shares not as filled: %+v", ks)
		}
		if qp, _ := h.Extension(ExtQUICTransportParams); !bytes.Equal(qp, fill.QUICParams) {
			t.Fatalf("QUIC params %x", qp)
		}
		if ech, _ := h.Extension(ExtEncryptedClientHello); !bytes.Equal(ech, fill.ECHPayload) {
			t.Fatalf("ECH payload %x", ech)
		}
		if h.Random[0] != 0x5a {
			t.Fatal("random not carried")
		}
		// The same count and set of extensions as Chrome, whatever the order.
		if len(h.Extensions) != len(orig.Extensions) {
			t.Fatalf("%d extensions, Chrome has %d", len(h.Extensions), len(orig.Extensions))
		}
		var names []byte
		for _, e := range h.Extensions {
			names = append(names, byte(e.Type>>8), byte(e.Type))
		}
		orders[string(names)]++
		if first == nil {
			first = out
		}
	}
	// 12 extensions permute many ways; 40 builds coming out in one order means
	// the order is not drawn.
	if len(orders) < 20 {
		t.Fatalf("40 builds came in %d extension orders", len(orders))
	}
}

func fmtU(v []uint16) string {
	var b []byte
	for _, x := range v {
		b = append(b, byte(x>>8), byte(x))
	}
	return string(b)
}

// A template whose only change is to re-fill the same slots with the same bytes
// and a fixed order reproduces the capture, extension for extension: the fixed
// parts are copied, not approximated.
func TestTemplateReproducesFixedExtensions(t *testing.T) {
	raw := loadChromeHello(t)
	orig, _, _ := ParseClientHello(raw)
	tmpl, err := NewTemplate(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Each fixed extension in the template equals the capture's.
	fixed := map[uint16][]byte{}
	for _, e := range orig.Extensions {
		fixed[e.Type] = e.Data
	}
	for _, te := range tmpl.exts {
		if te.slot == slotNone && !bytes.Equal(te.fixed, fixed[te.typ]) {
			t.Fatalf("fixed extension %d in the template differs from the capture", te.typ)
		}
	}
}

func TestNewTemplateRejectsHelloWithoutHybrid(t *testing.T) {
	// The RFC's A.2 hello has only an X25519 key share, no hybrid group.
	payload := unhex(t, rfcClientFrames)[:241]
	if _, err := NewTemplate(payload); err == nil {
		t.Fatal("a hello without a hybrid key share was accepted as a template")
	}
}

// Build refuses a key or session id that is not the template's length: the
// hybrid key share must be exactly the capture's size, or the hello would be the
// wrong length for the browser it imitates.
func TestBuildChecksLengths(t *testing.T) {
	tmpl, err := NewTemplate(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	base := Fill{ServerName: "a.example", HybridKey: bytes.Repeat([]byte{1}, tmpl.HybridKeyLen()), X25519Key: bytes.Repeat([]byte{2}, 32)}
	if _, err := tmpl.Build(base); err != nil {
		t.Fatalf("a well-formed fill was refused: %v", err)
	}
	short := base
	short.HybridKey = base.HybridKey[:len(base.HybridKey)-1]
	if _, err := tmpl.Build(short); err == nil {
		t.Fatal("a hybrid key one byte short was accepted")
	}
	long := base
	long.HybridKey = append(append([]byte(nil), base.HybridKey...), 0)
	if _, err := tmpl.Build(long); err == nil {
		t.Fatal("a hybrid key one byte long was accepted")
	}
	// The capture is a QUIC hello: its session id is empty, so a non-empty one is
	// the wrong length.
	sid := base
	sid.SessionID = make([]byte, 32)
	if _, err := tmpl.Build(sid); err == nil {
		t.Fatal("a session id the template does not have was accepted")
	}
	// The standalone X25519 key share must be the template's length too, so the
	// capture's two key shares keep their sizes.
	if tmpl.X25519KeyLen() != 32 {
		t.Fatalf("standalone X25519 key share %d bytes, want 32", tmpl.X25519KeyLen())
	}
	badX := base
	badX.X25519Key = base.X25519Key[:31]
	if _, err := tmpl.Build(badX); err == nil {
		t.Fatal("an X25519 key share one byte short was accepted")
	}
	noX := base
	noX.X25519Key = nil
	if _, err := tmpl.Build(noX); err == nil {
		t.Fatal("a missing X25519 key share was accepted")
	}
}

// The hybrid key share is exactly an ML-KEM-768 encapsulation key followed by an
// X25519 public key: 1184 + 32. This is what lets our keys sit where the
// browser's do, with no length to give us away.
func TestHybridKeyShareIsMLKEMPlusX25519(t *testing.T) {
	tmpl, err := NewTemplate(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	const mlkem768EncapKey, x25519Pub = 1184, 32
	if tmpl.HybridKeyLen() != mlkem768EncapKey+x25519Pub {
		t.Fatalf("hybrid key share %d bytes, want %d", tmpl.HybridKeyLen(), mlkem768EncapKey+x25519Pub)
	}
}
