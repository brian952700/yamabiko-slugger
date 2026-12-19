// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	mrand "math/rand/v2"
	"os"
	"testing"
)

// checkChromeParams says whether a quic_transport_parameters body has the shape
// of Chrome's: the eleven fixed parameters with their values, one
// version_information for version 1 offering version 1 and a reserved version,
// and one reserved parameter of at most 15 bytes -- thirteen in all, each once.
// It returns the order of the ids and the reserved parameter's length.
func checkChromeParams(t *testing.T, body []byte) (order []uint64, greaseLen int) {
	t.Helper()
	fixed := map[uint64][]byte{}
	for _, p := range chromeParams {
		fixed[p.id] = p.value
	}
	seen := map[uint64]bool{}
	greases, versions := 0, 0
	for b := body; len(b) > 0; {
		id, n := readVarint(b)
		if n == 0 {
			t.Fatalf("a parameter id cut short in %x", body)
		}
		b = b[n:]
		l, n := readVarint(b)
		if n == 0 || l > uint64(len(b)-n) {
			t.Fatalf("a parameter length out of range in %x", body)
		}
		val := b[n : n+int(l)]
		b = b[n+int(l):]
		if seen[id] {
			t.Fatalf("parameter %#x twice", id)
		}
		seen[id] = true
		order = append(order, id)
		switch want, isFixed := fixed[id]; {
		case isFixed:
			if !bytes.Equal(val, want) {
				t.Fatalf("parameter %#x is %x, Chrome's is %x", id, val, want)
			}
		case id == paramVersionInformation:
			versions++
			if len(val) != 12 || !bytes.Equal(val[:4], []byte{0, 0, 0, 1}) {
				t.Fatalf("version_information %x", val)
			}
			a, b := val[4:8], val[8:12]
			one := []byte{0, 0, 0, 1}
			reserved := func(v []byte) bool {
				return v[0]&0x0f == 0x0a && v[1]&0x0f == 0x0a && v[2]&0x0f == 0x0a && v[3]&0x0f == 0x0a
			}
			if !(bytes.Equal(a, one) && reserved(b)) && !(reserved(a) && bytes.Equal(b, one)) {
				t.Fatalf("version_information offers %x and %x; want version 1 and a reserved version", a, b)
			}
		case id%31 == 27:
			greases++
			greaseLen = len(val)
			if len(val) > chromeGreaseMaxLen {
				t.Fatalf("a reserved parameter of %d bytes", len(val))
			}
		default:
			t.Fatalf("parameter %#x is not one Chrome sends", id)
		}
	}
	if len(order) != 13 || greases != 1 || versions != 1 {
		t.Fatalf("%d parameters, %d reserved, %d version_information; want 13, 1 and 1", len(order), greases, versions)
	}
	return order, greaseLen
}

// The checker is right about Chrome: all twelve captured sets pass it. Then
// what the generator makes passes it too, and varies as the captures do: the
// order, the reserved parameter's length, which way round the versions are.
func TestTransportParamsAreChromes(t *testing.T) {
	raw, err := os.ReadFile("testdata/chrome158_quic_transport_params.hex")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Fields(raw)
	if len(lines) != 12 {
		t.Fatalf("%d captured sets, want 12", len(lines))
	}
	capturedLens := map[int]bool{}
	minLen, maxLen := 1<<30, 0
	for _, line := range lines {
		body, err := hex.DecodeString(string(line))
		if err != nil {
			t.Fatal(err)
		}
		_, g := checkChromeParams(t, body)
		capturedLens[g] = true
		minLen, maxLen = min(minLen, len(body)-g), max(maxLen, len(body)-g)
	}
	if minLen != maxLen {
		t.Fatalf("captured sets differ by more than their reserved parameter: %d to %d bytes without it", minLen, maxLen)
	}

	rng := mrand.New(mrand.NewPCG(31, 27))
	orders, lens, firstVersion := map[string]bool{}, map[int]bool{}, map[byte]bool{}
	for n := 0; n < 300; n++ {
		body := ChromeTransportParams(rng)
		order, g := checkChromeParams(t, body)
		if len(body)-g != minLen {
			t.Fatalf("a generated set is %d bytes without its reserved parameter; Chrome's are %d", len(body)-g, minLen)
		}
		key := ""
		for _, id := range order {
			if _, isFixed := map[uint64]bool{0x01: true, 0x03: true, 0x04: true, 0x05: true, 0x06: true, 0x07: true, 0x08: true, 0x09: true, 0x0f: true, 0x20: true, 0x3128: true}[id]; isFixed {
				key += string(rune(id))
			} else if id == paramVersionInformation {
				key += "V"
			} else {
				key += "G"
			}
		}
		orders[key] = true
		lens[g] = true
		i := bytes.Index(body, []byte{paramVersionInformation, 12, 0, 0, 0, 1})
		if i < 0 {
			t.Fatal("no version_information found by its bytes")
		}
		firstVersion[body[i+6+3]&0x0f] = true // the low nibble of the first offered version: 1, or a reserved version's a
	}
	if len(orders) < 290 {
		t.Errorf("300 sets came in %d orders", len(orders))
	}
	if len(lens) != chromeGreaseMaxLen+1 {
		t.Errorf("the reserved parameter took %d lengths in 300 sets, want all of 0 to %d", len(lens), chromeGreaseMaxLen)
	}
	if !firstVersion[0x01] || !firstVersion[0x0a] {
		t.Errorf("the versions offered always came the same way round")
	}
}

// The template compiled into the package is the capture, and a hello built from
// it with generated parameters is the size of Chrome's own.
func TestEmbeddedTemplateBuildsAChromeSizedHello(t *testing.T) {
	tmpl, err := ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ChromeQUIC()
	if err != nil || again != tmpl {
		t.Fatal("the template is parsed more than once")
	}
	if tmpl.HybridKeyLen() != 1216 || tmpl.X25519KeyLen() != 32 {
		t.Fatalf("key shares of %d and %d bytes", tmpl.HybridKeyLen(), tmpl.X25519KeyLen())
	}
	// The capture is 1913 bytes for a name of 9 bytes, an ECH payload of 176 and a
	// reserved transport parameter of 10. A hello built here is that size, give
	// or take exactly what its own name, payload and reserved parameter differ by.
	ref, _, err := ParseClientHello(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	variable := func(ch *ClientHello) (name, payload, grease int) {
		ech, _ := ch.Extension(ExtEncryptedClientHello)
		p, err := parseECHBody(ech)
		if err != nil {
			t.Fatal(err)
		}
		qp, _ := ch.Extension(ExtQUICTransportParams)
		_, g := checkChromeParams(t, qp)
		return len(ch.ServerName()), len(p), g
	}
	rn, rp, rg := variable(ref)
	if len(loadChromeHello(t)) != 1913 || rn != 9 || rp != 176 || rg != 10 {
		t.Fatalf("the capture is %d bytes with a name of %d, a payload of %d and a reserved parameter of %d", len(loadChromeHello(t)), rn, rp, rg)
	}
	rng := mrand.New(mrand.NewPCG(1, 1))
	sizes := map[int]bool{}
	for n := 0; n < 50; n++ {
		c, _, err := StartHandshake(tmpl, bytes.Repeat([]byte{1}, 32), "www.example.org", ChromeTransportParams(rng), DefaultShape, rng)
		if err != nil {
			t.Fatal(err)
		}
		name, payload, grease := variable(c.ch)
		if want := 1913 + (name - rn) + (payload - rp) + (grease - rg); len(c.hello) != want {
			t.Fatalf("a hello of %d bytes; Chrome's with the same name, payload and reserved parameter would be %d", len(c.hello), want)
		}
		sizes[len(c.hello)] = true
	}
	if len(sizes) < 15 {
		t.Fatalf("50 hellos came in %d sizes; Chrome's vary with the payload and the reserved parameter", len(sizes))
	}
}

// tlsCaptures are Chrome's ClientHellos over TCP from the test data.
func tlsCaptures(t *testing.T) [][]byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/chrome158_tls_clienthellos.hex")
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, line := range bytes.Fields(raw) {
		b, err := hex.DecodeString(string(line))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	if len(out) != 16 {
		t.Fatalf("%d captures in the test data, want 16", len(out))
	}
	return out
}

// Handed a captured hello's own values (its name, keys, placeholder, random,
// extension order and reserved values), the template gives that hello back byte
// for byte. So whatever the template keeps fixed is the same in all sixteen
// captures, and every reserved value is where the browser puts it.
func TestChromeTLSTemplateGivesBackEachCapture(t *testing.T) {
	tm, err := ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range tlsCaptures(t) {
		h, _, err := ParseClientHello(want)
		if err != nil {
			t.Fatal(err)
		}
		f := Fill{SessionID: h.SessionID, ServerName: h.ServerName()}
		copy(f.Random[:], h.Random)
		var rv reservedValues
		rv[reservedSuite] = h.CipherSuites[0]
		for _, ks := range h.KeyShares() {
			switch ks.Group {
			case GroupX25519MLKEM768:
				f.HybridKey = ks.Key
			case GroupX25519:
				f.X25519Key = ks.Key
			default:
				rv[reservedGroup] = ks.Group
			}
		}
		f.ECHPayload, _ = h.Extension(ExtEncryptedClientHello)
		versions, _ := h.Extension(ExtSupportedVersions)
		rv[reservedVersion] = binary.BigEndian.Uint16(versions[1:])
		sigalgs, _ := h.Extension(ExtSignatureAlgorithms)
		rv[reservedSigAlg] = binary.BigEndian.Uint16(sigalgs[2:])
		rv[reservedExtFirst], rv[reservedExtLast] = h.Extensions[0].Type, h.Extensions[len(h.Extensions)-1].Type
		// The capture's order, as indexes into the template's extensions.
		order := make([]int, len(h.Extensions))
		for i, e := range h.Extensions {
			order[i] = -1
			for j, te := range tm.exts {
				if (te.pin == 0 && te.typ == e.Type) || (te.pin < 0 && i == 0) || (te.pin > 0 && i == len(h.Extensions)-1) {
					order[i] = j
				}
			}
			if order[i] < 0 {
				t.Fatalf("capture %d has an extension %#04x the template has not", n, e.Type)
			}
		}
		if got := tm.build(f, order, rv); !bytes.Equal(got, want) {
			t.Errorf("capture %d: the template gives %d bytes that are not the capture's %d", n, len(got), len(want))
		}
	}
}

// What Build draws for itself is what the browser draws: reserved values in the
// six places, the two reserved extensions first and last and of different
// types, the reserved group repeated as the first key share; and they change
// from one hello to the next, as does the order of the extensions between.
func TestChromeTLSTemplateDrawsReservedValuesAsTheBrowserDoes(t *testing.T) {
	tm, err := ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	seen := make([]map[uint16]bool, 6)
	for i := range seen {
		seen[i] = map[uint16]bool{}
	}
	orders := map[string]bool{}
	for n := 0; n < 300; n++ {
		raw, err := tm.Build(Fill{SessionID: make([]byte, 32), ServerName: "www.example.org", HybridKey: make([]byte, tm.HybridKeyLen()),
			X25519Key: make([]byte, tm.X25519KeyLen()), ECHPayload: echBody(1, make([]byte, 32), make([]byte, 144))})
		if err != nil {
			t.Fatal(err)
		}
		h, _, err := ParseClientHello(raw)
		if err != nil {
			t.Fatal(err)
		}
		first, last := h.Extensions[0], h.Extensions[len(h.Extensions)-1]
		groups, _ := h.Extension(ExtSupportedGroups)
		versions, _ := h.Extension(ExtSupportedVersions)
		sigalgs, _ := h.Extension(ExtSignatureAlgorithms)
		ks := h.KeyShares()
		vals := []uint16{h.CipherSuites[0], binary.BigEndian.Uint16(groups[2:]), binary.BigEndian.Uint16(versions[1:]),
			binary.BigEndian.Uint16(sigalgs[2:]), first.Type, last.Type}
		for i, v := range vals {
			if !IsGREASE(v) {
				t.Fatalf("hello %d: value %d is %#04x, not a reserved value", n, i, v)
			}
			seen[i][v] = true
		}
		if first.Type == last.Type || len(first.Data) != 0 || !bytes.Equal(last.Data, []byte{0}) {
			t.Fatalf("hello %d: reserved extensions %#04x (%d bytes) and %#04x (%x)", n, first.Type, len(first.Data), last.Type, last.Data)
		}
		if len(ks) != 3 || ks[0].Group != vals[1] || !bytes.Equal(ks[0].Key, []byte{0}) || ks[1].Group != GroupX25519MLKEM768 || ks[2].Group != GroupX25519 {
			t.Fatalf("hello %d: key shares %#04x %#04x %#04x with the reserved group %#04x", n, ks[0].Group, ks[1].Group, ks[2].Group, vals[1])
		}
		reservedExts := 0
		var order []byte
		for _, e := range h.Extensions {
			if IsGREASE(e.Type) {
				reservedExts++
			}
			order = append(order, byte(e.Type>>8), byte(e.Type))
		}
		if reservedExts != 2 || len(h.Extensions) != 19 || len(h.SessionID) != 32 {
			t.Fatalf("hello %d: %d reserved extensions of %d, session id of %d bytes", n, reservedExts, len(h.Extensions), len(h.SessionID))
		}
		orders[string(order[2:len(order)-2])] = true
	}
	for i, s := range seen {
		if len(s) < 12 { // sixteen values, 300 draws: fewer than twelve seen is not chance
			t.Errorf("reserved value %d took %d different values in 300 hellos", i, len(s))
		}
	}
	if len(orders) < 290 {
		t.Errorf("%d different orders of the extensions in 300 hellos", len(orders))
	}
}
