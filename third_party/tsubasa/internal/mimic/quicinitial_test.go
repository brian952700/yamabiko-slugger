// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var rfcDCID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

// The keys of RFC 9001 Appendix A.1, value for value.
func TestInitialKeysMatchRFC9001(t *testing.T) {
	initialSecret, err := hkdf.Extract(sha256.New, rfcDCID, initialSaltV1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(initialSecret, unhex(t, rfcInitialSecret)) {
		t.Fatalf("initial secret %x, the RFC's is %s", initialSecret, rfcInitialSecret)
	}
	for _, tc := range []struct{ label, key, iv, hp string }{
		{"client in", rfcClientKey, rfcClientIV, rfcClientHP},
		{"server in", rfcServerKey, rfcServerIV, rfcServerHP},
	} {
		key, iv, hp, err := initialKeyMaterial(initialSecret, tc.label)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(key) != tc.key || hex.EncodeToString(iv) != tc.iv || hex.EncodeToString(hp) != tc.hp {
			t.Errorf("%s: key %x iv %x hp %x; the RFC's are %s %s %s", tc.label, key, iv, hp, tc.key, tc.iv, tc.hp)
		}
	}
}

// Sealing the appendix's unprotected packets gives its protected packets byte
// for byte, and opening those gives the unprotected ones back: A.2 (the
// client's Initial, a four-byte packet number 2, frames padded to 1162 bytes)
// and A.3 (the server's, a two-byte packet number 1).
func TestInitialPacketsMatchRFC9001(t *testing.T) {
	secrets, err := DeriveInitialSecrets(rfcDCID)
	if err != nil {
		t.Fatal(err)
	}
	clientFrames := make([]byte, 1162) // the CRYPTO frame, then PADDING (zero bytes)
	copy(clientFrames, unhex(t, rfcClientFrames))
	for _, tc := range []struct {
		name                         string
		keys                         InitialKeys
		header, sample, mask, packet string
		frames                       []byte
		pnLen                        int
		pn                           uint64
	}{
		{"A.2 client Initial", secrets.Client, rfcClientHeader, rfcClientSample, rfcClientMask, rfcClientPacket, clientFrames, 4, 2},
		{"A.3 server Initial", secrets.Server, rfcServerHeader, rfcServerSample, rfcServerMask, rfcServerPacket, unhex(t, rfcServerFrames), 2, 1},
	} {
		hdr, want := unhex(t, tc.header), unhex(t, tc.packet)
		if m := tc.keys.headerMask(unhex(t, tc.sample)); hex.EncodeToString(m[:]) != tc.mask {
			t.Errorf("%s: header mask %x, the RFC's is %s", tc.name, m, tc.mask)
		}
		got, err := tc.keys.Seal(hdr, tc.pnLen, tc.pn, tc.frames)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: sealed packet differs from the RFC's\n got %x\nwant %x", tc.name, got, want)
		}

		h, err := ParseInitialHeader(want)
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		if h.PNOffset != len(hdr)-tc.pnLen || h.End != len(want) {
			t.Fatalf("%s: parsed packet number at %d and end at %d, want %d and %d", tc.name, h.PNOffset, h.End, len(hdr)-tc.pnLen, len(want))
		}
		openHdr, pn, frames, err := tc.keys.Open(want[:h.End], h.PNOffset, -1)
		if err != nil {
			t.Fatalf("%s: open: %v", tc.name, err)
		}
		if !bytes.Equal(openHdr, hdr) || pn != tc.pn || !bytes.Equal(frames, tc.frames) {
			t.Fatalf("%s: opened header %x, packet number %d and %d bytes of frames; want %x, %d, %d", tc.name, openHdr, pn, len(frames), hdr, tc.pn, len(tc.frames))
		}
		// One flipped bit anywhere in the packet must not open.
		for _, at := range []int{0, 6, h.PNOffset, h.PNOffset + 5, len(want) - 1} {
			bad := append([]byte(nil), want...)
			bad[at] ^= 0x01
			if bh, err := ParseInitialHeader(bad); err == nil {
				if _, _, _, err := tc.keys.Open(bad[:bh.End], bh.PNOffset, -1); err == nil {
					t.Errorf("%s: a packet with byte %d changed still opened", tc.name, at)
				}
			}
		}
	}
	// The header fields of the client's packet, as the appendix states them.
	h, _ := ParseInitialHeader(unhex(t, rfcClientPacket))
	if !bytes.Equal(h.DCID, rfcDCID) || len(h.SCID) != 0 || len(h.Token) != 0 {
		t.Fatalf("client Initial parsed as DCID %x SCID %x token %x", h.DCID, h.SCID, h.Token)
	}
	// The client's packet does not open under the server's keys.
	if _, _, _, err := secrets.Server.Open(unhex(t, rfcClientPacket), h.PNOffset, -1); err == nil {
		t.Fatal("the client's Initial opened under the server's keys")
	}
}

// The worked example of RFC 9000 Appendix A.3, and the cases around a window's
// edges.
func TestDecodePacketNumber(t *testing.T) {
	for _, tc := range []struct {
		largest   int64
		truncated uint64
		bits      int
		want      uint64
	}{
		{0xa82f30ea, 0x9b32, 16, 0xa82f9b32}, // RFC 9000 A.3
		{-1, 2, 32, 2},                       // the first packet of a space
		{-1, 0, 8, 0},
		{0xff, 0x00, 8, 0x100}, // wrapped upward
		{0x100, 0xff, 8, 0xff}, // just behind
		{0x1ff, 0x05, 8, 0x205},
	} {
		if got := decodePacketNumber(tc.largest, tc.truncated, tc.bits); got != tc.want {
			t.Errorf("decodePacketNumber(%#x, %#x, %d) = %#x, want %#x", tc.largest, tc.truncated, tc.bits, got, tc.want)
		}
	}
}

func TestVarints(t *testing.T) {
	// The four examples of RFC 9000 section 16 / Appendix A.1.
	for _, tc := range []struct {
		enc string
		v   uint64
	}{
		{"c2197c5eff14e88c", 151288809941952652},
		{"9d7f3e7d", 494878333},
		{"7bbd", 15293},
		{"25", 37},
	} {
		b := unhex(t, tc.enc)
		if v, n := readVarint(b); v != tc.v || n != len(b) {
			t.Errorf("readVarint(%s) = %d in %d bytes, want %d in %d", tc.enc, v, n, tc.v, len(b))
		}
		if got := appendVarint(nil, tc.v, 0); !bytes.Equal(got, b) {
			t.Errorf("appendVarint(%d) = %x, want %s", tc.v, got, tc.enc)
		}
	}
	// The same value in a wider encoding, as RFC 9000 notes for 37 in two bytes.
	if got := appendVarint(nil, 37, 2); hex.EncodeToString(got) != "4025" {
		t.Errorf("37 in two bytes is %x, want 4025", got)
	}
	if v, n := readVarint([]byte{0x40}); n != 0 {
		t.Errorf("a cut-off varint read as %d in %d bytes", v, n)
	}
}

// Garbage and cut-off input never panics the header parser, and what is not a
// version 1 Initial is refused.
func FuzzParseInitialHeader(f *testing.F) {
	pkt, _ := hex.DecodeString(rfcClientPacket)
	f.Add(pkt)
	f.Add(pkt[:30])
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := ParseInitialHeader(b)
		if err != nil {
			return
		}
		if h.End > len(b) || h.PNOffset >= h.End || len(h.DCID) > 20 || len(h.SCID) > 20 {
			t.Fatalf("accepted a header with offsets %d..%d of %d bytes, DCID %d, SCID %d", h.PNOffset, h.End, len(b), len(h.DCID), len(h.SCID))
		}
	})
}

// Header protection touches only the bits it may: the low four of a long
// header's first byte (the packet type above them stays readable, or the packet
// would not parse as an Initial) and the low five of a short header's. The RFC's
// two samples happen to have a zero in the mask's fifth bit, so they cannot tell
// the two cases apart; a few dozen packets with different masks can.
func TestHeaderProtectionKeepsTheTypeBits(t *testing.T) {
	secrets, err := DeriveInitialSecrets(rfcDCID)
	if err != nil {
		t.Fatal(err)
	}
	frames := make([]byte, 64)
	sawLongBit4, sawShortChange := false, false
	for pn := uint64(0); pn < 64; pn++ {
		// A long header: Initial, version 1, the DCID, no SCID, no token, a
		// two-byte length, a two-byte packet number.
		long := []byte{0xc1, 0, 0, 0, 1, 8}
		long = append(long, rfcDCID...)
		long = append(long, 0, 0)
		long = appendVarint(long, uint64(2+len(frames)+16), 2)
		long = append(long, byte(pn>>8), byte(pn))
		pkt, err := secrets.Client.Seal(long, 2, pn, frames)
		if err != nil {
			t.Fatal(err)
		}
		if pkt[0]&0xf0 != 0xc0 {
			t.Fatalf("packet %d: first byte %#x, the long header's type bits changed", pn, pkt[0])
		}
		h, err := ParseInitialHeader(pkt)
		if err != nil {
			t.Fatalf("packet %d does not parse as an Initial: %v", pn, err)
		}
		hdr, gotPN, got, err := secrets.Client.Open(pkt[:h.End], h.PNOffset, int64(pn)-1)
		if err != nil || gotPN != pn || !bytes.Equal(hdr, long) || !bytes.Equal(got, frames) {
			t.Fatalf("packet %d: opened as number %d, header %x, err %v", pn, gotPN, hdr, err)
		}
		if m := secrets.Client.headerMask(pkt[h.PNOffset+4 : h.PNOffset+20]); m[0]&0x10 != 0 {
			sawLongBit4 = true
		}

		// A short header: fixed bit, a one-byte packet number, an 8-byte
		// connection ID.
		short := append([]byte{0x40}, rfcDCID...)
		short = append(short, byte(pn))
		spkt, err := secrets.Client.Seal(short, 1, pn, frames)
		if err != nil {
			t.Fatal(err)
		}
		if spkt[0]&0xe0 != 0x40 {
			t.Fatalf("short packet %d: first byte %#x, its top three bits changed", pn, spkt[0])
		}
		if spkt[0]&0x10 != 0 {
			sawShortChange = true // the fifth bit is masked in a short header
		}
		shdr, gotPN, got, err := secrets.Client.Open(spkt, len(short)-1, int64(pn)-1)
		if err != nil || gotPN != pn || !bytes.Equal(shdr, short) || !bytes.Equal(got, frames) {
			t.Fatalf("short packet %d: opened as number %d, header %x, err %v", pn, gotPN, shdr, err)
		}
	}
	if !sawLongBit4 || !sawShortChange {
		t.Fatalf("64 packets never had the mask's fifth bit set (long %v, short %v): the test proves nothing", sawLongBit4, sawShortChange)
	}
}
