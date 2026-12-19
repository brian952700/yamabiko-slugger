// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The frames and the ClientHello of RFC 9001 Appendix A.2: one CRYPTO frame of
// 241 bytes at offset 0, then padding; inside it a ClientHello for example.com
// with one X25519 key share.
func TestParseTheRFCsClientInitial(t *testing.T) {
	payload := make([]byte, 1162)
	crypto := unhex(t, rfcClientFrames)
	copy(payload, crypto)
	frames, err := ParseFrames(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || frames[0].Type != FrameCrypto || frames[0].Offset != 0 || len(frames[0].Data) != 241 ||
		frames[0].Start != 0 || frames[0].Len != len(crypto) ||
		frames[1].Type != FramePadding || frames[1].Start != len(crypto) || frames[1].Len != 1162-len(crypto) {
		t.Fatalf("frames: %+v", frames)
	}
	h, n, err := ParseClientHello(frames[0].Data)
	if err != nil || n != 241 {
		t.Fatalf("ClientHello: %v after %d bytes", err, n)
	}
	if h.Version != 0x0303 || len(h.Random) != 32 || len(h.SessionID) != 0 || h.ServerName() != "example.com" {
		t.Fatalf("version %#x, random %d bytes, session id %d bytes, server name %q", h.Version, len(h.Random), len(h.SessionID), h.ServerName())
	}
	if len(h.CipherSuites) != 2 || h.CipherSuites[0] != 0x1301 || h.CipherSuites[1] != 0x1302 {
		t.Fatalf("cipher suites %#x", h.CipherSuites)
	}
	ks := h.KeyShares()
	if len(ks) != 1 || ks[0].Group != GroupX25519 || len(ks[0].Key) != 32 {
		t.Fatalf("key shares %+v", ks)
	}
	if _, ok := h.Extension(ExtQUICTransportParams); !ok {
		t.Fatal("no QUIC transport parameters extension found")
	}
	if _, ok := h.Extension(ExtEncryptedClientHello); ok {
		t.Fatal("found an extension the sample does not have")
	}
	if got := h.Marshal(); !bytes.Equal(got, frames[0].Data) {
		t.Fatalf("marshalled ClientHello differs from the one parsed\n got %x\nwant %x", got, frames[0].Data)
	}
	// Cut anywhere, it is refused, not half-read.
	for cut := 0; cut < 241; cut++ {
		if _, _, err := ParseClientHello(frames[0].Data[:cut]); err == nil {
			t.Fatalf("a ClientHello cut to %d bytes parsed", cut)
		}
	}
}

// The server's Initial of A.3: an ACK of packet 0 and a CRYPTO frame of 90
// bytes holding a ServerHello, which is not a ClientHello.
func TestParseTheRFCsServerInitial(t *testing.T) {
	frames, err := ParseFrames(unhex(t, rfcServerFrames))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || frames[0].Type != FrameAck || frames[0].Largest != 0 || frames[0].FirstRange != 0 || len(frames[0].Ranges) != 0 ||
		frames[1].Type != FrameCrypto || frames[1].Offset != 0 || len(frames[1].Data) != 90 {
		t.Fatalf("frames: %+v", frames)
	}
	if _, _, err := ParseClientHello(frames[1].Data); err == nil {
		t.Fatal("a ServerHello parsed as a ClientHello")
	}
}

func TestFramesOfEveryKind(t *testing.T) {
	var p []byte
	p = append(p, FramePing)
	p = AppendCryptoFrame(p, 1200, []byte("tail"), 2, 2)
	p = append(p, 0, 0, 0)                             // PADDING x3
	p = append(p, FrameAck, 9, 0x40, 0x19, 1, 2, 3, 4) // largest 9, delay 25, one more range: gap 3, length 4
	p = append(p, FrameAckECN, 5, 0, 0, 1, 7, 8, 9)    // with ECN counts
	p = append(p, FrameConnectionClose, 0x0a, 0x06, 2, 'n', 'o')
	p = AppendCryptoFrame(p, 0, []byte("head"), 0, 0)
	frames, err := ParseFrames(p)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []uint64
	for _, f := range frames {
		kinds = append(kinds, f.Type)
	}
	want := []uint64{FramePing, FrameCrypto, FramePadding, FrameAck, FrameAckECN, FrameConnectionClose, FrameCrypto}
	if len(kinds) != len(want) {
		t.Fatalf("frame types %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("frame types %v, want %v", kinds, want)
		}
	}
	if f := frames[1]; f.Offset != 1200 || string(f.Data) != "tail" || f.Len != 1+2+2+4 {
		t.Fatalf("first CRYPTO frame %+v", f)
	}
	if f := frames[2]; f.Len != 3 {
		t.Fatalf("padding run of %d", f.Len)
	}
	if f := frames[3]; f.Largest != 9 || f.Delay != 25 || f.FirstRange != 2 || len(f.Ranges) != 1 || f.Ranges[0] != [2]uint64{3, 4} {
		t.Fatalf("ACK %+v", f)
	}
	if f := frames[5]; f.ErrorCode != 0x0a || string(f.Reason) != "no" {
		t.Fatalf("CONNECTION_CLOSE %+v", f)
	}
	// A frame type an Initial may not carry (STREAM, 0x08) is refused, as is a
	// CRYPTO frame that says it is longer than what follows.
	if _, err := ParseFrames([]byte{0x08, 0, 0}); err == nil {
		t.Fatal("a STREAM frame was accepted")
	}
	if _, err := ParseFrames([]byte{FrameCrypto, 0, 5, 'a'}); err == nil {
		t.Fatal("a CRYPTO frame longer than its packet was accepted")
	}
}

// The stream is the same whatever order and cutting its frames came in, and
// stops at the first hole.
func TestCryptoStreamReassembles(t *testing.T) {
	msg := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	var s CryptoStream
	s.Add(20, msg[20:30])
	if got := s.Contiguous(); len(got) != 0 {
		t.Fatalf("with nothing at offset 0 the stream is %q", got)
	}
	s.Add(0, msg[:8])
	s.Add(5, msg[5:20]) // overlaps what is held
	if got := s.Contiguous(); !bytes.Equal(got, msg[:30]) {
		t.Fatalf("stream %q, want %q", got, msg[:30])
	}
	s.Add(32, msg[32:]) // a hole at 30..31
	if got := s.Contiguous(); !bytes.Equal(got, msg[:30]) {
		t.Fatalf("stream %q past a hole", got)
	}
	s.Add(30, msg[30:32])
	if got := s.Contiguous(); !bytes.Equal(got, msg) {
		t.Fatalf("stream %q, want %q", got, msg)
	}
	if s.Add(maxCryptoStream-1, []byte{1, 2}) || s.Add(maxCryptoStream+1, nil) {
		t.Fatal("a frame past the bound was taken")
	}
}

func TestIsGREASE(t *testing.T) {
	n := 0
	for v := 0; v <= 0xffff; v++ {
		if IsGREASE(uint16(v)) {
			n++
			if v&0xff != v>>8 || v&0x0f != 0x0a {
				t.Fatalf("%#04x taken for a GREASE value", v)
			}
		}
	}
	if n != 16 || !IsGREASE(0x0a0a) || !IsGREASE(0xfafa) || IsGREASE(0x0a1a) || IsGREASE(0x1301) {
		t.Fatalf("%d GREASE values, want the 16 of RFC 8701", n)
	}
}

func FuzzParseFrames(f *testing.F) {
	b, _ := hex.DecodeString(rfcClientFrames)
	f.Add(b)
	b, _ = hex.DecodeString(rfcServerFrames)
	f.Add(b)
	f.Fuzz(func(t *testing.T, p []byte) {
		frames, err := ParseFrames(p)
		if err != nil {
			return
		}
		at := 0
		for _, fr := range frames {
			if fr.Start != at || fr.Len <= 0 {
				t.Fatalf("frames do not tile the payload: %+v at %d", fr, at)
			}
			at += fr.Len
		}
		if at != len(p) {
			t.Fatalf("frames cover %d of %d bytes", at, len(p))
		}
	})
}

func FuzzParseClientHello(f *testing.F) {
	b, _ := hex.DecodeString(rfcClientFrames)
	f.Add(b[4:])
	f.Fuzz(func(t *testing.T, p []byte) {
		h, n, err := ParseClientHello(p)
		if err != nil {
			return
		}
		if !bytes.Equal(h.Marshal(), p[:n]) {
			t.Fatalf("a ClientHello that parsed does not marshal back to itself")
		}
		_ = h.ServerName()
		_ = h.KeyShares()
	})
}
