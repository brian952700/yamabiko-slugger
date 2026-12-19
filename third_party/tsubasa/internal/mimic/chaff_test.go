// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// The chaffed layout carries the whole ClientHello and reads back the same,
// each datagram the target size, but its frames look like a browser's: several
// CRYPTO frames a packet, with PING and PADDING scattered among them, not one
// CRYPTO frame and a tail of zeros.
func TestChaffedFlightLooksLikeABrowser(t *testing.T) {
	tmpl, err := NewTemplate(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	hello, err := tmpl.Build(Fill{
		ServerName: "www.example.org",
		HybridKey:  bytes.Repeat([]byte{0xab}, tmpl.HybridKeyLen()),
		X25519Key:  bytes.Repeat([]byte{0xcd}, tmpl.X25519KeyLen()),
		QUICParams: []byte{1, 2, 3, 4},
		ECHPayload: bytes.Repeat([]byte{0xee}, 200),
	})
	if err != nil {
		t.Fatal(err)
	}
	dcid := bytes.Repeat([]byte{0x22}, 8)
	secrets, err := DeriveInitialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	totalCrypto, totalPing, totalPad, packets := 0, 0, 0, 0
	minCrypto := 1 << 30
	for run := 0; run < 30; run++ {
		ds, err := secrets.AssembleClientInitial(hello, FlightParams{DCID: dcid, DatagramSize: 1250, FirstPacket: 1, Rand: rng})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := ReadClientInitial(ds)
		if err != nil || !bytes.Equal(got, hello) {
			t.Fatalf("run %d: round trip err %v equal %v", run, err, bytes.Equal(got, hello))
		}
		for _, d := range ds {
			if len(d) != 1250 {
				t.Fatalf("datagram is %d bytes", len(d))
			}
			h, _ := ParseInitialHeader(d)
			_, _, payload, err := secrets.Client.Open(d[:h.End], h.PNOffset, -1)
			if err != nil {
				t.Fatal(err)
			}
			frames, err := ParseFrames(payload)
			if err != nil {
				t.Fatal(err)
			}
			c, pi, pa := 0, 0, 0
			for _, f := range frames {
				switch f.Type {
				case FrameCrypto:
					c++
				case FramePing:
					pi++
				case FramePadding:
					pa++
				}
			}
			packets++
			totalCrypto += c
			totalPing += pi
			totalPad += pa
			if c < minCrypto {
				minCrypto = c
			}
		}
	}
	// Averages in the range the capture showed: several CRYPTO frames a packet,
	// at least two PINGs, at least one PADDING run. One CRYPTO frame and no PING,
	// which the plain layout gives, fails this.
	avgC := float64(totalCrypto) / float64(packets)
	avgPi := float64(totalPing) / float64(packets)
	avgPa := float64(totalPad) / float64(packets)
	if avgC < 2 || minCrypto < 1 || avgPi < 1.5 || avgPa < 2 {
		t.Fatalf("over %d packets: %.1f CRYPTO, %.1f PING, %.1f PADDING per packet (want several/some/some)", packets, avgC, avgPi, avgPa)
	}
	t.Logf("%d packets: %.1f CRYPTO, %.1f PING, %.1f PADDING per packet", packets, avgC, avgPi, avgPa)
}

// chaffPayload always returns exactly room bytes whose CRYPTO frames are the
// piece it was given, at the offset it was given, without gaps or overlaps:
// for a spread of rooms and piece sizes, an empty piece and a one-byte piece
// among them.
func TestChaffPayloadFillsExactlyAndTiles(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 9))
	stream := make([]byte, 6000)
	for i := range stream {
		stream[i] = byte(i * 7)
	}
	for _, room := range []int{80, 200, 500, 1215, 1231} {
		for trial := 0; trial < 200; trial++ {
			n := rng.IntN(chaffShare(room) + 1)
			if trial < 3 {
				n = trial // 0, 1 and 2 bytes
			}
			if trial == 3 {
				n = chaffShare(room) // a full share
			}
			off := rng.IntN(len(stream) - n + 1)
			payload := chaffPayload(rng, stream[off:off+n], off, room)
			if len(payload) != room {
				t.Fatalf("room %d, piece %d: payload is %d bytes", room, n, len(payload))
			}
			frames, err := ParseFrames(payload)
			if err != nil {
				t.Fatalf("room %d, piece %d: %v", room, n, err)
			}
			// What precedes the piece is put in first, so that the stream reads
			// from zero; the payload's frames must then complete it to off+n.
			var cs CryptoStream
			cs.Add(0, stream[:off])
			carried := 0
			for _, f := range frames {
				if f.Type != FrameCrypto {
					continue
				}
				if f.Offset < uint64(off) || f.Offset+uint64(len(f.Data)) > uint64(off+n) {
					t.Fatalf("room %d: a CRYPTO frame [%d,%d) is outside the piece [%d,%d)", room, f.Offset, f.Offset+uint64(len(f.Data)), off, off+n)
				}
				carried += len(f.Data)
				cs.Add(f.Offset, f.Data)
			}
			if carried != n {
				t.Fatalf("room %d: the frames carry %d bytes for a piece of %d: a gap or an overlap", room, carried, n)
			}
			if got := cs.Contiguous(); len(got) != off+n || !bytes.Equal(got, stream[:off+n]) {
				t.Fatalf("room %d: the frames do not make the piece [%d,%d): %d contiguous", room, off, off+n, len(got))
			}
		}
	}
}

// The n-th datagram of a flight carries the same bytes of the stream in every
// transmission, so that on a path that loses datagrams any copy of each will
// do: the first datagram of one transmission and the second of another are a
// whole flight. Only the cutting inside differs.
func TestAnyCopyOfEachDatagramCompletesAFlight(t *testing.T) {
	tmpl, err := NewTemplate(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	hello, err := tmpl.Build(Fill{
		ServerName: "www.example.org",
		HybridKey:  bytes.Repeat([]byte{0xab}, tmpl.HybridKeyLen()),
		X25519Key:  bytes.Repeat([]byte{0xcd}, tmpl.X25519KeyLen()),
		QUICParams: []byte{1, 2, 3, 4},
		ECHPayload: bytes.Repeat([]byte{0xee}, 200),
	})
	if err != nil {
		t.Fatal(err)
	}
	dcid := bytes.Repeat([]byte{0x33}, 8)
	secrets, err := DeriveInitialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(21, 22))
	var sent [][][]byte
	pn := uint64(1)
	for n := 0; n < 6; n++ {
		ds, err := secrets.AssembleClientInitial(hello, FlightParams{DCID: dcid, DatagramSize: 1250, FirstPacket: pn, Rand: rng})
		if err != nil {
			t.Fatal(err)
		}
		if len(ds) != 2 {
			t.Fatalf("transmission %d is %d datagrams", n, len(ds))
		}
		pn += uint64(len(ds))
		sent = append(sent, ds)
	}
	if bytes.Equal(sent[0][0], sent[1][0]) || bytes.Equal(sent[0][1], sent[1][1]) {
		t.Fatal("a flight sent again is the same bytes: its packets are not new")
	}
	for a := range sent {
		for b := range sent {
			got, _, err := ReadClientInitial([][]byte{sent[b][1], sent[a][0]})
			if err != nil || !bytes.Equal(got, hello) {
				t.Fatalf("the first datagram of transmission %d and the second of %d: %v", a, b, err)
			}
		}
	}
	// One datagram alone is not a flight, whichever it is.
	for _, d := range [][]byte{sent[0][0], sent[3][1]} {
		if _, _, err := ReadClientInitial([][]byte{d}); err == nil {
			t.Fatal("one datagram of two read as a whole ClientHello")
		}
	}
}
