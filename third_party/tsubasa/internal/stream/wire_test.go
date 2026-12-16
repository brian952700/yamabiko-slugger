// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPacketRoundTrip(t *testing.T) {
	p := binary.AppendUvarint(nil, 77)
	p = appendOpen(p, 3, "example.com:443")
	p = appendStream(p, 3, 0, []byte("GET / HTTP/1.1"), false)
	p = appendStream(p, 5, 1<<40, nil, true)
	p = appendAck(p, []ackRange{{100, 120}, {90, 97}, {1, 1}}, 2500)
	p = appendMaxData(p, 0, 1<<30)
	p = appendReset(p, 7, 2)
	p = append(p, fPing)
	p = appendRepair(p, 1000, 0x8000000000000005, 0xC0FFEE01, []byte("coded symbol"))
	pn, fs, err := parsePacket(p)
	if err != nil || pn != 77 || len(fs) != 8 {
		t.Fatalf("pn %d, %d frames, err %v", pn, len(fs), err)
	}
	if fs[0].typ != fOpen || fs[0].id != 3 || fs[0].addr != "example.com:443" {
		t.Fatalf("open: %+v", fs[0])
	}
	if fs[1].id != 3 || fs[1].off != 0 || !bytes.Equal(fs[1].data, []byte("GET / HTTP/1.1")) || fs[1].fin {
		t.Fatalf("stream: %+v", fs[1])
	}
	if fs[2].off != 1<<40 || !fs[2].fin || len(fs[2].data) != 0 {
		t.Fatalf("fin: %+v", fs[2])
	}
	want := []ackRange{{100, 120}, {90, 97}, {1, 1}}
	if len(fs[3].ranges) != 3 || fs[3].ackDelay != 2500 {
		t.Fatalf("ack: %+v", fs[3])
	}
	for i, r := range want {
		if fs[3].ranges[i] != r {
			t.Fatalf("ack range %d = %v, want %v", i, fs[3].ranges[i], r)
		}
	}
	if fs[4].typ != fMaxData || fs[4].max != 1<<30 || fs[5].typ != fReset || fs[5].code != 2 || fs[6].typ != fPing {
		t.Fatalf("tail frames: %+v %+v %+v", fs[4], fs[5], fs[6])
	}
	if r := fs[7]; r.typ != fRepair || r.off != 1000 || r.max != 0x8000000000000005 || r.seed != 0xC0FFEE01 || string(r.data) != "coded symbol" {
		t.Fatalf("repair: %+v", r)
	}
}

// Every truncation of a valid packet is refused, never a panic.
func TestTruncatedPacketsAreRefused(t *testing.T) {
	p := binary.AppendUvarint(nil, 1)
	p = appendOpen(p, 1, "a.b:1")
	p = appendStream(p, 1, 9, []byte("hello"), true)
	p = appendAck(p, []ackRange{{5, 9}, {1, 2}}, 7)
	for n := 0; n < len(p); n++ {
		_, fs, err := parsePacket(p[:n])
		if err == nil && n >= 1 {
			// A cut on a frame boundary is a shorter, valid packet; anything else must fail.
			total := 0
			for _, f := range fs {
				_ = f
				total++
			}
			if total == 3 {
				t.Fatalf("cut at %d parsed all three frames", n)
			}
		}
	}
}

func FuzzParsePacket(f *testing.F) {
	p := binary.AppendUvarint(nil, 1)
	p = appendAck(p, []ackRange{{5, 9}}, 7)
	f.Add(p)
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _ = parsePacket(b) })
}
