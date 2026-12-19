// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"os"
	"testing"
)

// A ClientHello the size of Chrome's goes out as two 1250-byte datagrams, the
// way Chrome's does, and reads back as the same bytes -- by ReadClientInitial,
// and by anyone who derives the Initial keys from the connection ID in the
// clear, as any QUIC stack or observer can.
func TestAssembleAndReadClientInitial(t *testing.T) {
	tmpl, err := NewTemplate(loadChromeHello(t))
	if err != nil {
		t.Fatal(err)
	}
	hello, err := tmpl.Build(Fill{
		ServerName: "www.example.org",
		HybridKey:  bytes.Repeat([]byte{0xab}, tmpl.HybridKeyLen()),
		X25519Key:  bytes.Repeat([]byte{0xcd}, 32),
		QUICParams: []byte{1, 2, 3, 4},
		ECHPayload: bytes.Repeat([]byte{0xee}, 200),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) < 1500 { // a hello with a 1216-byte key share is well over one datagram
		t.Fatalf("hello is only %d bytes", len(hello))
	}
	dcid, err := RandConnID(8)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := DeriveInitialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	p := FlightParams{DCID: dcid, DatagramSize: 1250, FirstPacket: 1}
	datagrams, err := secrets.AssembleClientInitial(hello, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(datagrams) != 2 {
		t.Fatalf("a Chrome-sized hello took %d datagrams, want 2", len(datagrams))
	}
	for i, d := range datagrams {
		if len(d) != 1250 {
			t.Fatalf("datagram %d is %d bytes, want 1250", i, len(d))
		}
		h, err := ParseInitialHeader(d)
		if err != nil {
			t.Fatalf("datagram %d does not parse as an Initial: %v", i, err)
		}
		if !bytes.Equal(h.DCID, dcid) || len(h.SCID) != 0 || len(h.Token) != 0 {
			t.Fatalf("datagram %d header: DCID %x SCID %x token %x", i, h.DCID, h.SCID, h.Token)
		}
		// Packet numbers count up from the first: a receiver takes each number once.
		_, pn, _, err := secrets.Client.Open(d[:h.End], h.PNOffset, int64(p.FirstPacket)+int64(i)-1)
		if err != nil || pn != p.FirstPacket+uint64(i) {
			t.Fatalf("datagram %d has packet number %d (err %v), want %d", i, pn, err, p.FirstPacket+uint64(i))
		}
	}
	got, scid, err := ReadClientInitial(datagrams)
	if err != nil {
		t.Fatalf("ReadClientInitial: %v", err)
	}
	if len(scid) != 0 {
		t.Fatalf("SCID %x, want empty", scid)
	}
	if !bytes.Equal(got, hello) {
		t.Fatalf("the hello read back is not the one sent (%d vs %d bytes)", len(got), len(hello))
	}
	// Reordered datagrams read back the same.
	if got2, _, err := ReadClientInitial([][]byte{datagrams[1], datagrams[0]}); err != nil || !bytes.Equal(got2, hello) {
		t.Fatalf("reordered flight: err %v, equal %v", err, bytes.Equal(got2, hello))
	}
	// A datagram with a byte flipped in its payload does not open.
	bad := append([][]byte(nil), datagrams...)
	bad[0] = append([]byte(nil), datagrams[0]...)
	bad[0][40] ^= 0x01
	if _, _, err := ReadClientInitial(bad); err == nil {
		t.Fatal("a flight with a corrupted packet read without error")
	}
	// A short datagram size is refused; a one-packet hello is still two datagrams
	// if it is short, one if it fits.
	if _, err := secrets.AssembleClientInitial(hello, FlightParams{DCID: dcid, DatagramSize: 1000}); err == nil {
		t.Fatal("a datagram size below 1200 was accepted")
	}
	small, err := secrets.AssembleClientInitial([]byte("short handshake bytes"), p)
	if err != nil || len(small) != 1 || len(small[0]) != 1250 {
		t.Fatalf("a short hello made %d datagrams (err %v)", len(small), err)
	}
}

// Every datagram of a flight is the target size for a range of sizes and hello
// lengths, and the stream reassembles whatever the cut fell.
func TestAssembleSizesAndCuts(t *testing.T) {
	dcid := bytes.Repeat([]byte{0x11}, 8)
	secrets, err := DeriveInitialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1200, 1250, 1350, 1472} {
		for _, hlen := range []int{20, 500, 1211, 1212, 1250, 3000, 6000} {
			hello := make([]byte, hlen)
			for i := range hello {
				hello[i] = byte(i)
			}
			ds, err := secrets.AssembleClientInitial(hello, FlightParams{DCID: dcid, DatagramSize: size, FirstPacket: 1})
			if err != nil {
				t.Fatalf("size %d, hello %d: %v", size, hlen, err)
			}
			for i, d := range ds {
				if len(d) != size {
					t.Fatalf("size %d, hello %d: datagram %d is %d bytes", size, hlen, i, len(d))
				}
			}
			got, _, err := ReadClientInitialStream(ds)
			if err != nil || !bytes.Equal(got, hello) {
				t.Fatalf("size %d, hello %d: round trip err %v equal %v", size, hlen, err, bytes.Equal(got, hello))
			}
		}
	}
}

// The real thing: the two datagrams Chrome actually sent for one connection
// (its own interleaving of CRYPTO, PING and PADDING, the ClientHello split
// across them) read back as a valid ClientHello for the name asked, proving the
// reader handles a browser's framing and not only this package's.
func TestReadChromesRealInitialFlight(t *testing.T) {
	s, err := os.ReadFile("testdata/chrome158_quic_initial_flight.hex")
	if err != nil {
		t.Fatal(err)
	}
	var datagrams [][]byte
	for _, line := range bytes.Fields(s) {
		datagrams = append(datagrams, unhex(t, string(line)))
	}
	if len(datagrams) != 2 {
		t.Fatalf("%d datagrams in the capture", len(datagrams))
	}
	for i, d := range datagrams {
		if len(d) != 1250 {
			t.Fatalf("Chrome datagram %d is %d bytes, want 1250", i, len(d))
		}
	}
	hello, _, err := ReadClientInitial(datagrams)
	if err != nil {
		t.Fatalf("reading Chrome's own flight: %v", err)
	}
	h, _, err := ParseClientHello(hello)
	if err != nil {
		t.Fatal(err)
	}
	if h.ServerName() != "a.example" {
		t.Fatalf("server name %q, want a.example", h.ServerName())
	}
	ks := h.KeyShares()
	if len(ks) == 0 || ks[0].Group != GroupX25519MLKEM768 || len(ks[0].Key) != 1216 {
		t.Fatalf("key shares %+v", ks)
	}
}
