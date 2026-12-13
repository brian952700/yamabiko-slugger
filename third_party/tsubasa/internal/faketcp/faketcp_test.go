// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"encoding/binary"
	"testing"
)

var (
	cIP = [4]byte{10, 0, 0, 1}
	sIP = [4]byte{10, 0, 0, 2}
)

func TestPacketRoundTrip(t *testing.T) {
	in := segment{
		srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443,
		seq: 0x11223344, ack: 0x55667788, flags: flagPSH | flagACK,
		payload: []byte("tsubasa over fake tcp"),
	}
	pkt := buildPacket(in)
	out, err := parsePacket(pkt)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if out.srcPort != in.srcPort || out.dstPort != in.dstPort || out.seq != in.seq ||
		out.ack != in.ack || out.flags != in.flags || string(out.payload) != string(in.payload) {
		t.Fatalf("round trip mismatch: %+v", out)
	}
	if out.srcIP != cIP || out.dstIP != sIP {
		t.Fatalf("ip mismatch: %v -> %v", out.srcIP, out.dstIP)
	}
}

func TestChecksumRejectsCorruption(t *testing.T) {
	pkt := buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 1, dstPort: 2, seq: 9, flags: flagACK, payload: []byte("abcd")})
	pkt[len(pkt)-1] ^= 0xFF // flip a payload byte
	if _, err := parsePacket(pkt); err != errChecksum {
		t.Fatalf("corrupted packet should fail checksum, got %v", err)
	}
}

func TestNonTCPRejected(t *testing.T) {
	if _, err := parsePacket([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17 /*UDP*/, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2}); err != errNotTCP {
		t.Fatalf("UDP packet should be rejected as not-TCP, got %v", err)
	}
}

func TestInvalidIPTotalLengthRejected(t *testing.T) {
	pkt := buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 1, dstPort: 2, flags: flagACK})
	for _, total := range []uint16{0, ipv4HdrLen + tcpHdrLen - 1, uint16(len(pkt) + 1)} {
		bad := append([]byte(nil), pkt...)
		binary.BigEndian.PutUint16(bad[2:4], total)
		if _, err := parsePacket(bad); err != errShort {
			t.Fatalf("total length %d: got %v, want errShort", total, err)
		}
	}
}

// drives the 3-way handshake between a client and server Endpoint; fatal if it
// does not complete.
func handshake(t *testing.T, cli, srv *Endpoint) {
	t.Helper()
	syn := cli.Open()
	if syn == nil {
		t.Fatal("Open returned no SYN")
	}
	synack, _ := srv.OnPacket(syn)
	if len(synack) != 1 {
		t.Fatalf("server should answer SYN with SYN-ACK, got %d packets", len(synack))
	}
	ack, _ := cli.OnPacket(synack[0])
	if !cli.Established() {
		t.Fatal("client not established after SYN-ACK")
	}
	if len(ack) != 1 {
		t.Fatalf("client should answer SYN-ACK with ACK, got %d", len(ack))
	}
	srv.OnPacket(ack[0])
	if !srv.Established() {
		t.Fatal("server not established after ACK")
	}
}

func TestHandshakeAndExchange(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)

	if _, d := srv.OnPacket(cli.Seal([]byte("hello"))); len(d) != 1 || string(d[0]) != "hello" {
		t.Fatalf("server should deliver client data, got %v", d)
	}
	if _, d := cli.OnPacket(srv.Seal([]byte("world!"))); len(d) != 1 || string(d[0]) != "world!" {
		t.Fatalf("client should deliver server reply, got %v", d)
	}
}

func TestDataSeqAdvancesLikeAStream(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)

	p1, _ := parsePacket(cli.Seal([]byte("ABCDE"))) // 5 bytes
	p2, _ := parsePacket(cli.Seal([]byte("XYZ")))   // 3 bytes
	if p2.seq != p1.seq+5 {
		t.Fatalf("seq should advance by payload length: p1=%d p2=%d", p1.seq, p2.seq)
	}
	// First data sits at ISN+1 (the SYN consumed one sequence).
	if p1.seq != 1001 {
		t.Fatalf("first data seq = %d, want 1001 (ISN+1)", p1.seq)
	}
	// Our ACK reflects the peer's ISN+1 until the peer sends data.
	if p1.ack != 5001 {
		t.Fatalf("ack = %d, want 5001 (peer ISN+1)", p1.ack)
	}
}

func TestResetClosesPeer(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)
	srv.OnPacket(cli.Reset())
	if srv.Established() {
		t.Fatal("server should be closed after RST")
	}
	if srv.Seal([]byte("x")) != nil {
		t.Fatal("a closed endpoint must not seal data")
	}
}

func TestSealNilBeforeHandshake(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	if cli.Seal([]byte("early")) != nil {
		t.Fatal("Seal before established must return nil")
	}
}
