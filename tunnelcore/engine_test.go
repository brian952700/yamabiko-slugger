package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

func TestParseTunnelConfigPreDerivedPSK(t *testing.T) {
	psk := make([]byte, crypto.PSKSize)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	raw, err := json.Marshal(TunnelConfig{
		Name:            "test-node",
		Server:          "198.51.100.1:15300",
		PSKHex:          hex.EncodeToString(psk),
		TunAddr:         "10.9.0.3/24",
		TunMTU:          1280,
		Transport:       "auto",
		TCPSNI:          "vpn.example.com",
		TCPInsecure:     false,
		PortHop:         "15000-15999",
		PortHopInterval: "120s",
		Paths:           4,
		ObfsEnabled:     true,
		ObfsPrefix:      "quic",
		FECEnabled:      true,
		FECGen:          16,
		FECMin:          1,
		FECTarget:       0.001,
		FECHARQ:         true,
		Reorder:         true,
		Keepalive:       "15s",
	})
	if err != nil {
		t.Fatal(err)
	}
	tc, gotPSK, rc, ka, err := parseTunnelConfig(string(raw))
	if err != nil {
		t.Fatalf("parseTunnelConfig failed: %v", err)
	}
	if tc.Name != "test-node" || len(gotPSK) != crypto.PSKSize || rc.PortHopLo != 15000 || rc.PortHopHi != 15999 || rc.ObfsPrefix != "quic" || ka.Seconds() != 15 {
		t.Fatalf("unexpected parsed result: tc=%+v rc=%+v ka=%v", tc, rc, ka)
	}
}

func TestPacketBridgeBatchUploadAndDownload(t *testing.T) {
	delivered := make(chan [][]byte, 8)
	b := newPacketBridge(func(flat []byte) {
		var pkts [][]byte
		off := 0
		for off+2 <= len(flat) {
			n := int(binary.LittleEndian.Uint16(flat[off : off+2]))
			off += 2
			if n <= 0 || off+n > len(flat) {
				t.Errorf("corrupt batch frame at off=%d n=%d len=%d", off, n, len(flat))
				return
			}
			cp := make([]byte, n)
			copy(cp, flat[off:off+n])
			pkts = append(pkts, cp)
			off += n
		}
		delivered <- pkts
	})
	defer b.Close()

	// Build a batch with 1 IPv6 packet (filtered) + 2 IPv4 packets
	v6 := []byte{0x60, 0, 0, 0, 0, 0}
	v4a := []byte{0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4}
	v4b := []byte{0x45, 0x00, 0x00, 0x18, 5, 6, 7, 8, 9, 10}
	var batch []byte
	for _, p := range [][]byte{v6, v4a, v4b} {
		var h [2]byte
		binary.LittleEndian.PutUint16(h[:], uint16(len(p)))
		batch = append(batch, h[:]...)
		batch = append(batch, p...)
	}
	b.PushBatch(batch)

	p1, err := b.ReadPacket()
	if err != nil || len(p1) != len(v4a) || p1[4] != 1 {
		t.Fatalf("ReadPacket #1 got (%x, %v), want %x", p1, err, v4a)
	}
	p2, err := b.ReadPacket()
	if err != nil || len(p2) != len(v4b) || p2[4] != 5 {
		t.Fatalf("ReadPacket #2 got (%x, %v), want %x", p2, err, v4b)
	}

	// Test download batch delivery
	if err := b.WritePacket(v4a); err != nil {
		t.Fatal(err)
	}
	if err := b.WritePacket(v4b); err != nil {
		t.Fatal(err)
	}

	var total [][]byte
	deadline := time.After(2 * time.Second)
	for len(total) < 2 {
		select {
		case pkts := <-delivered:
			total = append(total, pkts...)
		case <-deadline:
			t.Fatalf("timed out waiting for delivered packets; got %d", len(total))
		}
	}
	if len(total) != 2 || total[0][4] != 1 || total[1][4] != 5 {
		t.Fatalf("unexpected delivered packets: %x", total)
	}
}

func TestRingLoggerCircularBounded(t *testing.T) {
	rl := newRingLogger(4)
	for i := 0; i < 10; i++ {
		_, _ = rl.Write([]byte("line-" + string(rune('0'+i)) + "\n"))
	}
	lines, seq := rl.Snapshot()
	if seq != 10 {
		t.Fatalf("expected seq=10, got %d", seq)
	}
	want := []string{"line-6", "line-7", "line-8", "line-9"}
	if len(lines) != len(want) {
		t.Fatalf("expected %d lines, got %d (%v)", len(want), len(lines), lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line[%d] = %q, want %q", i, lines[i], want[i])
		}
	}
	// Verify long line truncation
	long := make([]byte, maxLogLineBytes+100)
	for i := range long {
		long[i] = 'a'
	}
	_, _ = rl.Write(long)
	lines2, seq2 := rl.Snapshot()
	if seq2 != 11 || len(lines2[len(lines2)-1]) > maxLogLineBytes+4 {
		t.Fatalf("expected truncated line, got len=%d seq=%d", len(lines2[len(lines2)-1]), seq2)
	}
}
