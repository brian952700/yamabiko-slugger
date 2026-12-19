// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// A client with a look under TCP headers opens its flows with a token a
// server of its password takes, within the clocks' allowance and not past it;
// a token is taken once, from one address; other numbers are strangers'.
func TestASYNWithATokenIsAClientsAndNoOtherIs(t *testing.T) {
	psk, other := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)
	cfg := Config{PSK: psk, Look: "quic", Transport: "faketcp"}
	now := time.Unix(1_800_000_000, 0)
	gate := newSynGate([][]byte{other, psk})
	from := netip.MustParseAddrPort("192.0.2.7:51000")
	for _, skew := range []time.Duration{0, -2 * time.Minute, 2 * time.Minute} {
		if isn := cfg.synISN(now.Add(skew)); !gate.admit(isn, from, now) {
			t.Fatalf("a client's SYN made %v from the server's clock was refused", skew)
		}
	}
	for _, skew := range []time.Duration{-4 * time.Minute, 4 * time.Minute} {
		if isn := cfg.synISN(now.Add(skew)); gate.admit(isn, from, now) {
			t.Fatalf("a SYN made %v from the server's clock was taken", skew)
		}
	}
	isn := cfg.synISN(now)
	if !gate.admit(isn, from, now) || !gate.admit(isn, from, now.Add(time.Second)) {
		t.Fatal("a client's SYN sent again from its address was refused")
	}
	if gate.admit(isn, netip.MustParseAddrPort("198.51.100.3:40000"), now.Add(2*time.Second)) {
		t.Fatal("a client's SYN replayed from another address was taken")
	}
	if !newSynGate([][]byte{psk}).admit(cfg.synISN(now), netip.MustParseAddrPort("198.51.100.3:40000"), now) {
		t.Fatal("another client of the password was refused")
	}
	taken := 0
	for i := uint32(0); i < 2000; i++ { // numbers spread over the space, as a stack's are
		if gate.admit(i*2654435761, netip.AddrPortFrom(from.Addr(), uint16(1000+i)), now) {
			taken++
		}
	}
	if taken > 2 { // a third of one is due: two keys, five minutes, one in 65 536 each
		t.Fatalf("%d of 2000 numbers not made as tokens were taken for them", taken)
	}
	if plain := (Config{PSK: psk, Transport: "faketcp"}); plain.synISN(now) == plain.synISN(now) {
		t.Fatal("without a look a flow's number is not drawn")
	}
	if newSynGate([][]byte{other}).admit(cfg.synISN(now), from, now) {
		t.Fatal("a token under another password was taken")
	}
}
