// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

import (
	"net/netip"
	"testing"
)

// FuzzNAT throws arbitrary bytes at the in-place NAT rewriters, which touch
// attacker-influenced packet headers and recompute checksums. They must never
// panic (no out-of-bounds), only return true/false.
func FuzzNAT(f *testing.F) {
	tab := New(netip.MustParseAddr("192.168.1.1"))
	f.Add(buildTCP("10.0.0.2", "1.1.1.1", 51000, 443, []byte("x")))
	f.Add(buildUDP("10.0.0.2", "8.8.8.8", 5353, 53, []byte{1, 2}))
	f.Add([]byte{})
	f.Add([]byte{0x45})
	f.Add(make([]byte, 40))
	f.Fuzz(func(t *testing.T, data []byte) {
		cp := append([]byte(nil), data...)
		_ = tab.Outbound(cp)
		_ = tab.Inbound(cp)
	})
}
