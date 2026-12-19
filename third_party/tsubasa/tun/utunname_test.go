// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import "testing"

func TestUtunUnit(t *testing.T) {
	for name, want := range map[string]uint32{
		"utun0": 1, "utun7": 8, "utun": 0, "": 0, "yamabiko0": 0, "utunx": 0, "utun-1": 0, "tun3": 0,
	} {
		if got := utunUnit(name); got != want {
			t.Errorf("utunUnit(%q) = %d, want %d", name, got, want)
		}
	}
}
