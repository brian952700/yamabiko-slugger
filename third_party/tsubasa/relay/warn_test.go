// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "testing"

func TestObfsWarning(t *testing.T) {
	for _, tc := range []struct {
		obfs bool
		addr string
		warn bool
	}{
		{false, ":15300", true},            // every interface
		{false, "0.0.0.0:443", true},       // every interface
		{false, "[::]:443", true},          // every interface
		{false, "203.0.113.7:39300", true}, // a server out there
		{false, "exit.example.net:443", true},
		{false, "127.0.0.1:15300", false}, // this machine only
		{false, "[::1]:15300", false},
		{false, "localhost:15300", false},
		{true, ":15300", false}, // obfuscated
		{true, "203.0.113.7:39300", false},
	} {
		if got := ObfsWarning(tc.obfs, tc.addr) != ""; got != tc.warn {
			t.Errorf("ObfsWarning(%v, %q) warns %v, want %v", tc.obfs, tc.addr, got, tc.warn)
		}
	}
}
