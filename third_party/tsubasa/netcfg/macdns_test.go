// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"reflect"
	"testing"
)

func TestMacServices(t *testing.T) {
	out := "An asterisk (*) denotes that a network service is disabled.\nEthernet\n*Thunderbolt Bridge\nWi-Fi\nUSB 10/100/1000 LAN\n\n"
	if got, want := macServices(out), []string{"Ethernet", "Wi-Fi", "USB 10/100/1000 LAN"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("services %q, want %q", got, want)
	}
}

func TestMacDNSServers(t *testing.T) {
	for out, want := range map[string][]string{
		"There aren't any DNS Servers set on Wi-Fi.\n": nil,
		"192.0.2.53\n2001:db8::53\n":                   {"192.0.2.53", "2001:db8::53"},
		"":                                             nil,
	} {
		if got := macDNSServers(out); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: servers %q, want %q", out, got, want)
		}
	}
}
