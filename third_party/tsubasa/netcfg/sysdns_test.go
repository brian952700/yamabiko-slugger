// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"testing"
)

func TestUsableResolvers(t *testing.T) {
	got := fmt.Sprint(usableResolvers([]string{"192.0.2.1", " 127.0.0.53 ", "2001:db8::1", "fe80::1%eth0", "192.0.2.1", "0.0.0.0", "not an address", "198.51.100.7"}))
	if want := "[192.0.2.1 198.51.100.7]"; got != want {
		t.Fatalf("usable resolvers: %s, want %s", got, want)
	}
}

func TestResolvectlServers(t *testing.T) {
	out := "Link 2 (eth0): 192.0.2.1 2001:db8::1\nLink 3 (wlan0):\n"
	if got, want := fmt.Sprint(resolvectlServers(out)), "[192.0.2.1 2001:db8::1]"; got != want {
		t.Fatalf("resolvectl's servers: %s, want %s", got, want)
	}
}

func TestScutilServers(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.0.2.1
  nameserver[1] : 192.0.2.2
  if_index : 6 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5

resolver #3
  nameserver[0] : 198.51.100.9
  if_index : 9 (utun3)
`
	if got, want := fmt.Sprint(scutilServers(out, "en0")), "[192.0.2.1 192.0.2.2]"; got != want {
		t.Fatalf("en0's servers: %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(scutilServers(out, "en7")), "[192.0.2.1 192.0.2.2 198.51.100.9]"; got != want {
		t.Fatalf("with no resolver naming the interface: %s, want %s", got, want)
	}
}
