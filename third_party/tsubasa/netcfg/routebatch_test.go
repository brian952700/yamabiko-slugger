// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"errors"
	"net"
	"testing"
)

func TestRouteBatchPreservesExistingAndRevertsOnlyAdditions(t *testing.T) {
	existing := routeSpec{"192.0.2.0/24", "7", "192.168.1.1"}
	host := routeSpec{"203.0.113.9/32", "7", "192.168.1.1"}
	tunnel := routeSpec{"0.0.0.0/1", "20", ""}
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "partial failure"}[fail], func(t *testing.T) {
			table := map[routeSpec]bool{existing: true}
			var deleted []routeSpec
			snapshot := func() (map[routeSpec]bool, error) {
				out := make(map[routeSpec]bool)
				for r := range table {
					out[r] = true
				}
				return out, nil
			}
			write := func(rs []routeSpec, del bool) error {
				for _, r := range rs {
					if r == existing {
						t.Fatal("attempted to modify pre-existing route")
					}
					if del {
						deleted = append(deleted, r)
						delete(table, r)
					} else {
						if fail && r == tunnel {
							return errors.New("injected install failure")
						}
						table[r] = true
					}
				}
				return nil
			}
			revert, err := installRoutes([]routeSpec{existing, host, host, tunnel}, snapshot, write)
			if fail {
				if err == nil {
					t.Fatal("partial failure was hidden")
				}
				if len(deleted) != 1 || deleted[0] != host {
					t.Fatalf("rollback = %v", deleted)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				revert()
				revert()
				if len(deleted) != 2 || deleted[0] != tunnel || deleted[1] != host {
					t.Fatalf("rollback order/count = %v", deleted)
				}
			}
			if len(table) != 1 || !table[existing] {
				t.Fatalf("original routes not preserved: %v", table)
			}
		})
	}
}

func TestRouteBatchDetectsSilentFailure(t *testing.T) {
	r := routeSpec{"0.0.0.0/1", "20", ""}
	_, err := installRoutes([]routeSpec{r}, func() (map[routeSpec]bool, error) { return map[routeSpec]bool{}, nil }, func([]routeSpec, bool) error { return nil })
	if err == nil {
		t.Fatal("missing route accepted after a successful command exit")
	}
}

func TestRouteSnapshots(t *testing.T) {
	win := parseWindowsRoutes("No Manual 0 0.0.0.0/0 14 192.168.1.1\nNo System 256 192.168.1.0/24 14 Ethernet Adapter\n")
	if !win[routeSpec{"0.0.0.0/0", "14", "192.168.1.1"}] || !win[routeSpec{"192.168.1.0/24", "14", ""}] {
		t.Fatalf("Windows routes: %v", win)
	}
	linux, err := parseLinuxRoutes([]byte(`[{"dst":"default","gateway":"192.168.1.1","dev":"eth0"},{"dst":"203.0.113.9","dev":"tun0"}]`), false)
	if err != nil || !linux[routeSpec{"0.0.0.0/0", "eth0", "192.168.1.1"}] || !linux[routeSpec{"203.0.113.9/32", "tun0", ""}] {
		t.Fatalf("Linux routes: %v, %v", linux, err)
	}
}

func TestTunnelRoutesPinEndpointsInsidePartialRoutes(t *testing.T) {
	cidrs := []string{"203.0.113.0/24", "203.0.113.9/32"}
	pins, err := requiredServerPins(cidrs, []*net.UDPAddr{{IP: net.ParseIP("203.0.113.9")}, {IP: net.ParseIP("192.0.2.1")}})
	if err != nil || len(pins) != 1 || pins[0] != "203.0.113.9/32" {
		t.Fatalf("pins=%v err=%v", pins, err)
	}
	routes := tunnelRouteSpecs(cidrs, pins, "tun", "wan", "192.168.1.1")
	if len(routes) != 2 || routes[0].iface != "wan" || routes[1].prefix != "203.0.113.0/24" {
		t.Fatalf("routes=%v", routes)
	}
	full := tunnelRouteSpecs([]string{"0.0.0.0/0"}, nil, "tun", "", "")
	if len(full) != 2 || full[0].prefix != "0.0.0.0/1" || full[1].prefix != "128.0.0.0/1" {
		t.Fatalf("full tunnel overwrites existing default: %v", full)
	}
}
