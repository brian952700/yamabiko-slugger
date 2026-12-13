// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"reflect"
	"testing"
)

func TestLinuxRouteArgs(t *testing.T) {
	got := [][]string{
		linuxRouteArgs("add", routeSpec{"203.0.113.1/32", "eth0", "192.0.2.1"}),
		linuxRouteArgs("del", routeSpec{"203.0.113.1/32", "yamabiko0", ""}),
	}
	want := [][]string{
		{"route", "add", "203.0.113.1/32", "via", "192.0.2.1", "dev", "eth0"},
		{"route", "del", "203.0.113.1/32", "dev", "yamabiko0"},
	}
	for i := range got {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("args %q, want %q", got[i], want[i])
		}
	}
}
