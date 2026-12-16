// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import (
	"strings"
	"testing"
)

// Only a tun interface that no process has open is taken for a leftover.
func TestLeftoverTun(t *testing.T) {
	closed := "tsub0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n" +
		"\toptions=80000<LINKSTATE>\n" +
		"\tgroups: tun\n" +
		"\tnd6 options=21<PERFORMNUD,AUTO_LINKLOCAL>\n"
	if err := leftoverTun("tsub0", closed); err != nil {
		t.Errorf("a closed tun: %v", err)
	}
	open := closed + "\tOpened by PID 1234\n"
	if err := leftoverTun("tsub0", open); err == nil || !strings.Contains(err.Error(), "1234") {
		t.Errorf("a tun that process 1234 has open: %v", err)
	}
	ether := "vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n" +
		"\tether 52:54:00:12:34:56\n" +
		"\tinet 10.0.2.15 netmask 0xffffff00 broadcast 10.0.2.255\n" +
		"\tmedia: Ethernet autoselect (10Gbase-T <full-duplex>)\n"
	if err := leftoverTun("vtnet0", ether); err == nil {
		t.Error("an ethernet interface was taken for a leftover tun")
	}
	// A tun among other groups still counts; another group alone does not.
	if err := leftoverTun("x", "x: flags=0\n\tgroups: vpn tun\n"); err != nil {
		t.Errorf("groups: vpn tun: %v", err)
	}
	if err := leftoverTun("x", "x: flags=0\n\tgroups: epair\n"); err == nil {
		t.Error("an epair was taken for a leftover tun")
	}
}
