// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import (
	"fmt"
	"strings"
)

// The FreeBSD backend's reading of ifconfig(8), kept free of build tags so
// that it is tested everywhere.

// leftoverTun reads `ifconfig NAME` for an interface that has the name a new
// device is to take. FreeBSD keeps a tun interface after the process that
// opened it is gone (one that was killed, or that gave up before it could
// tidy), and a leftover like that is destroyed to make room. One that a
// process still has open, or that is not a tun at all, is somebody else's and
// is an error instead.
func leftoverTun(name, ifconfigOut string) error {
	isTun := false
	for _, line := range strings.Split(ifconfigOut, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "groups:" {
			for _, g := range f[1:] {
				isTun = isTun || g == "tun"
			}
		}
		if len(f) >= 4 && f[0] == "Opened" && f[1] == "by" && f[2] == "PID" {
			return fmt.Errorf("tun: the interface %s is in use by process %s", name, f[3])
		}
	}
	if !isTun {
		return fmt.Errorf("tun: an interface named %s exists and is not a tun device", name)
	}
	return nil
}
