// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !freebsd && !darwin

package netcfg

import "net/netip"

func SystemResolvers(int, string) []netip.Addr { return nil }
