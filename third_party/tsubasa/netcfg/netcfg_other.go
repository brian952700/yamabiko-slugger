// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows

// Package netcfg — stub for platforms without a host-networking backend (only
// Linux and Windows are implemented). Lets the tree build everywhere; the VPN
// modes fail earlier at TUN open on these platforms anyway.
package netcfg

import (
	"errors"
	"net"
	"net/netip"
)

var errUnsupported = errors.New("netcfg: host networking is only implemented on Linux and Windows")

func SetupTun(string, string, int) error                           { return errUnsupported }
func SetupGateway(string) (func(), error)                          { return nil, errUnsupported }
func SetupRoutes([]string, string, []*net.UDPAddr) (func(), error) { return nil, errUnsupported }
func SetupSplitRoutes([]string, string, []*net.UDPAddr) (func(), error) {
	return nil, errUnsupported
}
func SinkIPv6(string) (func(), error)               { return nil, errUnsupported }
func SetupDNS(string, []netip.Addr) (func(), error) { return nil, errUnsupported }
func NewHostRoutes(string) (*HostRoutes, error)     { return nil, errUnsupported }
