// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !freebsd && !darwin

// Package netcfg — stub for systems without a host-networking backend. Lets
// the tree build everywhere; the adapter modes fail earlier, at TUN open.
package netcfg

import (
	"errors"
	"net"
	"net/netip"
)

var errUnsupported = errors.New("netcfg: host networking is not written for this system (Linux, Windows, FreeBSD and macOS have it)")

func SetupTun(string, string, int) error                           { return errUnsupported }
func SetupGateway(string) (func(), error)                          { return nil, errUnsupported }
func SetupRoutes([]string, string, []*net.UDPAddr) (func(), error) { return nil, errUnsupported }
func SetupSplitRoutes([]string, string, []*net.UDPAddr) (func(), error) {
	return nil, errUnsupported
}
func SinkIPv6(string) (func(), error)               { return nil, errUnsupported }
func SetupDNS(string, []netip.Addr) (func(), error) { return nil, errUnsupported }
func NewHostRoutes(string) (*HostRoutes, error)     { return nil, errUnsupported }
func NewRangeRoutes(string) (*RangeRoutes, error)   { return nil, errUnsupported }

// SetupLANGateway is Linux's alone for now.
func SetupLANGateway([]string, string, netip.Addr) (func(), error) {
	return nil, errors.New("netcfg: the LAN gateway (gateway.enabled) runs on Linux only")
}
