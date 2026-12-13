// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

// Package tun is a thin TUN (layer-3 virtual interface) device for the VPN-mode
// relay: it hands raw IP packets to and from the kernel so tsubasa can carry an
// entire IP flow (TCP, UDP, ICMP) over its UDP wire. The inner TCP keeps its own
// end-to-end retransmit, while tsubasa stays unreliable (FEC, no retransmit), so
// there is no TCP-over-TCP meltdown -- it is just TCP over a (FEC-improved) lossy
// link, the same model as WireGuard.
package tun

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Device is an open TUN interface. Read/Write carry one IP packet each (the
// interface is created with IFF_NO_PI, so there is no 4-byte protocol prefix).
type Device struct {
	f    *os.File
	name string
}

// Open creates (or attaches to) a TUN interface. If name is empty the kernel
// picks one (e.g. "tun0"); the chosen name is returned by Name. Requires
// CAP_NET_ADMIN (root). The caller is responsible for assigning an address and
// bringing the link up (e.g. via `ip addr`/`ip link`).
func Open(name string) (*Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: ifreq %q: %w", name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF: %w", err)
	}
	// Non-blocking so the os file integrates with the runtime poller (deadlines,
	// concurrent Close to interrupt a blocked Read).
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: set nonblock: %w", err)
	}
	return &Device{f: os.NewFile(uintptr(fd), "/dev/net/tun"), name: ifr.Name()}, nil
}

// Name is the interface name the kernel assigned.
func (d *Device) Name() string { return d.name }

// Read reads one IP packet from the interface into p.
func (d *Device) Read(p []byte) (int, error) { return d.f.Read(p) }

// Write writes one IP packet to the interface.
func (d *Device) Write(p []byte) (int, error) { return d.f.Write(p) }

// SetReadDeadline bounds a blocked Read so callers can re-check their context.
func (d *Device) SetReadDeadline(t time.Time) error { return d.f.SetReadDeadline(t) }

// Close tears down the interface (and unblocks any in-flight Read).
func (d *Device) Close() error { return d.f.Close() }
