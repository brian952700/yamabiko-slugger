// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package tun

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// macOS's utun: a socket of the system family, connected to the utun control,
// is an interface utunN for as long as it is open. The system names it: the
// name asked for is had when it is utunN and free, and any other name gets
// the lowest utun that is free (Name says which). The interface is
// point-to-point (netcfg.SetupTun routes its subnet to it). Packets carry a
// 4-byte address family in network byte order, as FreeBSD's do. Closing the
// socket takes the interface away, whatever ended the process.

const (
	utunControl     = "com.apple.net.utun_control"
	sysprotoControl = 2 // SYSPROTO_CONTROL
	utunOptIfname   = 2 // UTUN_OPT_IFNAME
	headLen         = 4
)

// Device is an open TUN interface. Read/Write carry one IP packet each; the
// address family header is added and taken off here.
type Device struct {
	f      *os.File
	name   string
	closed sync.Once
	rbuf   sync.Pool
	wbuf   sync.Pool
}

// Open creates a utun interface. Requires root. The caller assigns an address
// and brings it up (netcfg.SetupTun).
func Open(name string) (*Device, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("tun: utun control socket: %w", err)
	}
	fail := func(format string, args ...any) (*Device, error) {
		unix.Close(fd)
		return nil, fmt.Errorf(format, args...)
	}
	info := &unix.CtlInfo{}
	copy(info.Name[:], utunControl)
	if err := unix.IoctlCtlInfo(fd, info); err != nil {
		return fail("tun: the utun control: %w", err)
	}
	unit := utunUnit(name)
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit}); err != nil {
		if unit != 0 {
			return fail("tun: %s: %w", name, err)
		}
		return fail("tun: a utun interface: %w", err)
	}
	got, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		return fail("tun: the interface's name: %w", err)
	}
	// Non-blocking, so that the file joins the runtime poller (kqueue): read
	// deadlines work and Close interrupts a blocked Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		return fail("tun: set nonblock: %w", err)
	}
	d := &Device{f: os.NewFile(uintptr(fd), got), name: got}
	d.rbuf.New = func() any { b := make([]byte, headLen+65536); return &b }
	d.wbuf.New = func() any { b := make([]byte, headLen+65536); return &b }
	return d, nil
}

// Name is the interface's name.
func (d *Device) Name() string { return d.name }

// Read reads one IP packet into p.
func (d *Device) Read(p []byte) (int, error) {
	bp := d.rbuf.Get().(*[]byte)
	defer d.rbuf.Put(bp)
	b := (*bp)[:headLen+min(len(p), len(*bp)-headLen)]
	for {
		n, err := d.f.Read(b)
		if err != nil {
			return 0, err
		}
		if n > headLen {
			return copy(p, b[headLen:n]), nil
		}
	}
}

var errNotIP = errors.New("tun: not an IPv4 or IPv6 packet")

// Write writes one IP packet.
func (d *Device) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, errNotIP
	}
	var af byte
	switch p[0] >> 4 {
	case 4:
		af = unix.AF_INET
	case 6:
		af = unix.AF_INET6
	default:
		return 0, errNotIP
	}
	bp := d.wbuf.Get().(*[]byte)
	defer d.wbuf.Put(bp)
	if len(p)+headLen > len(*bp) {
		return 0, fmt.Errorf("tun: packet of %d bytes", len(p))
	}
	b := (*bp)[:headLen+len(p)]
	b[0], b[1], b[2], b[3] = 0, 0, 0, af
	copy(b[headLen:], p)
	if _, err := d.f.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// SetReadDeadline bounds a blocked Read so callers can re-check their context.
func (d *Device) SetReadDeadline(t time.Time) error { return d.f.SetReadDeadline(t) }

// Close closes the socket, and the interface goes with it.
func (d *Device) Close() error {
	var err error
	d.closed.Do(func() { err = d.f.Close() })
	return err
}
