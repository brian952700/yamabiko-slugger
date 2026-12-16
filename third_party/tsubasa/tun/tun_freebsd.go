// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd

package tun

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FreeBSD's tun(4): opening /dev/tun clones the lowest unused tunN. It comes
// up point-to-point, which wants a peer address; the device is switched to
// broadcast mode, so that an address with a prefix length gives the subnet a
// route, as on Linux. Packets carry a 4-byte address family in network byte
// order (TUNSIFHEAD), without which only IPv4 could be written. Closing the
// device leaves the interface behind, so Close destroys it; and a run that
// ended without closing leaves one that the next Open of the name destroys.

// ioctl requests from sys/net/if_tun.h (_IOW/_IOR('t', n, ...)).
const (
	tunSIFMODE = 0x8004745e // _IOW('t', 94, int)
	tunGIFNAME = 0x4020745d // _IOR('t', 93, struct ifreq)
	tunSIFHEAD = 0x80047460 // _IOW('t', 96, int)
	headLen    = 4
	ifNameSize = 16 // IFNAMSIZ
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

// Open creates a TUN interface, named name if that is not empty (by renaming
// the tunN the kernel made). Requires root. The caller assigns an address and
// brings it up (netcfg.SetupTun).
func Open(name string) (*Device, error) {
	if len(name) >= ifNameSize {
		return nil, fmt.Errorf("tun: interface name %q is longer than %d bytes", name, ifNameSize-1)
	}
	fd, err := unix.Open("/dev/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/tun: %w", err)
	}
	var ifr [32]byte // struct ifreq: name, then a union
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), tunGIFNAME, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: TUNGIFNAME: %w", errno)
	}
	kname := string(ifr[:bytes.IndexByte(ifr[:ifNameSize], 0)])
	fail := func(format string, args ...any) (*Device, error) {
		unix.Close(fd)
		_ = exec.Command("ifconfig", kname, "destroy").Run()
		return nil, fmt.Errorf(format, args...)
	}
	if err := unix.IoctlSetPointerInt(fd, tunSIFMODE, unix.IFF_BROADCAST|unix.IFF_MULTICAST); err != nil {
		return fail("tun: TUNSIFMODE: %w", err)
	}
	if err := unix.IoctlSetPointerInt(fd, tunSIFHEAD, 1); err != nil {
		return fail("tun: TUNSIFHEAD: %w", err)
	}
	got := kname
	if name != "" && name != kname {
		// The name may be held by what an earlier run left behind.
		if out, err := exec.Command("ifconfig", name).CombinedOutput(); err == nil {
			if err := leftoverTun(name, string(out)); err != nil {
				return fail("%w", err)
			}
			if out, err := exec.Command("ifconfig", name, "destroy").CombinedOutput(); err != nil {
				return fail("tun: destroy the %s an earlier run left: %v (%s)", name, err, strings.TrimSpace(string(out)))
			}
		}
		if out, err := exec.Command("ifconfig", kname, "name", name).CombinedOutput(); err != nil {
			return fail("tun: rename %s to %s: %v (%s)", kname, name, err, strings.TrimSpace(string(out)))
		}
		got = name
	}
	// Non-blocking, so that the file joins the runtime poller (kqueue): read
	// deadlines work and Close interrupts a blocked Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		_ = exec.Command("ifconfig", got, "destroy").Run()
		return nil, fmt.Errorf("tun: set nonblock: %w", err)
	}
	d := &Device{f: os.NewFile(uintptr(fd), "/dev/"+kname), name: got}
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

// Close closes the device and destroys the interface, which FreeBSD would
// otherwise keep.
func (d *Device) Close() error {
	var err error
	d.closed.Do(func() {
		err = d.f.Close()
		if out, e := exec.Command("ifconfig", d.name, "destroy").CombinedOutput(); e != nil && err == nil {
			err = fmt.Errorf("tun: destroy %s: %v (%s)", d.name, e, strings.TrimSpace(string(out)))
		}
	})
	return err
}
