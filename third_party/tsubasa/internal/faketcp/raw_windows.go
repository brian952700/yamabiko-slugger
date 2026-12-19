// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package faketcp

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows the raw socket is WinDivert's (https://reqrypt.org/windivert.html):
// its driver takes our flow's inbound segments before the system's TCP sees
// them, so the system sends no RST, and puts ours on the outbound path whole.
// WinDivert.dll and WinDivert64.sys go beside the executable; the DLL installs
// the driver on first use, which takes an administrator.

// divertPath is WinDivert.dll beside the executable, by full path only, as
// wintun.dll is (tun): this process runs elevated.
var divertPath = func() string {
	exe, err := os.Executable()
	if err != nil {
		return "" // openRawSock reports it
	}
	return filepath.Join(filepath.Dir(exe), "WinDivert.dll")
}()

var (
	divert       = windows.NewLazyDLL(divertPath)
	procOpen     = divert.NewProc("WinDivertOpen")
	procRecv     = divert.NewProc("WinDivertRecv")
	procSend     = divert.NewProc("WinDivertSend")
	procShutdown = divert.NewProc("WinDivertShutdown")
	procClose    = divert.NewProc("WinDivertClose")
)

// divertAddress is WINDIVERT_ADDRESS (windivert.h): a timestamp, a word of bit
// fields, a reserved word, and 64 bytes of what the layer says of the packet.
type divertAddress struct {
	timestamp int64
	bits      uint32
	_         uint32
	_         [64]byte
}

const (
	divertLayerNetwork = 0
	// The bit fields, from the least significant: Layer:8, Event:8, Sniffed,
	// Outbound, Loopback, Impostor, IPv6, IPChecksum, TCPChecksum.
	divertOutbound    = 1 << 17
	divertIPChecksum  = 1 << 21 // the IPv4 checksum is right
	divertTCPChecksum = 1 << 22 // the TCP checksum is right
	divertShutdownAll = 3       // WINDIVERT_SHUTDOWN_BOTH
)

// rawSock is a WinDivert handle that diverts our flow's inbound segments to
// us, and sends ours.
type rawSock struct {
	h       uintptr
	ports   portRange
	recvCh  chan recvItem
	closed  chan struct{}
	closeMu sync.RWMutex // send holds RLock; the read loop holds Lock to close the handle
	once    sync.Once
	onPkt   func(src netip.AddrPort, dstIP [4]byte, raw []byte)
}

// openRawSock diverts inbound IPv4 TCP to port, and from peer only when there
// is one: the system's own connections keep everything else.
func openRawSock(port uint16, peer netip.AddrPort, onPkt func(netip.AddrPort, [4]byte, []byte)) (*rawSock, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		return nil, fmt.Errorf("faketcp: WinDivert has no driver for Windows on %s", runtime.GOARCH)
	}
	if divertPath == "" {
		return nil, errors.New("faketcp: cannot tell where this executable is, so not where WinDivert.dll should be")
	}
	if err := divert.Load(); err != nil {
		return nil, fmt.Errorf("faketcp: fake TCP on Windows needs WinDivert.dll and WinDivert64.sys beside the executable: %w", err)
	}
	filter := fmt.Sprintf("inbound and ip and tcp.DstPort == %d", port)
	if peer.IsValid() {
		filter += fmt.Sprintf(" and ip.SrcAddr == %s and tcp.SrcPort == %d", peer.Addr(), peer.Port())
	}
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	h, _, err := procOpen.Call(uintptr(unsafe.Pointer(f)), divertLayerNetwork, 0, 0)
	if windows.Handle(h) == windows.InvalidHandle {
		switch err {
		case windows.ERROR_ACCESS_DENIED:
			return nil, errors.New("faketcp: fake TCP on Windows needs an administrator (WinDivert's driver)")
		case windows.ERROR_FILE_NOT_FOUND:
			return nil, errors.New("faketcp: WinDivert64.sys is not beside WinDivert.dll")
		}
		return nil, fmt.Errorf("faketcp: WinDivertOpen: %w", err)
	}
	return &rawSock{h: h, ports: onePort(port), recvCh: make(chan recvItem, 256), closed: make(chan struct{}), onPkt: onPkt}, nil
}

// readLoop hands each diverted segment to take. It owns the handle: however
// it ends, it ends the wire and closes the handle once no send can be using it.
func (s *rawSock) readLoop() {
	defer func() {
		s.close()
		s.closeMu.Lock()
		_, _, _ = procClose.Call(s.h)
		s.closeMu.Unlock()
	}()
	buf := make([]byte, recvBufLen)
	var addr divertAddress
	for {
		var n uint32
		ok, _, err := procRecv.Call(s.h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&addr)))
		select {
		case <-s.closed:
			return
		default:
		}
		if ok == 0 {
			if err == windows.ERROR_INSUFFICIENT_BUFFER {
				continue // longer than any segment of ours: not of the flow
			}
			return // fatal
		}
		s.take(buf[:n])
	}
}

// send puts a whole IPv4+TCP packet on the outbound path; the system routes it
// by its destination.
func (s *rawSock) send(pkt []byte, _ [4]byte) error {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	select {
	case <-s.closed:
		return errClosed
	default:
	}
	addr := divertAddress{bits: divertOutbound | divertIPChecksum | divertTCPChecksum}
	if ok, _, err := procSend.Call(s.h, uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), 0, uintptr(unsafe.Pointer(&addr))); ok == 0 {
		return fmt.Errorf("faketcp: WinDivertSend: %w", err)
	}
	return nil
}

// close ends the wire and wakes the read loop, which closes the handle: shut
// down, a handle fails the receive it is blocked in.
func (s *rawSock) close() {
	s.once.Do(func() {
		close(s.closed)
		_, _, _ = procShutdown.Call(s.h, divertShutdownAll)
	})
}

// ListenPorts is unsupported on Windows: serving fake TCP is left to Linux.
func ListenPorts(first, last uint16, baseISN uint32) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
