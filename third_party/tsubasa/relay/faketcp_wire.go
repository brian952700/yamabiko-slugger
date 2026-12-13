// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
)

// This file plugs the fake-TCP wire (internal/faketcp) into the relay's UDP-style
// datagram path: a client dials it as a wireConn, a server adapts its per-peer
// listener to the packetWire the Server reads/writes. The transport is selected by
// Config.Transport == "faketcp"; everything above (FEC, window shaping, the
// resequencer) is unchanged — fake-TCP only changes how a datagram reaches the wire.

// fakeTCPWireOverhead is how many more bytes fake-TCP's IP+TCP framing (40) costs
// over IP+UDP (28). The client trims MaxWire by this so a fake-TCP datagram stays
// within the same path MTU a UDP datagram would.
const fakeTCPWireOverhead = 12

func (c Config) linkConfig() Config {
	if c.Transport == "faketcp" {
		c.MaxWire -= fakeTCPWireOverhead
	}
	return c
}

// calibratedMaxWire adjusts a calibration result (measured on calFakeTCP's wire)
// for the wire the fresh session actually uses, so the datagram stays within the
// path MTU after a transport switch. Without this, a UDP-measured calMaxW replayed
// onto a fake-TCP session is 12 B too large (fragments on a tight MTU), and a
// fake-TCP-measured one replayed onto UDP needlessly wastes 12 B.
func calibratedMaxWire(calMaxW int, calFakeTCP, curFakeTCP bool) int {
	w := calMaxW
	if calFakeTCP {
		w += fakeTCPWireOverhead // undo the trim baked into the fake-TCP measurement
	}
	if curFakeTCP {
		w -= fakeTCPWireOverhead // re-apply it for this session's fake-TCP wire
	}
	return w
}

func randU32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("faketcp: random bytes: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}

// ephemeralPort picks a high source port for the client's fake-TCP flow.
func ephemeralPort() uint16 { return 0x8000 | uint16(randU32()&0x7fff) }

func toAddrPort(a *net.UDPAddr) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))
}

func toUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: ap.Addr().AsSlice(), Port: int(ap.Port())}
}

// dialFakeTCP brings up a client fake-TCP wire to server: it works out our local
// source IP (the route to the server) and a random source port + ISN.
func dialFakeTCP(server *net.UDPAddr, timeout time.Duration) (wireConn, error) {
	probe, err := net.Dial("udp", server.String()) // no packet sent; just resolves the source IP
	if err != nil {
		return nil, fmt.Errorf("faketcp: route to %v: %w", server, err)
	}
	local := probe.LocalAddr().(*net.UDPAddr)
	_ = probe.Close()
	lip, ok := netip.AddrFromSlice(local.IP)
	if !ok {
		return nil, fmt.Errorf("faketcp: bad local ip %v", local.IP)
	}
	return faketcp.Dial(lip.Unmap(), ephemeralPort(), toAddrPort(server), randU32(), timeout)
}

// faketcpServerConn adapts a faketcp.WirePacketConn (netip.AddrPort-addressed) to
// the packetWire the Server uses (*net.UDPAddr-addressed).
type faketcpServerConn struct {
	l    faketcp.WirePacketConn
	port int
}

func (f *faketcpServerConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, ap, err := f.l.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	return n, toUDPAddr(ap), nil
}

func (f *faketcpServerConn) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	return f.l.WriteTo(b, toAddrPort(a))
}

func (f *faketcpServerConn) SetReadDeadline(t time.Time) error { return f.l.SetReadDeadline(t) }
func (f *faketcpServerConn) LocalAddr() net.Addr               { return &net.UDPAddr{Port: f.port} }
func (f *faketcpServerConn) Close() error                      { return f.l.Close() }

// ListenFakeTCP opens a fake-TCP server wire on addr (host:port), ready to pass to
// NewTunServer / NewMultiTunServer in place of a UDP socket.
func ListenFakeTCP(addr string) (packetWire, error) {
	ap, err := parseFakeTCPListenAddr(addr)
	if err != nil {
		return nil, err
	}
	l, err := faketcp.Listen(ap.Port(), randU32())
	if err != nil {
		return nil, err
	}
	return &faketcpServerConn{l: l, port: int(ap.Port())}, nil
}

func parseFakeTCPListenAddr(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(normalizeListen(addr))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: %w", addr, err)
	}
	if !ap.Addr().Is4() {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: IPv4 only", addr)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: port 0 is not supported", addr)
	}
	return ap, nil
}

// RunDualUDPFakeTCPServer serves VPN clients over BOTH a UDP socket and a fake-TCP
// listener at once, sharing one TUN through a single demultiplexing hub — so a
// transport=auto client can start on UDP and switch to fake-TCP (when UDP gets
// scrubbed) to the *same* exit. Each client needs a distinct inner address; when a
// client re-handshakes onto fake-TCP, the hub re-homes its inner address onto the
// new session, so replies follow it. Returns when ctx is cancelled.
func RunDualUDPFakeTCPServer(ctx context.Context, udp, ftcp packetWire, dev tunDevice, cfg Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go hub.run(runCtx)
	udpCfg := cfg
	udpCfg.Transport = "udp"
	ftCfg := cfg
	ftCfg.Transport = "faketcp"
	udpSrv := newMultiTunServerHub(udp, hub, udpCfg)
	ftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)
	return runServerPair(runCtx, "UDP", udpSrv.Run, "fake-TCP", ftSrv.Run)
}

// ListenWire opens the server wire for the given transport: a UDP socket
// ("" / "udp") or a fake-TCP listener ("faketcp"). Both satisfy the Server's
// socket. reusePort asks for SO_REUSEPORT on the UDP socket so Config.Workers > 1
// can open sibling receive sockets (Linux); it is ignored for fake-TCP. (The dual UDP+TCP server needs a concrete *net.UDPConn — use ListenUDP
// directly for that.)
func ListenWire(addr, transport string, reusePort bool) (packetWire, error) {
	if transport == "faketcp" {
		return ListenFakeTCP(addr)
	}
	return ListenUDP(addr, reusePort)
}

// normalizeListen turns a ":port" or "host:port" listen string into a parseable
// AddrPort (":443" -> "0.0.0.0:443").
func normalizeListen(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "0.0.0.0" + addr
	}
	return addr
}
