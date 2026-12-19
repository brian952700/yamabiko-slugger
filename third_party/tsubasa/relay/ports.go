// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// PortSet is a server's sockets when it listens on several ports as one.
//
// A flow through the network is the pair of its addresses and the pair of its
// ports, and routers that spread load choose its way by all four. A client
// with several sockets to a server's one port has as many flows, differing in
// one port. With several ports at the server a client's flow can differ in
// the other too, and (measured on a real path) it is the pair that decides:
// no local port and no far port was good with every partner.
//
// Any port takes handshakes and the packets of any session: a session is
// found by what its packets say, not by where they arrive. What the set adds
// is where an answer leaves from, which has to be the port the flow came to.
// So it remembers, for each client address and port, which of its sockets
// that flow reaches. A flow is taken at its word once a datagram of it has
// authenticated (confirm); before that, only for as long as no authenticated
// one says otherwise, which is what a handshake's answer needs and all that a
// forged source address can move.
type PortSet struct {
	socks []*net.UDPConn

	mu  sync.RWMutex
	via map[netip.AddrPort]portVia
}

type portVia struct {
	sock uint8
	sure bool  // an authenticated datagram came this way
	at   int64 // when last seen, Unix seconds, to within viaFresh
}

const (
	viaFresh = 30               // seconds between the updates of an entry's time
	viaLife  = 10 * time.Minute // an entry not seen for this long is dropped
)

// ListenPorts listens as ListenUDP does, on one port or on a range of them
// given as HOST:FIRST-LAST. A range is one wire to a server: see PortSet.
func ListenPorts(addr string, reusePort bool) (packetWire, error) {
	host, a, b, ranged, err := listenRange(addr)
	if err != nil {
		return nil, err
	}
	if !ranged {
		return ListenUDP(addr, reusePort)
	}
	set := &PortSet{via: make(map[netip.AddrPort]portVia)}
	for p := a; p <= b; p++ {
		c, err := ListenUDP(net.JoinHostPort(host, strconv.Itoa(p)), false)
		if err != nil {
			set.Close()
			return nil, err
		}
		set.socks = append(set.socks, c)
	}
	return set, nil
}

// listenRange reads a listen address of one port, or of a range of them as
// HOST:FIRST-LAST; ranged says which.
func listenRange(addr string) (host string, first, last int, ranged bool, err error) {
	host, ports, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, 0, false, err
	}
	a, b, ranged := strings.Cut(ports, "-")
	if !ranged {
		return host, 0, 0, false, nil
	}
	first, err1 := strconv.Atoi(a)
	last, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {
		return "", 0, 0, false, fmt.Errorf("relay: listen %q: a range of ports is FIRST-LAST, each from 1 to 65535", addr)
	}
	if last-first+1 > frame.MaxPorts {
		return "", 0, 0, false, fmt.Errorf("relay: listen %q: %d ports, and a client is told of %d at most", addr, last-first+1, frame.MaxPorts)
	}
	return host, first, last, true, nil
}

// listeners is the set's sockets, each as a wire that reads its own socket
// and writes through the set.
func (p *PortSet) listeners() []packetWire {
	out := make([]packetWire, len(p.socks))
	for i := range p.socks {
		out[i] = &portSock{set: p, i: i}
	}
	return out
}

// ports is the ports the set listens on.
func (p *PortSet) ports() []uint16 {
	out := make([]uint16, len(p.socks))
	for i, c := range p.socks {
		out[i] = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	return out
}

func flowKey(addr *net.UDPAddr) netip.AddrPort {
	ap := addr.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// note records which socket a flow came to. sure says a datagram of it has
// authenticated; one that has not moves nothing that one has.
func (p *PortSet) note(addr *net.UDPAddr, sock int, sure bool) {
	flow, now := flowKey(addr), time.Now().Unix()
	p.mu.RLock()
	v, ok := p.via[flow]
	p.mu.RUnlock()
	if ok && int(v.sock) == sock && (v.sure || !sure) && now-v.at < viaFresh {
		return // as it was
	}
	if ok && v.sure && !sure && int(v.sock) != sock {
		return // not on the word of a datagram that has proved nothing
	}
	p.mu.Lock()
	p.via[flow] = portVia{sock: uint8(sock), sure: sure || (ok && v.sure && int(v.sock) == sock), at: now}
	p.mu.Unlock()
}

// sockFor is the socket that reaches a flow: the one it came to, or the first.
func (p *PortSet) sockFor(addr *net.UDPAddr) int {
	p.mu.RLock()
	v, ok := p.via[flowKey(addr)]
	p.mu.RUnlock()
	if !ok {
		return 0
	}
	return int(v.sock)
}

// prune drops the flows not seen for viaLife.
func (p *PortSet) prune(now time.Time) {
	cut := now.Add(-viaLife).Unix()
	p.mu.Lock()
	for k, v := range p.via {
		if v.at < cut {
			delete(p.via, k)
		}
	}
	p.mu.Unlock()
}

// ReadFromUDP reads the first socket: a server reads each through listeners.
func (p *PortSet) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	return p.socks[0].ReadFromUDP(b)
}

// WriteToUDP sends from the socket the flow at addr came to.
func (p *PortSet) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return p.socks[p.sockFor(addr)].WriteToUDP(b, addr)
}

func (p *PortSet) SetReadDeadline(t time.Time) error {
	var err error
	for _, c := range p.socks {
		if e := c.SetReadDeadline(t); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (p *PortSet) LocalAddr() net.Addr { return p.socks[0].LocalAddr() }

func (p *PortSet) Close() error {
	var err error
	for _, c := range p.socks {
		if e := c.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// portSock is one socket of a set, as the wire a receive loop reads.
type portSock struct {
	set *PortSet
	i   int
}

func (s *portSock) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := s.set.socks[s.i].ReadFromUDP(b)
	if err == nil {
		s.set.note(addr, s.i, false)
	}
	return n, addr, err
}

func (s *portSock) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return s.set.WriteToUDP(b, addr)
}
func (s *portSock) SetReadDeadline(t time.Time) error { return s.set.socks[s.i].SetReadDeadline(t) }
func (s *portSock) LocalAddr() net.Addr               { return s.set.socks[s.i].LocalAddr() }
func (s *portSock) Close() error                      { return nil } // the set's to close

// confirm takes a flow at its word: a datagram of it, read from this socket,
// has authenticated.
func (s *portSock) confirm(addr *net.UDPAddr) { s.set.note(addr, s.i, true) }
