// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"slices"
)

// A session made on one of a server's ports carries on over the others
// (explore.go), but a port can stop answering while the others go on: a
// censor that judged a flow blocks the client's traffic to that port for
// minutes, or closes the port for good. So the client keeps each server's
// ports and sends a handshake to the port last found answering: at first the
// one it was given; once the flows to the session's own port have died, the
// port of a flow that carries the traffic; once a handshake goes unanswered,
// the server's next port.
type dialPlan struct {
	ports []uint16 // as the server gave them
	port  uint16   // where the next handshake goes; 0 for the address the client was given
}

// dialAddr is where a handshake with server goes.
func (c *Client) dialAddr(server *net.UDPAddr) *net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.dial[server.String()]; p != nil && p.port != 0 && int(p.port) != server.Port {
		return &net.UDPAddr{IP: server.IP, Port: int(p.port), Zone: server.Zone}
	}
	return server
}

// learnPorts takes the ports server said it has.
func (c *Client) learnPorts(server *net.UDPAddr, ports []uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ports) < 2 {
		delete(c.dial, server.String())
		return
	}
	if c.dial == nil {
		c.dial = make(map[string]*dialPlan)
	}
	p := c.dial[server.String()]
	if p == nil {
		p = &dialPlan{}
		c.dial[server.String()] = p
	}
	p.ports = slices.Clone(ports)
}

// dialFailed moves the next handshake with server on from tried, which did not
// answer, to the server's next port; it says which, 0 for none.
func (c *Client) dialFailed(server, tried *net.UDPAddr) uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.dial[server.String()]
	if p == nil || len(p.ports) < 2 {
		return 0
	}
	i := slices.Index(p.ports, uint16(tried.Port))
	p.port = p.ports[(i+1)%len(p.ports)]
	return p.port
}

// dialOn sends the next handshake with server to port, found answering.
func (c *Client) dialOn(server *net.UDPAddr, port uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.dial[server.String()]; p != nil && slices.Contains(p.ports, port) {
		p.port = port
	}
}
