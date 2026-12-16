// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

import (
	"net/netip"
	"sync"
	"time"
)

const maxDNSMappings = 1 << 16

// DNSSteer implements the "smart" app bucket's DNS behaviour. A smart flow
// rides the tunnel like a proxied flow, but its DNS queries are redirected to a
// chosen resolver beyond the tunnel: since the query leaves from the server's
// end AND is addressed to a resolver there, the app gets the answers a client
// at the server's end would (e.g. a game resolves to the servers nearest the
// exit) instead of the locally tuned result its configured resolver would
// return.
//
// Query rewrites an outbound DNS packet's destination to the resolver and
// remembers the address the app originally used; Reply restores that address on
// the way back so the app sees an answer from the resolver it addressed. It is
// a small destination-NAT, reusing this package's checksum machinery.
type DNSSteer struct {
	mu       sync.Mutex
	resolver netip.Addr
	orig     map[dnsKey]dnsVal
	nextID   uint16
	now      func() time.Time
}

type dnsKey struct {
	proto uint8
	app   netip.AddrPort // the app's own endpoint (src on query, dst on reply)
	id    uint16         // rewritten DNS transaction ID for UDP; zero for TCP
}

type dnsVal struct {
	resolver netip.Addr // the resolver the app originally addressed
	origID   uint16     // original UDP DNS transaction ID
	lastSeen time.Time
}

// NewDNSSteer redirects smart-bucket DNS to resolver (e.g. 1.1.1.1, 8.8.8.8).
func NewDNSSteer(resolver netip.Addr) *DNSSteer {
	return &DNSSteer{resolver: resolver, orig: make(map[dnsKey]dnsVal), now: time.Now}
}

// Query rewrites an app→resolver DNS packet (UDP/TCP dst port 53) so it targets
// the configured overseas resolver. It returns false (untouched) for non-DNS
// packets, or if the packet is already addressed to that resolver.
func (s *DNSSteer) Query(pkt []byte) bool {
	ihl, proto, ok := ipv4Header(pkt)
	if !ok || !s.resolver.Is4() || be16(pkt[ihl+2:]) != 53 {
		return false
	}
	origDst := addr4(pkt[16:20])
	if origDst == s.resolver {
		return false
	}
	app := netip.AddrPortFrom(addr4(pkt[12:16]), be16(pkt[ihl:]))
	key := dnsKey{proto: proto, app: app}
	origID := uint16(0)
	if proto == 17 {
		if len(pkt) < ihl+10 { // UDP header plus the DNS transaction ID
			return false
		}
		origID = be16(pkt[ihl+8:])
		key.id = origID
	}

	s.mu.Lock()
	_, keyExists := s.orig[key]
	willInsert := proto == 17 || !keyExists
	if willInsert && len(s.orig) >= maxDNSMappings {
		// Keep hostile or broken clients that never receive replies from growing
		// this process without bound. At this extreme limit, sacrificing one old
		// in-flight lookup is safer than an unbounded control-plane allocation.
		for old := range s.orig {
			delete(s.orig, old)
			break
		}
	}
	if proto == 17 {
		// Applications may reuse one UDP socket for concurrent queries to
		// different resolvers, even with the same transaction ID. Give each
		// in-flight query a unique on-wire ID so replies restore the right
		// source resolver instead of whichever query happened to run last.
		if _, occupied := s.orig[key]; occupied {
			found := false
			for range 1 << 16 {
				s.nextID++
				candidate := dnsKey{proto: proto, app: app, id: s.nextID}
				if _, used := s.orig[candidate]; !used {
					key = candidate
					found = true
					break
				}
			}
			if !found {
				s.mu.Unlock()
				return false
			}
		}
	}
	s.orig[key] = dnsVal{resolver: origDst, origID: origID, lastSeen: s.now()}
	s.mu.Unlock()

	r := s.resolver.As4()
	copy(pkt[16:20], r[:])
	if proto == 17 && key.id != origID {
		putBE16(pkt[ihl+8:], key.id)
	}
	fixIPv4Checksum(pkt, ihl)
	fixL4Checksum(pkt, ihl, proto)
	return true
}

// Reply restores the source of a DNS answer (from the overseas resolver, src
// port 53) back to the resolver address the app originally used, so the answer
// looks like it came from where the app sent the query. Returns false if it is
// not a steered reply.
func (s *DNSSteer) Reply(pkt []byte) bool {
	ihl, proto, ok := ipv4Header(pkt)
	if !ok || be16(pkt[ihl:]) != 53 || addr4(pkt[12:16]) != s.resolver {
		return false
	}
	app := netip.AddrPortFrom(addr4(pkt[16:20]), be16(pkt[ihl+2:]))
	key := dnsKey{proto: proto, app: app}
	if proto == 17 {
		if len(pkt) < ihl+10 {
			return false
		}
		key.id = be16(pkt[ihl+8:])
	}

	s.mu.Lock()
	v, ok := s.orig[key]
	if ok {
		if proto == 17 {
			delete(s.orig, key) // one UDP response completes the transaction
		} else {
			v.lastSeen = s.now()
			s.orig[key] = v
		}
	}
	s.mu.Unlock()
	if !ok {
		return false
	}

	o := v.resolver.As4()
	copy(pkt[12:16], o[:])
	if proto == 17 && key.id != v.origID {
		putBE16(pkt[ihl+8:], v.origID)
	}
	fixIPv4Checksum(pkt, ihl)
	fixL4Checksum(pkt, ihl, proto)
	return true
}

// Cleanup drops DNS mappings idle longer than maxIdle (queries are short-lived;
// a small window suffices). Returns how many were removed.
func (s *DNSSteer) Cleanup(maxIdle time.Duration) int {
	cutoff := s.now().Add(-maxIdle)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.orig {
		if v.lastSeen.Before(cutoff) {
			delete(s.orig, k)
			n++
		}
	}
	return n
}
