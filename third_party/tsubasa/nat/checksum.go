// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

// Internet checksum helpers (RFC 1071). After a NAT rewrite we recompute the
// affected checksums from scratch — simpler and less error-prone than
// incremental updates, and correctness is what the unit tests pin down.

// sum16 accumulates the 16-bit one's-complement sum of b into init.
func sum16(b []byte, init uint32) uint32 {
	s := init
	i := 0
	for ; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) { // odd trailing byte, padded with a zero low byte
		s += uint32(b[i]) << 8
	}
	return s
}

// fold reduces a 32-bit accumulator to the 16-bit one's-complement checksum.
func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

// fixIPv4Checksum recomputes the IPv4 header checksum over the first ihl bytes.
func fixIPv4Checksum(pkt []byte, ihl int) {
	pkt[10], pkt[11] = 0, 0
	putBE16(pkt[10:], fold(sum16(pkt[:ihl], 0)))
}

// fixL4Checksum recomputes the TCP or UDP checksum, including the IPv4
// pseudo-header. proto is 6 (TCP) or 17 (UDP). For UDP a computed zero is sent
// as 0xffff, since 0 means "no checksum".
func fixL4Checksum(pkt []byte, ihl int, proto uint8) {
	l4 := pkt[ihl:]
	var cksumOff int
	switch proto {
	case 6:
		cksumOff = 16 // TCP checksum field
	case 17:
		cksumOff = 6 // UDP checksum field
	default:
		return
	}
	if len(l4) < cksumOff+2 {
		return
	}
	l4[cksumOff], l4[cksumOff+1] = 0, 0

	// Pseudo-header: src(4) + dst(4) + zero + proto + L4 length.
	pseudo := sum16(pkt[12:20], 0)
	pseudo += uint32(proto)
	pseudo += uint32(len(l4))

	c := fold(sum16(l4, pseudo))
	if proto == 17 && c == 0 {
		c = 0xffff
	}
	putBE16(l4[cksumOff:], c)
}

// verifyIPv4Checksum reports whether the IPv4 header checksum is valid (the
// one's-complement sum over the header folds to zero). Used by tests.
func verifyIPv4Checksum(pkt []byte, ihl int) bool {
	return fold(sum16(pkt[:ihl], 0)) == 0
}

// verifyL4Checksum reports whether the TCP/UDP checksum (with pseudo-header) is
// valid. Used by tests. A UDP checksum field of zero means "not present".
func verifyL4Checksum(pkt []byte, ihl int, proto uint8) bool {
	l4 := pkt[ihl:]
	if proto == 17 && be16(l4[6:]) == 0 {
		return true
	}
	pseudo := sum16(pkt[12:20], 0)
	pseudo += uint32(proto)
	pseudo += uint32(len(l4))
	return fold(sum16(l4, pseudo)) == 0
}
