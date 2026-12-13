// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

// maxUnreachable6 is the largest ICMPv6 error to build: the IPv6 minimum MTU, so
// it is delivered whatever the interface (RFC 4443 section 2.4(c)).
const maxUnreachable6 = 1280

// Unreachable6 builds an ICMPv6 "destination unreachable" for the IPv6 packet pkt,
// from the address it was going to, so the application that sent pkt fails at
// once instead of waiting out a timeout. For a UDP datagram the code is "port
// unreachable", what a host with nothing on that port answers: a connected UDP
// socket is told of that one (a refused connection), while "no route" is an
// error stacks keep to themselves. Anything else gets "no route". (TCP is better
// answered with Reset6.) It returns nil when no error may be
// sent for pkt (RFC 4443 section 2.4(e)): it is not a well-formed IPv6 packet, it
// is itself an ICMPv6 error, or it was not sent between unicast addresses.
func Unreachable6(pkt []byte) []byte {
	const hdr, icmpHdr = 40, 8
	if len(pkt) < hdr || pkt[0]>>4 != 6 || hdr+int(be16(pkt[4:6])) != len(pkt) {
		return nil
	}
	src, dst := pkt[8:24], pkt[24:40]
	if dst[0] == 0xff || src[0] == 0xff || allZero(src) {
		return nil // multicast either way, or the unspecified source
	}
	if pkt[6] == 58 && len(pkt) > hdr && pkt[hdr] < 128 {
		return nil // an ICMPv6 error: never answer one with another
	}
	quote := pkt
	if len(quote) > maxUnreachable6-hdr-icmpHdr {
		quote = quote[:maxUnreachable6-hdr-icmpHdr]
	}
	out := make([]byte, hdr+icmpHdr+len(quote))
	out[0] = 0x60
	putBE16(out[4:6], uint16(icmpHdr+len(quote)))
	out[6], out[7] = 58, 64 // next header ICMPv6, hop limit
	copy(out[8:24], dst)    // from the address the packet was going to
	copy(out[24:40], src)   // back to its sender
	out[hdr] = 1            // type: destination unreachable; code 0: no route
	if pkt[6] == 17 {
		out[hdr+1] = 4 // port unreachable
	}
	copy(out[hdr+icmpHdr:], quote)
	// Checksum over the pseudo-header (addresses, upper-layer length, next header)
	// and the message.
	sum := sum16(out[8:40], 0)
	sum += uint32(icmpHdr + len(quote))
	sum += 58
	putBE16(out[hdr+2:hdr+4], fold(sum16(out[hdr:], sum)))
	return out
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
