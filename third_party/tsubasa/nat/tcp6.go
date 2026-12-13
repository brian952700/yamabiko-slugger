// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

import "encoding/binary"

// Reset6 builds the TCP reset that a host with nothing listening would send back
// for the IPv6 TCP segment pkt (RFC 9293 section 3.10.7.1), as if from the address
// the segment was going to. A connection attempt that meets one is refused at
// once on every stack. An ICMPv6 "unreachable" is not enough for that: Linux
// fails the connect on it, Windows goes on retrying until its own timeout.
//
// It returns nil when pkt is not a TCP segment directly inside a well-formed IPv6
// packet between unicast addresses, or is itself a reset.
func Reset6(pkt []byte) []byte {
	const hdr, tcpHdr = 40, 20
	if len(pkt) < hdr+tcpHdr || pkt[0]>>4 != 6 || hdr+int(be16(pkt[4:6])) != len(pkt) || pkt[6] != 6 {
		return nil
	}
	src, dst := pkt[8:24], pkt[24:40]
	if dst[0] == 0xff || src[0] == 0xff || allZero(src) {
		return nil
	}
	seg := pkt[hdr:]
	off := int(seg[12]>>4) * 4
	const fin, syn, rst, ack = 0x01, 0x02, 0x04, 0x10
	flags := seg[13]
	if off < tcpHdr || off > len(seg) || flags&rst != 0 {
		return nil
	}

	out := make([]byte, hdr+tcpHdr)
	out[0] = 0x60
	putBE16(out[4:6], tcpHdr)
	out[6], out[7] = 6, 64 // next header TCP, hop limit
	copy(out[8:24], dst)
	copy(out[24:40], src)
	t := out[hdr:]
	copy(t[0:2], seg[2:4]) // from the port the segment was going to
	copy(t[2:4], seg[0:2])
	if flags&ack != 0 {
		// The segment acknowledges something: the reset takes its sequence number
		// from that, so the sender accepts it.
		copy(t[4:8], seg[8:12])
		t[13] = rst
	} else {
		// Otherwise it acknowledges everything the segment occupied.
		n := uint32(len(seg) - off)
		if flags&syn != 0 {
			n++
		}
		if flags&fin != 0 {
			n++
		}
		binary.BigEndian.PutUint32(t[8:12], binary.BigEndian.Uint32(seg[4:8])+n)
		t[13] = rst | ack
	}
	t[12] = tcpHdr / 4 << 4
	// Checksum over the pseudo-header (addresses, upper-layer length, next
	// header) and the segment.
	sum := sum16(out[8:40], 0) + tcpHdr + 6
	putBE16(t[16:18], fold(sum16(t, sum)))
	return out
}
