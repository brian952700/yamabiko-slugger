// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Answers uncarried IPv6 packets from a TUN adapter so applications fail
/// immediately and fall back to IPv4 (RFC 9293 TCPv6 RST + RFC 4443 ICMPv6
/// Destination Unreachable Code 4/0 with a 64 pkt/s token bucket), matching
/// `third_party/tsubasa/tun/refuse6.go`.
public final class Refuser6: @unchecked Sendable {
    public static let burst: Double = 64.0
    public static let maxUnreachableLen = 1280

    private struct Bucket {
        var tokens: Double = Refuser6.burst
        var last: ContinuousClock.Instant?
    }

    private let lock = OSAllocatedUnfairLock(initialState: Bucket())

    public init() {}

    /// Returns what to write back to the TUN for `pkt`:
    /// - A TCPv6 RST (unthrottled) for TCP segments,
    /// - An ICMPv6 Destination Unreachable (Code 4 for UDP, Code 0 otherwise),
    ///   rate-limited to 64/s burst & refill,
    /// - Or `nil` when no reply is permitted or the token bucket is empty.
    public func refuse(_ pkt: Data, now: ContinuousClock.Instant = .now) -> Data? {
        if pkt.count >= 40, (pkt[pkt.startIndex] >> 4) == 6, pkt[pkt.startIndex + 6] == 6 {
            return Self.reset6(pkt)
        }
        return lock.withLock { st -> Data? in
            if let last = st.last {
                let d = now - last
                let (s, attos) = d.components
                let secs = Double(s) + Double(attos) * 1e-18
                if secs > 0 {
                    st.tokens = min(Self.burst, st.tokens + Self.burst * secs)
                }
            } else {
                st.tokens = Self.burst
            }
            st.last = now
            guard let reply = Self.unreachable6(pkt), st.tokens >= 1.0 else {
                return nil
            }
            st.tokens -= 1.0
            return reply
        }
    }

    /// Builds an RFC 9293 section 3.10.7.1 TCPv6 RST for an IPv6 TCP segment.
    /// Returns `nil` for non-IPv6, non-TCP, truncated, multicast/unspecified, or RST segments.
    public static func reset6(_ pkt: Data) -> Data? {
        let hdr = 40
        let tcpHdr = 20
        guard pkt.count >= hdr + tcpHdr else { return nil }
        let base = pkt.startIndex
        guard (pkt[base] >> 4) == 6 else { return nil }
        let payloadLen = Int((UInt16(pkt[base + 4]) << 8) | UInt16(pkt[base + 5]))
        guard hdr + payloadLen == pkt.count, pkt[base + 6] == 6 else { return nil }

        // Check unicast & non-zero source
        if pkt[base + 24] == 0xFF || pkt[base + 8] == 0xFF || isAllZero(pkt, start: base + 8, count: 16) {
            return nil
        }

        let segStart = base + hdr
        let segLen = pkt.count - hdr
        let dataOff = Int(pkt[segStart + 12] >> 4) * 4
        let fin: UInt8 = 0x01
        let syn: UInt8 = 0x02
        let rst: UInt8 = 0x04
        let ack: UInt8 = 0x10
        let flags = pkt[segStart + 13]
        if dataOff < tcpHdr || dataOff > segLen || (flags & rst) != 0 {
            return nil
        }

        var out = [UInt8](repeating: 0, count: hdr + tcpHdr)
        out[0] = 0x60
        out[4] = 0
        out[5] = UInt8(tcpHdr)
        out[6] = 6  // TCP
        out[7] = 64 // Hop limit
        for i in 0..<16 {
            out[8 + i] = pkt[base + 24 + i]  // src = orig dst
            out[24 + i] = pkt[base + 8 + i]  // dst = orig src
        }
        // Swap ports
        out[hdr + 0] = pkt[segStart + 2]
        out[hdr + 1] = pkt[segStart + 3]
        out[hdr + 2] = pkt[segStart + 0]
        out[hdr + 3] = pkt[segStart + 1]

        if (flags & ack) != 0 {
            // Copy seg.ack -> rst.seq
            out[hdr + 4] = pkt[segStart + 8]
            out[hdr + 5] = pkt[segStart + 9]
            out[hdr + 6] = pkt[segStart + 10]
            out[hdr + 7] = pkt[segStart + 11]
            out[hdr + 13] = rst
        } else {
            var n = UInt32(segLen - dataOff)
            if (flags & syn) != 0 { n &+= 1 }
            if (flags & fin) != 0 { n &+= 1 }
            let origSeq = (UInt32(pkt[segStart + 4]) << 24)
                | (UInt32(pkt[segStart + 5]) << 16)
                | (UInt32(pkt[segStart + 6]) << 8)
                | UInt32(pkt[segStart + 7])
            let ackNum = origSeq &+ n
            out[hdr + 8] = UInt8(truncatingIfNeeded: ackNum >> 24)
            out[hdr + 9] = UInt8(truncatingIfNeeded: ackNum >> 16)
            out[hdr + 10] = UInt8(truncatingIfNeeded: ackNum >> 8)
            out[hdr + 11] = UInt8(truncatingIfNeeded: ackNum)
            out[hdr + 13] = rst | ack
        }
        out[hdr + 12] = UInt8((tcpHdr / 4) << 4)

        var sum = sum16(out, start: 8, count: 32, initSum: 0)
        sum &+= UInt32(tcpHdr) &+ 6
        sum = sum16(out, start: hdr, count: tcpHdr, initSum: sum)
        let csum = fold(sum)
        out[hdr + 16] = UInt8(truncatingIfNeeded: csum >> 8)
        out[hdr + 17] = UInt8(truncatingIfNeeded: csum)
        return Data(out)
    }

    /// Builds an RFC 4443 ICMPv6 Destination Unreachable (Type 1):
    /// Code 4 (Port Unreachable) for UDP (next header 17), Code 0 (No Route) otherwise.
    public static func unreachable6(_ pkt: Data) -> Data? {
        let hdr = 40
        let icmpHdr = 8
        guard pkt.count >= hdr else { return nil }
        let base = pkt.startIndex
        guard (pkt[base] >> 4) == 6 else { return nil }
        let payloadLen = Int((UInt16(pkt[base + 4]) << 8) | UInt16(pkt[base + 5]))
        guard hdr + payloadLen == pkt.count else { return nil }

        if pkt[base + 24] == 0xFF || pkt[base + 8] == 0xFF || isAllZero(pkt, start: base + 8, count: 16) {
            return nil
        }
        // Never answer an ICMPv6 error (< 128) with another error.
        if pkt[base + 6] == 58 && pkt.count > hdr && pkt[base + hdr] < 128 {
            return nil
        }

        let quoteLen = min(pkt.count, maxUnreachableLen - hdr - icmpHdr)
        let icmpTotal = icmpHdr + quoteLen
        var out = [UInt8](repeating: 0, count: hdr + icmpTotal)
        out[0] = 0x60
        out[4] = UInt8(truncatingIfNeeded: icmpTotal >> 8)
        out[5] = UInt8(truncatingIfNeeded: icmpTotal)
        out[6] = 58 // ICMPv6
        out[7] = 64 // Hop limit
        for i in 0..<16 {
            out[8 + i] = pkt[base + 24 + i]
            out[24 + i] = pkt[base + 8 + i]
        }
        out[hdr] = 1 // Destination Unreachable
        out[hdr + 1] = (pkt[base + 6] == 17) ? 4 : 0 // Port Unreachable for UDP, No Route otherwise
        for i in 0..<quoteLen {
            out[hdr + icmpHdr + i] = pkt[base + i]
        }

        var sum = sum16(out, start: 8, count: 32, initSum: 0)
        sum &+= UInt32(icmpTotal) &+ 58
        sum = sum16(out, start: hdr, count: icmpTotal, initSum: sum)
        let csum = fold(sum)
        out[hdr + 2] = UInt8(truncatingIfNeeded: csum >> 8)
        out[hdr + 3] = UInt8(truncatingIfNeeded: csum)
        return Data(out)
    }

    @inline(__always)
    private static func isAllZero(_ d: Data, start: Data.Index, count: Int) -> Bool {
        for i in 0..<count where d[start + i] != 0 {
            return false
        }
        return true
    }

    @inline(__always)
    private static func sum16(_ b: [UInt8], start: Int, count: Int, initSum: UInt32) -> UInt32 {
        var s = initSum
        var i = 0
        while i + 1 < count {
            s &+= (UInt32(b[start + i]) << 8) | UInt32(b[start + i + 1])
            i += 2
        }
        if i < count {
            s &+= UInt32(b[start + i]) << 8
        }
        return s
    }

    @inline(__always)
    private static func fold(_ raw: UInt32) -> UInt16 {
        var s = raw
        while (s >> 16) != 0 {
            s = (s & 0xFFFF) &+ (s >> 16)
        }
        return ~UInt16(truncatingIfNeeded: s)
    }
}
