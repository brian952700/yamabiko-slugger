// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation

/// Stateless RFC 9000 §17.2.1 QUIC Version Negotiation responder (`noHTTP3`).
///
/// Mirrors `AFK-in-RL/yamabiko` `internal/yamabiko/http3.go`: replies to outbound
/// UDP:443 QUIC Initial packets (>= 1200 B long header) with a synthetic Version
/// Negotiation packet advertising reserved version `0x1a2a3a4a` (or `0x5a6a7a8a`
/// if the client used `0x1a2a3a4a`), causing browsers to fail over to TCP/BBR
/// Streams immediately instead of waiting 300 ms or running HTTP/3 over UDP packets.
public enum HTTP3Refuser {
    public static let reservedVersionPrimary: UInt32 = 0x1a2a_3a4a
    public static let reservedVersionAlternate: UInt32 = 0x5a6a_7a8a

    /// Returns a synthetic IPv4 or IPv6 UDP QUIC Version Negotiation packet to inject back
    /// into TUN if `pkt` is an outbound UDP:443 QUIC Initial, or `nil` for all other packets.
    public static func refuse(_ pkt: Data) -> Data? {
        guard !pkt.isEmpty else { return nil }
        return pkt.withUnsafeBytes { raw -> Data? in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let count = pkt.count
            let ver = b[0] >> 4
            let head: Int
            if ver == 4 {
                guard count >= 20, b[9] == 17 else { return nil }
                let ihl = Int(b[0] & 0x0F) * 4
                let frag = ((UInt16(b[6]) << 8) | UInt16(b[7])) & 0x1FFF
                guard ihl >= 20, frag == 0 else { return nil }
                head = ihl
            } else if ver == 6 {
                guard count >= 40, b[6] == 17 else { return nil }
                head = 40
            } else {
                return nil
            }
            guard count >= head + 8 else { return nil }
            let srcPort = (UInt16(b[head]) << 8) | UInt16(b[head + 1])
            let dstPort = (UInt16(b[head + 2]) << 8) | UInt16(b[head + 3])
            guard dstPort == 443 else { return nil }

            let payloadOff = head + 8
            let payloadLen = count - payloadOff
            // RFC 9000 §14.1, §7.2: Long header, non-zero version, >= 1200 B datagram,
            // DCID length in 8...20, SCID length <= 20.
            guard payloadLen >= 1200 else { return nil }
            let p = b.advanced(by: payloadOff)
            guard (p[0] & 0xC0) == 0xC0 else { return nil }
            let clientVer = (UInt32(p[1]) << 24) | (UInt32(p[2]) << 16) | (UInt32(p[3]) << 8) | UInt32(p[4])
            guard clientVer != 0 else { return nil }
            let dcidLen = Int(p[5])
            guard dcidLen >= 8 && dcidLen <= 20 else { return nil }
            let scidLenOff = 6 + dcidLen
            guard scidLenOff < payloadLen else { return nil }
            let scidLen = Int(p[scidLenOff])
            guard scidLen <= 20, scidLenOff + 1 + scidLen <= payloadLen else { return nil }

            let none: UInt32 = (clientVer == reservedVersionPrimary) ? reservedVersionAlternate : reservedVersionPrimary
            let ipHdrLen = (ver == 6) ? 40 : 20
            let quicLen = 7 + scidLen + dcidLen + 4
            let udpLen = 8 + quicLen
            let totalLen = ipHdrLen + udpLen

            var out = [UInt8](repeating: 0, count: totalLen)
            if ver == 6 {
                out[0] = 0x60
                out[4] = UInt8(truncatingIfNeeded: udpLen >> 8)
                out[5] = UInt8(truncatingIfNeeded: udpLen)
                out[6] = 17
                out[7] = 64
                for i in 0..<16 {
                    out[8 + i] = b[24 + i]   // src = orig dst
                    out[24 + i] = b[8 + i]   // dst = orig src
                }
            } else {
                out[0] = 0x45
                out[2] = UInt8(truncatingIfNeeded: totalLen >> 8)
                out[3] = UInt8(truncatingIfNeeded: totalLen)
                out[8] = 64
                out[9] = 17
                for i in 0..<4 {
                    out[12 + i] = b[16 + i]  // src = orig dst
                    out[16 + i] = b[12 + i]  // dst = orig src
                }
                let ipSum = onesSum(out, start: 0, count: 20, initSum: 0)
                out[10] = UInt8(truncatingIfNeeded: ipSum >> 8)
                out[11] = UInt8(truncatingIfNeeded: ipSum)
            }

            let at = ipHdrLen
            // UDP header (swapped ports)
            out[at + 0] = UInt8(truncatingIfNeeded: dstPort >> 8)
            out[at + 1] = UInt8(truncatingIfNeeded: dstPort)
            out[at + 2] = UInt8(truncatingIfNeeded: srcPort >> 8)
            out[at + 3] = UInt8(truncatingIfNeeded: srcPort)
            out[at + 4] = UInt8(truncatingIfNeeded: udpLen >> 8)
            out[at + 5] = UInt8(truncatingIfNeeded: udpLen)
            // QUIC Version Negotiation payload:
            // [0xC0 | version=0x00000000 | dcidLen=scidLen | dcid=clientSCID | scidLen=dcidLen | scid=clientDCID | version=none]
            var o = at + 8
            out[o] = 0xC0
            o += 5 // 1 byte flags + 4 zero bytes (Version = 0)
            out[o] = UInt8(scidLen)
            o += 1
            for i in 0..<scidLen {
                out[o + i] = p[scidLenOff + 1 + i]
            }
            o += scidLen
            out[o] = UInt8(dcidLen)
            o += 1
            for i in 0..<dcidLen {
                out[o + i] = p[6 + i]
            }
            o += dcidLen
            out[o + 0] = UInt8(truncatingIfNeeded: none >> 24)
            out[o + 1] = UInt8(truncatingIfNeeded: none >> 16)
            out[o + 2] = UInt8(truncatingIfNeeded: none >> 8)
            out[o + 3] = UInt8(truncatingIfNeeded: none)

            let addrBytes = (ver == 6) ? 32 : 8
            var udpSum = onesSum(out, start: at - addrBytes, count: addrBytes + udpLen, initSum: UInt32(udpLen) + 17)
            if udpSum == 0 {
                udpSum = 0xFFFF
            }
            out[at + 6] = UInt8(truncatingIfNeeded: udpSum >> 8)
            out[at + 7] = UInt8(truncatingIfNeeded: udpSum)
            return Data(out)
        }
    }

    @inline(__always)
    private static func onesSum(_ b: [UInt8], start: Int, count: Int, initSum: UInt32) -> UInt16 {
        var sum = initSum
        var i = 0
        while i + 1 < count {
            sum &+= (UInt32(b[start + i]) << 8) | UInt32(b[start + i + 1])
            i += 2
        }
        if i < count {
            sum &+= UInt32(b[start + i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return ~UInt16(truncatingIfNeeded: sum)
    }
}

/// Layer-3 outbound link-only traffic filter (`linkOnly`), matching `AFK-in-RL/yamabiko`
/// `internal/yamabiko/main.go`. Drops OS link chatter (IPv4 multicast `224.0.0.0/4`,
/// limited broadcast `255.255.255.255`, TUN subnet broadcast such as `10.9.0.255`,
/// IPv6 multicast `ff00::/8`, and IPv6 link-local `fe80::/10`) before it can enter
/// the tunnel or wake an idle session.
public struct LinkOnlyFilter: Sendable, Equatable {
    public let prefixBits: Int
    public let subnetBroadcastHostOrder: UInt32
    public let hasValidSubnet: Bool

    public init(tunAddrCIDR: String) {
        let parts = tunAddrCIDR.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "/")
        if parts.count == 2,
           let bits = Int(parts[1]), bits >= 1, bits <= 32,
           let ipHost = SplitRules.parseIPv4HostOrder(String(parts[0]))
        {
            self.prefixBits = bits
            let hostMask: UInt32 = bits == 32 ? 0 : (~UInt32(0) >> UInt32(bits))
            self.subnetBroadcastHostOrder = ipHost | hostMask
            self.hasValidSubnet = true
        } else {
            self.prefixBits = 24
            self.subnetBroadcastHostOrder = 0x0A09_00FF
            self.hasValidSubnet = false
        }
    }

    /// Returns `true` if `pkt` may proceed into the tunnel; `false` if it is link-only chatter to drop.
    @inline(__always)
    public func shouldForwardOutbound(_ pkt: Data) -> Bool {
        guard !pkt.isEmpty else { return false }
        let base = pkt.startIndex
        let ver = pkt[base] >> 4
        if ver == 6 {
            guard pkt.count >= 40 else { return true }
            let d0 = pkt[base + 24]
            let d1 = pkt[base + 25]
            // Drop IPv6 multicast (ff00::/8) and link-local (fe80::/10)
            return d0 != 0xFF && (d0 != 0xFE || (d1 & 0xC0) != 0x80)
        }
        if ver == 4 {
            guard pkt.count >= 20 else { return true }
            let d0 = pkt[base + 16]
            if d0 >= 224 {
                return false
            }
            if hasValidSubnet && prefixBits <= 30 {
                let dst = (UInt32(d0) << 24)
                    | (UInt32(pkt[base + 17]) << 16)
                    | (UInt32(pkt[base + 18]) << 8)
                    | UInt32(pkt[base + 19])
                if dst == subnetBroadcastHostOrder {
                    return false
                }
            }
            return true
        }
        return true
    }
}

/// Helper for resolving `tsubasa://` `ip=`/`tun=` values that specify a masked network prefix
/// (host bits == 0, e.g. `10.9.0.0/24` emitted by `tsubasa-tun -multi -link`).
public enum TunAddressHelper {
    /// Returns `true` when `cidr` is a valid IPv4 prefix (`8 <= bits <= 29`) whose host bits are all 0.
    public static func isMaskedIPv4Prefix(_ cidr: String) -> Bool {
        guard let parsed = parseIPv4CIDR(cidr), parsed.bits >= 8, parsed.bits <= 29 else {
            return false
        }
        let hostMask: UInt32 = ~UInt32(0) >> UInt32(parsed.bits)
        return (parsed.ip & hostMask) == 0
    }

    /// Returns `true` if `addrCIDR` is a valid host address belonging to the same subnet as `prefixCIDR`.
    public static func isHost(_ addrCIDR: String, insideSubnet prefixCIDR: String) -> Bool {
        guard let a = parseIPv4CIDR(addrCIDR), let p = parseIPv4CIDR(prefixCIDR), a.bits == p.bits else {
            return false
        }
        let netMask: UInt32 = p.bits == 0 ? 0 : (~UInt32(0) << UInt32(32 - p.bits))
        let hostMask: UInt32 = ~netMask
        let hostPart = a.ip & hostMask
        return (a.ip & netMask) == (p.ip & netMask) && hostPart != 0 && hostPart != hostMask
    }

    /// Picks a random valid host IPv4/prefix inside a masked network prefix, matching upstream
    /// `firstTunAddr` (`from = min(64, size/2) ..< size-1`). Returns `cidr` unchanged if not masked.
    public static func pickRandomHost(inMaskedPrefix cidr: String) -> String {
        guard let parsed = parseIPv4CIDR(cidr), parsed.bits >= 8, parsed.bits <= 29 else {
            return cidr
        }
        let hostMask: UInt32 = ~UInt32(0) >> UInt32(parsed.bits)
        guard (parsed.ip & hostMask) == 0 else {
            return cidr
        }
        let size = 1 << (32 - parsed.bits)
        let from = min(64, size / 2)
        let span = max(1, size - 1 - from)
        let hostOffset = UInt32(from + Int.random(in: 0..<span))
        let chosen = parsed.ip &+ hostOffset
        return "\((chosen >> 24) & 0xFF).\((chosen >> 16) & 0xFF).\((chosen >> 8) & 0xFF).\(chosen & 0xFF)/\(parsed.bits)"
    }

    private static func parseIPv4CIDR(_ raw: String) -> (ip: UInt32, bits: Int)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let bits = Int(parts[1]), bits >= 1, bits <= 32,
              let ip = SplitRules.parseIPv4HostOrder(String(parts[0])) else {
            return nil
        }
        return (ip, bits)
    }
}
