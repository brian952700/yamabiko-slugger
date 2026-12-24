// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use std::time::Instant;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

const ICMP6_DST_UNREACH: u8 = 1;
const ICMP6_NO_ROUTE: u8 = 0;
const ICMP6_PORT_UNREACH: u8 = 4;

const IPV6_HDR: usize = 40;
const TCP_HDR: usize = 20;
const ICMP6_HDR: usize = 8;
const IPV6_MIN_MTU: usize = 1280;

const RATE_PER_SEC: f64 = 64.0;
const RATE_BURST: f64 = 64.0;

/// IPv6 immediate refuser matching Go `tsubasa/tun/refuse6.go`:
/// answers outbound IPv6 packets captured on a sink TUN with a TCP RST (no rate limit)
/// or ICMPv6 Destination Unreachable (64 pkt/s token bucket) so dual-stack applications
/// fail over to IPv4 immediately instead of stalling on Happy Eyeballs or leaking v6.
pub struct Refuser6 {
    tokens: f64,
    last: Option<Instant>,
}

impl Default for Refuser6 {
    fn default() -> Self {
        Self::new()
    }
}

impl Refuser6 {
    pub fn new() -> Self {
        Self {
            tokens: RATE_BURST,
            last: None,
        }
    }

    pub fn refuse(&mut self, pkt: &[u8], now: Instant) -> Option<Vec<u8>> {
        if pkt.len() < IPV6_HDR || (pkt[0] >> 4) != 6 {
            return None;
        }
        let src = &pkt[8..24];
        let dst = &pkt[24..40];
        if is_multicast6(src) || is_multicast6(dst) || is_unspecified6(src) {
            return None;
        }
        let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let total = IPV6_HDR + plen;
        if total > pkt.len() {
            return None;
        }
        let pkt = &pkt[..total];
        let next = pkt[6];
        if next == IPPROTO_TCP {
            return reset6(pkt);
        }
        if next == IPPROTO_ICMPV6 && pkt.len() > IPV6_HDR && pkt[IPV6_HDR] < 128 {
            // Never answer an ICMPv6 error message (RFC 4443 §2.4).
            return None;
        }
        if !self.take(now) {
            return None;
        }
        let code = if next == IPPROTO_UDP {
            ICMP6_PORT_UNREACH
        } else {
            ICMP6_NO_ROUTE
        };
        unreachable6(pkt, code)
    }

    fn take(&mut self, now: Instant) -> bool {
        if let Some(prev) = self.last {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            self.tokens = (self.tokens + dt * RATE_PER_SEC).min(RATE_BURST);
        } else {
            self.tokens = RATE_BURST;
        }
        self.last = Some(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// Builds an IPv6 TCP RST per RFC 9293 §3.10.7.1.
pub fn reset6(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < IPV6_HDR + TCP_HDR {
        return None;
    }
    let tcp = &pkt[IPV6_HDR..];
    let flags = tcp[13];
    if (flags & TCP_RST) != 0 {
        return None;
    }
    let hlen = ((tcp[12] >> 4) as usize) * 4;
    if hlen < TCP_HDR || hlen > tcp.len() {
        return None;
    }
    let mut seg_len = (tcp.len() - hlen) as u32;
    if (flags & TCP_SYN) != 0 {
        seg_len = seg_len.wrapping_add(1);
    }
    if (flags & TCP_FIN) != 0 {
        seg_len = seg_len.wrapping_add(1);
    }

    let mut out = vec![0u8; IPV6_HDR + TCP_HDR];
    // IPv6 header
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(TCP_HDR as u16).to_be_bytes());
    out[6] = IPPROTO_TCP;
    out[7] = 64;
    out[8..24].copy_from_slice(&pkt[24..40]); // src = orig dst
    out[24..40].copy_from_slice(&pkt[8..24]); // dst = orig src

    // TCP header
    let r = &mut out[IPV6_HDR..];
    r[0..2].copy_from_slice(&tcp[2..4]); // src port = orig dst port
    r[2..4].copy_from_slice(&tcp[0..2]); // dst port = orig src port
    r[12] = (TCP_HDR as u8 / 4) << 4;
    if (flags & TCP_ACK) != 0 {
        r[4..8].copy_from_slice(&tcp[8..12]); // seq = orig ack
        r[13] = TCP_RST;
    } else {
        let orig_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        r[8..12].copy_from_slice(&orig_seq.wrapping_add(seg_len).to_be_bytes());
        r[13] = TCP_RST | TCP_ACK;
    }

    let cksum = ipv6_upper_checksum(&out[8..24], &out[24..40], IPPROTO_TCP, &out[IPV6_HDR..]);
    out[IPV6_HDR + 16..IPV6_HDR + 18].copy_from_slice(&cksum.to_be_bytes());
    Some(out)
}

/// Builds an ICMPv6 Destination Unreachable message quoting as much of `pkt` as fits in 1280B.
pub fn unreachable6(pkt: &[u8], code: u8) -> Option<Vec<u8>> {
    if pkt.len() < IPV6_HDR {
        return None;
    }
    let quote_len = pkt.len().min(IPV6_MIN_MTU - IPV6_HDR - ICMP6_HDR);
    let icmp_len = ICMP6_HDR + quote_len;

    let mut out = vec![0u8; IPV6_HDR + icmp_len];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    out[6] = IPPROTO_ICMPV6;
    out[7] = 64;
    out[8..24].copy_from_slice(&pkt[24..40]);
    out[24..40].copy_from_slice(&pkt[8..24]);

    out[IPV6_HDR] = ICMP6_DST_UNREACH;
    out[IPV6_HDR + 1] = code;
    out[IPV6_HDR + ICMP6_HDR..].copy_from_slice(&pkt[..quote_len]);

    let cksum = ipv6_upper_checksum(&out[8..24], &out[24..40], IPPROTO_ICMPV6, &out[IPV6_HDR..]);
    out[IPV6_HDR + 2..IPV6_HDR + 4].copy_from_slice(&cksum.to_be_bytes());
    Some(out)
}

fn is_multicast6(addr: &[u8]) -> bool {
    addr.first().copied() == Some(0xFF)
}

fn is_unspecified6(addr: &[u8]) -> bool {
    addr.iter().all(|&b| b == 0)
}

fn ipv6_upper_checksum(src: &[u8], dst: &[u8], next: u8, upper: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum = add_ones_complement(sum, src);
    sum = add_ones_complement(sum, dst);
    let len_be = (upper.len() as u32).to_be_bytes();
    sum = add_ones_complement(sum, &len_be);
    sum = add_ones_complement(sum, &[0, 0, 0, next]);
    sum = add_ones_complement(sum, upper);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn add_ones_complement(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn make_ipv6(next: u8, src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HDR + payload.len()];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        p[6] = next;
        p[7] = 64;
        p[8..24].copy_from_slice(&src);
        p[24..40].copy_from_slice(&dst);
        p[IPV6_HDR..].copy_from_slice(payload);
        p
    }

    #[test]
    fn refuser6_tcp_rst_and_icmp6_unreach_and_rate_limit() {
        let src = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let dst = [0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
        let mut r = Refuser6::new();
        let t0 = Instant::now();

        // 1. TCP SYN -> RST|ACK with ack = seq + 1, valid RFC 1071 checksum.
        let mut syn = vec![0u8; 20];
        syn[0..2].copy_from_slice(&54321u16.to_be_bytes());
        syn[2..4].copy_from_slice(&443u16.to_be_bytes());
        syn[4..8].copy_from_slice(&0x11223344u32.to_be_bytes());
        syn[12] = 5 << 4;
        syn[13] = TCP_SYN;
        let syn_pkt = make_ipv6(IPPROTO_TCP, src, dst, &syn);
        let rst = r.refuse(&syn_pkt, t0).expect("must emit RST+ACK");
        assert_eq!(rst.len(), 60);
        assert_eq!(&rst[8..24], &dst);
        assert_eq!(&rst[24..40], &src);
        assert_eq!(rst[6], IPPROTO_TCP);
        assert_eq!(u16::from_be_bytes([rst[40], rst[41]]), 443);
        assert_eq!(u16::from_be_bytes([rst[42], rst[43]]), 54321);
        assert_eq!(u32::from_be_bytes([rst[44], rst[45], rst[46], rst[47]]), 0);
        assert_eq!(u32::from_be_bytes([rst[48], rst[49], rst[50], rst[51]]), 0x11223345);
        assert_eq!(rst[53], TCP_RST | TCP_ACK);
        assert_eq!(ipv6_upper_checksum(&rst[8..24], &rst[24..40], IPPROTO_TCP, &rst[40..]), 0);

        // 2. TCP ACK -> RST with seq = orig_ack, ack = 0.
        let mut ack = vec![0u8; 20];
        ack[0..2].copy_from_slice(&54321u16.to_be_bytes());
        ack[2..4].copy_from_slice(&443u16.to_be_bytes());
        ack[8..12].copy_from_slice(&0xAABBCCDDu32.to_be_bytes());
        ack[12] = 5 << 4;
        ack[13] = TCP_ACK;
        let ack_pkt = make_ipv6(IPPROTO_TCP, src, dst, &ack);
        let rst2 = r.refuse(&ack_pkt, t0).expect("must emit RST");
        assert_eq!(u32::from_be_bytes([rst2[44], rst2[45], rst2[46], rst2[47]]), 0xAABBCCDD);
        assert_eq!(u32::from_be_bytes([rst2[48], rst2[49], rst2[50], rst2[51]]), 0);
        assert_eq!(rst2[53], TCP_RST);
        assert_eq!(ipv6_upper_checksum(&rst2[8..24], &rst2[24..40], IPPROTO_TCP, &rst2[40..]), 0);

        // 3. TCP RST ignored.
        let mut rst_in = ack.clone();
        rst_in[13] = TCP_RST;
        assert!(r.refuse(&make_ipv6(IPPROTO_TCP, src, dst, &rst_in), t0).is_none());

        // 4. UDP -> ICMPv6 Type 1 Code 4 (Port Unreachable), truncated to 1280B max.
        let udp_big = vec![0x55u8; 1400];
        let udp_pkt = make_ipv6(IPPROTO_UDP, src, dst, &udp_big);
        let unreach = r.refuse(&udp_pkt, t0).expect("must emit ICMPv6 code 4");
        assert_eq!(unreach.len(), IPV6_MIN_MTU);
        assert_eq!(unreach[6], IPPROTO_ICMPV6);
        assert_eq!(unreach[40], ICMP6_DST_UNREACH);
        assert_eq!(unreach[41], ICMP6_PORT_UNREACH);
        assert_eq!(
            ipv6_upper_checksum(&unreach[8..24], &unreach[24..40], IPPROTO_ICMPV6, &unreach[40..]),
            0
        );

        // 5. Multicast, unspecified src, and ICMPv6 errors ignored.
        let mut mcast = dst;
        mcast[0] = 0xFF;
        assert!(r.refuse(&make_ipv6(IPPROTO_UDP, src, mcast, &[0; 8]), t0).is_none());
        assert!(r.refuse(&make_ipv6(IPPROTO_UDP, [0; 16], dst, &[0; 8]), t0).is_none());
        assert!(r.refuse(&make_ipv6(IPPROTO_ICMPV6, src, dst, &[1, 0, 0, 0, 0, 0, 0, 0]), t0).is_none());

        // 6. ICMPv6 echo request (type 128 >= 128) -> Code 0 (No Route).
        let echo = r.refuse(&make_ipv6(IPPROTO_ICMPV6, src, dst, &[128, 0, 0, 0, 0, 0, 0, 0]), t0).unwrap();
        assert_eq!(echo[40], ICMP6_DST_UNREACH);
        assert_eq!(echo[41], ICMP6_NO_ROUTE);

        // 7. Rate limit: 64 burst (2 already spent), 63rd fails at t0, recovers after 50ms, TCP RST unaffected.
        let small_udp = make_ipv6(IPPROTO_UDP, src, dst, &[0; 8]);
        for _ in 0..62 {
            assert!(r.refuse(&small_udp, t0).is_some());
        }
        assert!(r.refuse(&small_udp, t0).is_none(), "ICMPv6 must rate-limit past burst");
        assert!(r.refuse(&syn_pkt, t0).is_some(), "TCP RST must never be rate-limited");
        assert!(r.refuse(&small_udp, t0 + Duration::from_millis(50)).is_some());
    }
}
