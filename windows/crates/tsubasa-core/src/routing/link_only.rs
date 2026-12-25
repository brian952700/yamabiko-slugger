// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Layer-3 `linkOnly` filter (`internal/yamabiko/main.go`).
//!
//! Drops outbound link-local / multicast / TUN subnet broadcast traffic emitted by the host OS
//! (mDNS, SSDP, NetBIOS, LLMNR, IPv6 Router Solicitation, etc.) before it ever enters the tunnel.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy)]
pub struct LinkOnlyFilter {
    broadcast_v4: [u8; 4],
    prefix_v4: u8,
}

impl LinkOnlyFilter {
    pub fn from_tun_cidr(tun_cidr: &str) -> Self {
        let mut parts = tun_cidr.trim().split('/');
        let ip = parts
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(10, 9, 0, 42));
        let prefix = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(24)
            .min(32);
        Self::new(ip, prefix)
    }

    pub fn new(tun_ip: Ipv4Addr, prefix: u8) -> Self {
        let p = prefix.min(32);
        let mask: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
        let bcast = (u32::from(tun_ip) & mask) | !mask;
        Self {
            broadcast_v4: Ipv4Addr::from(bcast).octets(),
            prefix_v4: p,
        }
    }

    /// Returns `true` if the outbound L3 packet should be forwarded (not link-only multicast/broadcast).
    pub fn allow_outbound(&self, pkt: &[u8]) -> bool {
        if pkt.is_empty() {
            return false;
        }
        match pkt[0] >> 4 {
            6 if pkt.len() >= 40 => {
                // Drop IPv6 multicast (ff00::/8) and link-local (fe80::/10).
                pkt[24] != 0xff && (pkt[24] != 0xfe || (pkt[25] & 0xc0) != 0x80)
            }
            4 if pkt.len() >= 20 => {
                let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
                // Drop IPv4 multicast/reserved/limited-broadcast (224.0.0.0/3, i.e. dst[0] >= 224)
                // and directed TUN subnet broadcast when prefix <= 30.
                dst[0] < 224 && (dst != self.broadcast_v4 || self.prefix_v4 > 30)
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_pkt(dst: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0] = 0x45;
        b[12..16].copy_from_slice(&[10, 9, 0, 42]);
        b[16..20].copy_from_slice(&dst);
        b
    }

    fn ipv6_pkt(dst: [u8; 16]) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        b[0] = 0x60;
        b[24..40].copy_from_slice(&dst);
        b
    }

    #[test]
    fn link_only_drops_multicast_subnet_broadcast_and_v6_link_local() {
        let f = LinkOnlyFilter::from_tun_cidr("10.9.0.42/24");
        assert!(f.allow_outbound(&ipv4_pkt([1, 1, 1, 1])));
        assert!(f.allow_outbound(&ipv4_pkt([10, 9, 0, 1])));
        // Multicast & limited broadcast (dst[0] >= 224)
        assert!(!f.allow_outbound(&ipv4_pkt([224, 0, 0, 251])));
        assert!(!f.allow_outbound(&ipv4_pkt([239, 255, 255, 250])));
        assert!(!f.allow_outbound(&ipv4_pkt([255, 255, 255, 255])));
        // TUN subnet directed broadcast
        assert!(!f.allow_outbound(&ipv4_pkt([10, 9, 0, 255])));

        // /31 point-to-point subnet does not drop last address
        let f31 = LinkOnlyFilter::from_tun_cidr("10.9.0.0/31");
        assert!(f31.allow_outbound(&ipv4_pkt([10, 9, 0, 1])));

        // IPv6 multicast and link-local dropped; global unicast allowed
        assert!(!f.allow_outbound(&ipv6_pkt([
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        ])));
        assert!(!f.allow_outbound(&ipv6_pkt([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ])));
        assert!(f.allow_outbound(&ipv6_pkt([
            0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11
        ])));
    }
}
