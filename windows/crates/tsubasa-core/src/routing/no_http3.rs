// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Stateless RFC 9000 QUIC Version Negotiation responder (`internal/yamabiko/http3.go`).
//!
//! Answers outbound UDP:443 QUIC Initial datagrams (>= 1200 bytes) with a Version Negotiation
//! packet carrying reserved grease version `0x1a2a3a4a` (or `0x5a6a7a8a` if the client already
//! proposed `0x1a2a3a4a`). Browsers immediately fall back to TCP/HTTP2 over Tsubasa streams
//! instead of waiting 300ms for HTTP/3 QUIC timeouts or sending HTTP/3 through the tunnel as
//! datagrams.

/// Builds a stateless QUIC Version Negotiation IPv4/IPv6 UDP reply for an outbound UDP:443 QUIC
/// Initial packet, or returns `None` for any other packet.
pub fn no_http3(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.is_empty() {
        return None;
    }
    let ver = pkt[0] >> 4;
    let (head, src_port, dst_port) = match ver {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt[9] != 17 || pkt.len() < ihl + 8 {
                return None;
            }
            // Reject non-zero IPv4 fragment offset (MF or offset != 0)
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            let sp = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dp = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            (ihl, sp, dp)
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            let sp = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dp = u16::from_be_bytes([pkt[42], pkt[43]]);
            (40, sp, dp)
        }
        _ => return None,
    };

    if dst_port != 443 {
        return None;
    }
    let p = &pkt[head + 8..];
    // RFC 9000 §14.1, §7.2: long header (bits 0xc0), non-zero version, >= 1200B datagram,
    // DCID length in 8..=20, SCID length <= 20.
    if p.len() < 1200 || (p[0] & 0xc0) != 0xc0 {
        return None;
    }
    let client_ver = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    if client_ver == 0 {
        return None;
    }
    let dcid_len = p[5] as usize;
    if !(8..=20).contains(&dcid_len) || p.len() < 7 + dcid_len {
        return None;
    }
    let to = &p[6..6 + dcid_len];
    let scid_len = p[6 + dcid_len] as usize;
    if scid_len > 20 || p.len() < 7 + dcid_len + scid_len {
        return None;
    }
    let from = &p[7 + dcid_len..7 + dcid_len + scid_len];

    // RFC 9000 §15 reserved grease version; avoid echoing client's own version.
    let mut none: u32 = 0x1a2a_3a4a;
    if client_ver == none {
        none = 0x5a6a_7a8a;
    }

    let mut b = Vec::with_capacity(40 + 8 + 7 + to.len() + from.len() + 4);
    if ver == 6 {
        b.extend_from_slice(&[0x60, 0, 0, 0, 0, 0, 17, 64]);
        b.extend_from_slice(&pkt[24..40]); // src = original dst
        b.extend_from_slice(&pkt[8..24]); // dst = original src
    } else {
        b.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0]);
        b.extend_from_slice(&pkt[16..20]); // src = original dst
        b.extend_from_slice(&pkt[12..16]); // dst = original src
    }

    let at = b.len();
    b.extend_from_slice(&dst_port.to_be_bytes());
    b.extend_from_slice(&src_port.to_be_bytes());
    // UDP len (2), UDP checksum (2), QUIC VN: 0xc0 | version=0 (4) | dcid_len (=client scid)
    b.extend_from_slice(&[0, 0, 0, 0, 0xc0, 0, 0, 0, 0, from.len() as u8]);
    b.extend_from_slice(from);
    b.push(to.len() as u8);
    b.extend_from_slice(to);
    b.extend_from_slice(&none.to_be_bytes());

    let udp_len = (b.len() - at) as u16;
    b[at + 4..at + 6].copy_from_slice(&udp_len.to_be_bytes());
    if ver == 6 {
        b[4..6].copy_from_slice(&udp_len.to_be_bytes());
    } else {
        let total_len = b.len() as u16;
        b[2..4].copy_from_slice(&total_len.to_be_bytes());
        let ip_sum = ones_sum(&b[..20], 0);
        b[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    }

    let addrs = if ver == 6 { 32 } else { 8 };
    let mut udp_sum = ones_sum(&b[at - addrs..], (udp_len as u32) + 17);
    if udp_sum == 0 {
        udp_sum = 0xffff;
    }
    b[at + 6..at + 8].copy_from_slice(&udp_sum.to_be_bytes());
    Some(b)
}

fn ones_sum(data: &[u8], init: u32) -> u16 {
    let mut sum = init;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_quic_initial(dst_port: u16, version: u32, dcid: &[u8], scid: &[u8], payload_len: usize) -> Vec<u8> {
        let mut p = Vec::with_capacity(20 + 8 + payload_len);
        // IPv4 header
        p.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0]);
        p.extend_from_slice(&[10, 9, 0, 42]);
        p.extend_from_slice(&[1, 1, 1, 1]);
        // UDP header
        p.extend_from_slice(&51234u16.to_be_bytes());
        p.extend_from_slice(&dst_port.to_be_bytes());
        let udp_len = (8 + payload_len) as u16;
        p.extend_from_slice(&udp_len.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        // QUIC Initial payload
        let mut q = vec![0u8; payload_len];
        q[0] = 0xc3;
        q[1..5].copy_from_slice(&version.to_be_bytes());
        q[5] = dcid.len() as u8;
        q[6..6 + dcid.len()].copy_from_slice(dcid);
        q[6 + dcid.len()] = scid.len() as u8;
        q[7 + dcid.len()..7 + dcid.len() + scid.len()].copy_from_slice(scid);
        p.extend_from_slice(&q);
        let tot = p.len() as u16;
        p[2..4].copy_from_slice(&tot.to_be_bytes());
        p
    }

    #[test]
    fn no_http3_replies_to_ipv4_quic_initial_with_valid_vn_and_checksums() {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let scid = [0xaa, 0xbb, 0xcc, 0xdd];
        let pkt = make_ipv4_quic_initial(443, 0x0000_0001, &dcid, &scid, 1200);
        let vn = no_http3(&pkt).expect("should answer QUIC Initial on UDP:443");

        // Swapped IPv4 endpoints & ports
        assert_eq!(vn[0], 0x45);
        assert_eq!(vn[9], 17);
        assert_eq!(&vn[12..16], &[1, 1, 1, 1]);
        assert_eq!(&vn[16..20], &[10, 9, 0, 42]);
        assert_eq!(u16::from_be_bytes([vn[20], vn[21]]), 443);
        assert_eq!(u16::from_be_bytes([vn[22], vn[23]]), 51234);

        // IPv4 header checksum validates to 0
        assert_eq!(ones_sum(&vn[..20], 0), 0);
        // UDP checksum validates to 0
        let udp_len = u16::from_be_bytes([vn[24], vn[25]]) as u32;
        assert_eq!(ones_sum(&vn[12..], udp_len + 17), 0);

        // QUIC VN payload: 0xc0, version=0, dcid=client_scid, scid=client_dcid, version=0x1a2a3a4a
        let q = &vn[28..];
        assert_eq!(q[0], 0xc0);
        assert_eq!(&q[1..5], &[0, 0, 0, 0]);
        assert_eq!(q[5] as usize, scid.len());
        assert_eq!(&q[6..6 + scid.len()], &scid);
        let scid_off = 6 + scid.len();
        assert_eq!(q[scid_off] as usize, dcid.len());
        assert_eq!(&q[scid_off + 1..scid_off + 1 + dcid.len()], &dcid);
        let ver_off = scid_off + 1 + dcid.len();
        assert_eq!(
            u32::from_be_bytes(q[ver_off..ver_off + 4].try_into().unwrap()),
            0x1a2a_3a4a
        );
    }

    #[test]
    fn no_http3_switches_grease_version_and_ignores_non_initial_packets() {
        let dcid = [1u8; 8];
        let pkt_grease = make_ipv4_quic_initial(443, 0x1a2a_3a4a, &dcid, &[], 1200);
        let vn = no_http3(&pkt_grease).expect("grease client version");
        let tail = &vn[vn.len() - 4..];
        assert_eq!(u32::from_be_bytes(tail.try_into().unwrap()), 0x5a6a_7a8a);

        // Non-443 port -> None
        assert!(no_http3(&make_ipv4_quic_initial(53, 1, &dcid, &[], 1200)).is_none());
        // Short (< 1200B) UDP:443 -> None
        assert!(no_http3(&make_ipv4_quic_initial(443, 1, &dcid, &[], 1199)).is_none());
        // Already VN (version == 0) -> None
        assert!(no_http3(&make_ipv4_quic_initial(443, 0, &dcid, &[], 1200)).is_none());
    }

    #[test]
    fn no_http3_handles_ipv6_quic_initial() {
        let dcid = [0x42u8; 10];
        let scid = [0x99u8; 6];
        let payload_len = 1200;
        let mut p = Vec::with_capacity(40 + 8 + payload_len);
        p.extend_from_slice(&[0x60, 0, 0, 0]);
        p.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        p.extend_from_slice(&[17, 64]);
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&44444u16.to_be_bytes());
        p.extend_from_slice(&443u16.to_be_bytes());
        p.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        let mut q = vec![0u8; payload_len];
        q[0] = 0xc0;
        q[1..5].copy_from_slice(&1u32.to_be_bytes());
        q[5] = dcid.len() as u8;
        q[6..6 + dcid.len()].copy_from_slice(&dcid);
        q[6 + dcid.len()] = scid.len() as u8;
        q[7 + dcid.len()..7 + dcid.len() + scid.len()].copy_from_slice(&scid);
        p.extend_from_slice(&q);

        let vn = no_http3(&p).expect("ipv6 QUIC VN");
        assert_eq!(vn[0] >> 4, 6);
        assert_eq!(&vn[8..24], &dst);
        assert_eq!(&vn[24..40], &src);
        let udp_len = u16::from_be_bytes([vn[44], vn[45]]) as u32;
        assert_eq!(ones_sum(&vn[8..], udp_len + 17), 0);
    }
}
