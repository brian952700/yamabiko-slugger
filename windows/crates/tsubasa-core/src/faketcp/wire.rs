// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Syscall-free IPv4/IPv6+TCP framing, one's-complement checksums, Windows desktop / Linux server
//! stack fingerprinting, RFC 5961 RST resistance, `Cap312` PSH-elision + TLS-record uncoalescing,
//! and per-connection `FakeTcpEndpoint` state machine (`internal/faketcp/{faketcp,conn,stack}.go`).

use parking_lot::Mutex;
use rand::RngCore;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const FLAG_FIN: u8 = 1 << 0;
pub const FLAG_SYN: u8 = 1 << 1;
pub const FLAG_RST: u8 = 1 << 2;
pub const FLAG_PSH: u8 = 1 << 3;
pub const FLAG_ACK: u8 = 1 << 4;

pub const IPV4_HDR_LEN: usize = 20;
pub const IPV6_HDR_LEN: usize = 40;
pub const TCP_HDR_LEN: usize = 20;
pub const HDR_OVERHEAD: usize = IPV4_HDR_LEN + TCP_HDR_LEN; // 40 (+12 vs IPv4+UDP)
pub const HDR_OVERHEAD_V6: usize = IPV6_HDR_LEN + TCP_HDR_LEN; // 60 (+12 vs IPv6+UDP)
pub const MAX_PAYLOAD: usize = 0xFFFF - HDR_OVERHEAD; // 65495

const MSS_V4: u16 = 1460;
const MSS_V6: u16 = 1440;
const SYN_WINDOW: u16 = 64240;

const DIALER_TTL: u8 = 128;
const DIALER_SCALE: u8 = 8;
const DIALER_WINDOW: u32 = 262_656;
const DIALER_MOST: u32 = 65535 << 8;

const LISTENER_TTL: u8 = 64;
const LISTENER_SCALE: u8 = 7;
const LISTENER_WINDOW: u32 = 64_128;
const LISTENER_MOST: u32 = 3 << 20;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FakeTcpError {
    #[error("faketcp: packet too short")]
    Short,
    #[error("faketcp: not an IPv4/IPv6 TCP packet")]
    NotTcp,
    #[error("faketcp: bad TCP checksum")]
    BadChecksum,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeTcpSegment {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_addr: Option<IpAddr>,
    pub dst_addr: Option<IpAddr>,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
    pub options: Vec<u8>,
    pub window: u16,
    pub id: u16,
    pub label: u32,
    pub ttl: u8,
}

impl FakeTcpSegment {
    #[inline]
    pub fn effective_src(&self) -> IpAddr {
        self.src_addr.unwrap_or_else(|| IpAddr::V4(Ipv4Addr::from(self.src_ip)))
    }

    #[inline]
    pub fn effective_dst(&self) -> IpAddr {
        self.dst_addr.unwrap_or_else(|| IpAddr::V4(Ipv4Addr::from(self.dst_ip)))
    }
}

/// Computes the RFC 1071 one's-complement Internet checksum in network byte order.
pub fn internet_checksum(b: &[u8]) -> u16 {
    finish_sum(add_sum(0, b))
}

fn add_sum(mut s: u64, b: &[u8]) -> u64 {
    let mut i = 0usize;
    while i + 2 <= b.len() {
        let word = u16::from_be_bytes([b[i], b[i + 1]]) as u64;
        s += word;
        i += 2;
    }
    if i < b.len() {
        s += (b[i] as u64) << 8;
    }
    s
}

fn finish_sum(mut s: u64) -> u16 {
    while (s >> 16) != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}

/// Computes the TCP checksum over IPv4 pseudo-header + `tcp` + `payload`.
pub fn tcp_checksum(src: [u8; 4], dst: [u8; 4], tcp: &[u8], payload: &[u8]) -> u16 {
    tcp_checksum_addr(
        IpAddr::V4(Ipv4Addr::from(src)),
        IpAddr::V4(Ipv4Addr::from(dst)),
        tcp,
        payload,
    )
}

/// Computes the TCP checksum over an IPv4 or IPv6 pseudo-header + `tcp` + `payload`.
pub fn tcp_checksum_addr(src: IpAddr, dst: IpAddr, tcp: &[u8], payload: &[u8]) -> u16 {
    let tcp_len = tcp.len() + payload.len();
    let s = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&a.octets());
            pseudo[4..8].copy_from_slice(&b.octets());
            pseudo[9] = 6;
            pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            add_sum(0, &pseudo)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&a.octets());
            pseudo[16..32].copy_from_slice(&b.octets());
            pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo[39] = 6;
            add_sum(0, &pseudo)
        }
        _ => return 0xFFFF,
    };
    finish_sum(add_sum(add_sum(s, tcp), payload))
}

/// Length of the TLS application-data record at the start of `b` (`0x17 0x03 0x03 len16`), or `0`.
#[inline]
pub fn record_len(b: &[u8]) -> usize {
    if b.len() < 5 || b[0] != 0x17 || b[1] != 3 || b[2] != 3 {
        return 0;
    }
    5 + (u16::from_be_bytes([b[3], b[4]]) as usize)
}

/// Splits a possibly-coalesced Fake-TCP RX payload into individual datagrams along TLS application-
/// data record boundaries (`faketcp.go:cut`), returning `[payload]` unchanged when not coalesced.
pub fn cut_coalesced(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = record_len(b);
        if n > 0 && n < b.len() {
            out.push(b[..n].to_vec());
            b = &b[n..];
        } else {
            out.push(b.to_vec());
            break;
        }
    }
    out
}

/// Marshals a complete IPv4/IPv6+TCP packet with header and TCP checksums.
pub fn build_packet(s: &FakeTcpSegment) -> Option<Vec<u8>> {
    if !s.options.len().is_multiple_of(4) || s.options.len() > 40 {
        return None;
    }
    let src = s.effective_src();
    let dst = s.effective_dst();
    let hdr = TCP_HDR_LEN + s.options.len();
    let ip_len = match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => IPV4_HDR_LEN,
        (IpAddr::V6(_), IpAddr::V6(_)) => IPV6_HDR_LEN,
        _ => return None,
    };
    let total = ip_len + hdr + s.payload.len();
    if total > 0xFFFF {
        return None;
    }
    let mut b = vec![0u8; total];

    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(d)) => {
            b[0] = 0x45;
            b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            b[4..6].copy_from_slice(&s.id.to_be_bytes());
            b[6] = 0x40; // Don't Fragment
            b[8] = s.ttl;
            b[9] = 6; // TCP
            b[12..16].copy_from_slice(&a.octets());
            b[16..20].copy_from_slice(&d.octets());
            let ip_csum = internet_checksum(&b[..IPV4_HDR_LEN]);
            b[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        }
        (IpAddr::V6(a), IpAddr::V6(d)) => {
            let vtf = (6u32 << 28) | (s.label & 0x000F_FFFF);
            b[0..4].copy_from_slice(&vtf.to_be_bytes());
            b[4..6].copy_from_slice(&((hdr + s.payload.len()) as u16).to_be_bytes());
            b[6] = 6; // Next Header = TCP
            b[7] = s.ttl;
            b[8..24].copy_from_slice(&a.octets());
            b[24..40].copy_from_slice(&d.octets());
        }
        _ => return None,
    }

    // TCP header
    let t = &mut b[ip_len..];
    t[0..2].copy_from_slice(&s.src_port.to_be_bytes());
    t[2..4].copy_from_slice(&s.dst_port.to_be_bytes());
    t[4..8].copy_from_slice(&s.seq.to_be_bytes());
    t[8..12].copy_from_slice(&s.ack.to_be_bytes());
    t[12] = ((hdr / 4) as u8) << 4;
    t[13] = s.flags;
    t[14..16].copy_from_slice(&s.window.to_be_bytes());
    t[TCP_HDR_LEN..hdr].copy_from_slice(&s.options);
    t[hdr..].copy_from_slice(&s.payload);
    let tcp_csum = tcp_checksum_addr(src, dst, &t[..hdr], &s.payload);
    t[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    Some(b)
}

/// Decodes an IPv4 or IPv6 TCP packet and verifies its TCP checksum (accepting both full
/// checksums and NIC-offload partial pseudo-header checksums from GRO/LRO coalesced segments).
pub fn parse_packet(b: &[u8]) -> Result<FakeTcpSegment, FakeTcpError> {
    if b.len() < IPV4_HDR_LEN {
        return Err(FakeTcpError::Short);
    }
    let ver = b[0] >> 4;
    let (ip_len, total, src_ip, dst_ip, src_addr, dst_addr, id, label, ttl) = match ver {
        4 => {
            if b[9] != 6 {
                return Err(FakeTcpError::NotTcp);
            }
            let ihl = ((b[0] & 0x0F) as usize) * 4;
            if ihl < IPV4_HDR_LEN || b.len() < ihl + TCP_HDR_LEN {
                return Err(FakeTcpError::Short);
            }
            let total = u16::from_be_bytes([b[2], b[3]]) as usize;
            if total < ihl + TCP_HDR_LEN || total > b.len() {
                return Err(FakeTcpError::Short);
            }
            let mut s4 = [0u8; 4];
            let mut d4 = [0u8; 4];
            s4.copy_from_slice(&b[12..16]);
            d4.copy_from_slice(&b[16..20]);
            (
                ihl,
                total,
                s4,
                d4,
                IpAddr::V4(Ipv4Addr::from(s4)),
                IpAddr::V4(Ipv4Addr::from(d4)),
                u16::from_be_bytes([b[4], b[5]]),
                0u32,
                b[8],
            )
        }
        6 => {
            if b.len() < IPV6_HDR_LEN + TCP_HDR_LEN {
                return Err(FakeTcpError::Short);
            }
            if b[6] != 6 {
                return Err(FakeTcpError::NotTcp);
            }
            let plen = u16::from_be_bytes([b[4], b[5]]) as usize;
            let total = IPV6_HDR_LEN + plen;
            if plen < TCP_HDR_LEN || total > b.len() {
                return Err(FakeTcpError::Short);
            }
            let mut s16 = [0u8; 16];
            let mut d16 = [0u8; 16];
            s16.copy_from_slice(&b[8..24]);
            d16.copy_from_slice(&b[24..40]);
            let label = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x000F_FFFF;
            (
                IPV6_HDR_LEN,
                total,
                [0u8; 4],
                [0u8; 4],
                IpAddr::V6(Ipv6Addr::from(s16)),
                IpAddr::V6(Ipv6Addr::from(d16)),
                0u16,
                label,
                b[7],
            )
        }
        _ => return Err(FakeTcpError::NotTcp),
    };

    let t = &b[ip_len..total];
    let data_off = ((t[12] >> 4) as usize) * 4;
    if data_off < TCP_HDR_LEN || data_off > t.len() {
        return Err(FakeTcpError::Short);
    }
    if tcp_checksum_addr(src_addr, dst_addr, t, &[]) != 0 {
        return Err(FakeTcpError::BadChecksum);
    }

    Ok(FakeTcpSegment {
        src_ip,
        dst_ip,
        src_addr: Some(src_addr),
        dst_addr: Some(dst_addr),
        src_port: u16::from_be_bytes([t[0], t[1]]),
        dst_port: u16::from_be_bytes([t[2], t[3]]),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        window: u16::from_be_bytes([t[14], t[15]]),
        options: t[TCP_HDR_LEN..data_off].to_vec(),
        id,
        label,
        ttl,
        payload: t[data_off..].to_vec(),
    })
}

#[derive(Clone, Copy)]
struct Offer {
    scale: i8, // -1 = none
    sack: bool,
    ts: bool,
}

fn parse_offer(opts: &[u8]) -> Offer {
    let mut o = Offer {
        scale: -1,
        sack: false,
        ts: false,
    };
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            break;
        }
        let n = opts[i + 1] as usize;
        if n < 2 || i + n > opts.len() {
            break;
        }
        if kind == 3 && n == 3 {
            o.scale = opts[i + 2].min(14) as i8;
        } else if kind == 4 && n == 2 {
            o.sack = true;
        } else if kind == 8 && n == 10 {
            o.ts = true;
        }
        i += n;
    }
    o
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Init,
    SynSent,
    SynRcvd,
    Estab,
    Closed,
}

struct EndpointInner {
    st: ConnState,
    snd_seq: u32,
    rcv_seq: u32,
    syn_seq: u32,
    peer: Offer,
    win: u32,
    unread: u32,
    tuned: u32,
    ip_id: u16,
    label: u32,
}

/// Thread-safe dual-stack (IPv4 & IPv6) Fake-TCP connection state machine with OS stack
/// fingerprinting, RFC 5961 RST resistance, and `Cap312` PSH-elision / TLS-record uncoalescing.
pub struct FakeTcpEndpoint {
    local_ip: IpAddr,
    remote_ip: IpAddr,
    local_port: u16,
    remote_port: u16,
    is_server: bool,
    inner: Mutex<EndpointInner>,
}

impl FakeTcpEndpoint {
    pub fn new(
        local_ip: impl Into<IpAddr>,
        local_port: u16,
        remote_ip: impl Into<IpAddr>,
        remote_port: u16,
        isn: u32,
        is_server: bool,
    ) -> Self {
        let label = ((isn.wrapping_mul(2_654_435_769)) >> 12) | 1;
        Self {
            local_ip: local_ip.into(),
            remote_ip: remote_ip.into(),
            local_port,
            remote_port,
            is_server,
            inner: Mutex::new(EndpointInner {
                st: ConnState::Init,
                snd_seq: isn,
                rcv_seq: 0,
                syn_seq: isn,
                peer: Offer {
                    scale: -1,
                    sack: false,
                    ts: false,
                },
                win: 0,
                unread: 0,
                tuned: 0,
                ip_id: ((isn >> 16) as u16) ^ (isn as u16),
                label,
            }),
        }
    }

    #[inline]
    fn mss(&self) -> u16 {
        if self.local_ip.is_ipv6() {
            MSS_V6
        } else {
            MSS_V4
        }
    }

    fn syn_options(&self, st: &EndpointInner) -> Vec<u8> {
        let mss = self.mss();
        if !self.is_server {
            // Windows desktop SYN options: MSS, NOP, WScale=8, NOP, NOP, SACKPerm (12B)
            return vec![
                2,
                4,
                (mss >> 8) as u8,
                (mss & 0xFF) as u8,
                1,
                3,
                3,
                DIALER_SCALE,
                1,
                1,
                4,
                2,
            ];
        }
        let mut o = vec![2, 4, (mss >> 8) as u8, (mss & 0xFF) as u8];
        if st.peer.sack {
            o.extend_from_slice(&[1, 1, 4, 2]);
        }
        if st.peer.scale >= 0 {
            o.extend_from_slice(&[1, 3, 3, LISTENER_SCALE]);
        }
        o
    }

    fn scale(&self, st: &EndpointInner) -> u8 {
        if st.peer.scale < 0 {
            0
        } else if self.is_server {
            LISTENER_SCALE
        } else {
            DIALER_SCALE
        }
    }

    fn window_field(&self, st: &mut EndpointInner, flags: u8) -> u16 {
        if (flags & FLAG_SYN) != 0 {
            return SYN_WINDOW;
        }
        if st.win == 0 {
            st.win = if self.is_server {
                LISTENER_WINDOW
            } else {
                DIALER_WINDOW
            };
        }
        let free = st.win.saturating_sub(st.unread.min(st.win / 4));
        st.unread = 0;
        let s = self.scale(st);
        if s > 0 {
            (free >> s) as u16
        } else {
            free.min(0xFFFF) as u16
        }
    }

    fn arrived(&self, st: &mut EndpointInner, n: u32) {
        if st.win == 0 {
            let _ = self.window_field(st, 0);
        }
        st.unread = st.unread.saturating_add(n);
        st.tuned = st.tuned.saturating_add(n);
        if st.tuned >= st.win / 2 {
            let mut most = if self.is_server {
                LISTENER_MOST
            } else {
                DIALER_MOST
            };
            if self.scale(st) == 0 {
                most = 0xFFFF;
            }
            st.win = st.win.saturating_mul(2).min(most);
            st.tuned = 0;
        }
    }

    fn ident(&self, st: &mut EndpointInner, flags: u8) -> u16 {
        if self.is_server && (flags & FLAG_SYN) != 0 {
            return 0;
        }
        st.ip_id = st.ip_id.wrapping_add(1);
        st.ip_id
    }

    #[inline]
    fn ttl(&self) -> u8 {
        if self.is_server {
            LISTENER_TTL
        } else {
            DIALER_TTL
        }
    }

    fn make_seg(&self, st: &mut EndpointInner, flags: u8, payload: &[u8]) -> Option<Vec<u8>> {
        let window = self.window_field(st, flags);
        let id = self.ident(st, flags);
        let options = if (flags & FLAG_SYN) != 0 {
            self.syn_options(st)
        } else {
            Vec::new()
        };
        let src_ip = match self.local_ip {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => [0u8; 4],
        };
        let dst_ip = match self.remote_ip {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => [0u8; 4],
        };
        build_packet(&FakeTcpSegment {
            src_ip,
            dst_ip,
            src_addr: Some(self.local_ip),
            dst_addr: Some(self.remote_ip),
            src_port: self.local_port,
            dst_port: self.remote_port,
            seq: st.snd_seq,
            ack: st.rcv_seq,
            flags,
            payload: payload.to_vec(),
            options,
            window,
            id,
            label: st.label,
            ttl: self.ttl(),
        })
    }

    /// Dialer: emits a SYN segment while not yet established/closed (idempotent for retries).
    pub fn open(&self) -> Option<Vec<u8>> {
        if self.is_server {
            return None;
        }
        let mut st = self.inner.lock();
        if st.st == ConnState::Estab || st.st == ConnState::Closed {
            return None;
        }
        st.st = ConnState::SynSent;
        st.snd_seq = st.syn_seq;
        self.make_seg(&mut st, FLAG_SYN, &[])
    }

    pub fn established(&self) -> bool {
        self.inner.lock().st == ConnState::Estab
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().st == ConnState::Closed
    }

    /// Wraps one datagram in a `PSH|ACK` segment, advancing `snd_seq` by `data.len()`.
    pub fn seal(&self, data: &[u8]) -> Option<Vec<u8>> {
        let mut st = self.inner.lock();
        if st.st != ConnState::Estab || data.len() > MAX_PAYLOAD {
            return None;
        }
        let pkt = self.make_seg(&mut st, FLAG_PSH | FLAG_ACK, data)?;
        st.snd_seq = st.snd_seq.wrapping_add(data.len() as u32);
        Some(pkt)
    }

    /// Wraps a batch of datagrams into consecutive Fake-TCP segments (`conn.go:seal`).
    /// When `joined == true` (`Cap312` peer supports TLS-record uncoalescing), omits `FLAG_PSH`
    /// on interior complete TLS application-data records (`record_len(d) == d.len()`) so middleboxes
    /// and NICs see authentic TCP burst PSH cadence.
    pub fn seal_run(&self, batch: &[&[u8]], joined: bool) -> Option<Vec<Vec<u8>>> {
        let mut st = self.inner.lock();
        if st.st != ConnState::Estab || batch.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(batch.len());
        let last_idx = batch.len() - 1;
        for (i, d) in batch.iter().enumerate() {
            if d.len() > MAX_PAYLOAD {
                return None;
            }
            let flags = if joined && i < last_idx && record_len(d) == d.len() {
                FLAG_ACK
            } else {
                FLAG_PSH | FLAG_ACK
            };
            let pkt = self.make_seg(&mut st, flags, d)?;
            st.snd_seq = st.snd_seq.wrapping_add(d.len() as u32);
            out.push(pkt);
        }
        Some(out)
    }

    /// Processes an inbound IPv4/IPv6 TCP packet. Returns `(reply_packets_to_send, delivered_payloads)`.
    /// Coalesced TLS application-data records (`Cap312`) are split cleanly along record lengths.
    pub fn on_packet(&self, raw: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let Ok(s) = parse_packet(raw) else {
            return (Vec::new(), Vec::new());
        };
        let mut st = self.inner.lock();

        if (s.flags & FLAG_RST) != 0 {
            return (self.on_reset(&mut st, &s), Vec::new());
        }

        if self.is_server
            && (st.st == ConnState::Init || st.st == ConnState::SynRcvd)
            && (s.flags & FLAG_SYN) != 0
        {
            st.peer = parse_offer(&s.options);
            st.rcv_seq = s.seq.wrapping_add(1);
            st.snd_seq = st.syn_seq;
            st.st = ConnState::SynRcvd;
            let synack = self.make_seg(&mut st, FLAG_SYN | FLAG_ACK, &[]);
            st.snd_seq = st.snd_seq.wrapping_add(1);
            return (synack.into_iter().collect(), Vec::new());
        }

        if !self.is_server
            && st.st == ConnState::SynSent
            && (s.flags & FLAG_SYN) != 0
            && (s.flags & FLAG_ACK) != 0
        {
            st.peer = parse_offer(&s.options);
            st.rcv_seq = s.seq.wrapping_add(1);
            st.snd_seq = st.syn_seq.wrapping_add(1);
            st.st = ConnState::Estab;
            let ack = self.make_seg(&mut st, FLAG_ACK, &[]);
            return (ack.into_iter().collect(), Vec::new());
        }

        if self.is_server && st.st == ConnState::SynRcvd && (s.flags & FLAG_ACK) != 0 {
            st.st = ConnState::Estab;
        }
        if st.st != ConnState::Estab {
            return (Vec::new(), Vec::new());
        }
        let mut deliver = Vec::new();
        if !s.payload.is_empty() {
            let end = s.seq.wrapping_add(s.payload.len() as u32);
            if (end.wrapping_sub(st.rcv_seq) as i32) > 0 {
                st.rcv_seq = end;
            }
            self.arrived(&mut st, s.payload.len() as u32);
            deliver.extend(cut_coalesced(&s.payload));
        }
        (Vec::new(), deliver)
    }

    /// RFC 5961 RST resistance (`conn.go:onReset`).
    fn on_reset(&self, st: &mut EndpointInner, s: &FakeTcpSegment) -> Vec<Vec<u8>> {
        match st.st {
            ConnState::SynSent => {
                if (s.flags & FLAG_ACK) != 0 && s.ack == st.syn_seq.wrapping_add(1) {
                    st.st = ConnState::Closed;
                }
            }
            ConnState::SynRcvd => {
                if s.seq == st.rcv_seq {
                    st.st = ConnState::Closed;
                }
            }
            ConnState::Estab => {
                let win = if st.win == 0 {
                    SYN_WINDOW as u32
                } else {
                    st.win
                };
                let d = s.seq.wrapping_sub(st.rcv_seq);
                if d == 0 {
                    st.st = ConnState::Closed;
                } else if d < win {
                    if let Some(challenge) = self.make_seg(st, FLAG_ACK, &[]) {
                        return vec![challenge];
                    }
                }
            }
            ConnState::Init | ConnState::Closed => {}
        }
        Vec::new()
    }

    /// Emits a `RST|ACK` teardown segment.
    pub fn reset(&self) -> Option<Vec<u8>> {
        let mut st = self.inner.lock();
        self.make_seg(&mut st, FLAG_RST | FLAG_ACK, &[])
    }
}

/// Linux egress IP/TCP normalizer (`stack.go:LinuxLook`).
pub struct LinuxLook {
    inner: Mutex<LinuxLookInner>,
}

struct LinuxLookInner {
    ids: HashMap<(IpAddr, u16, u16), (u16, Instant)>,
    swept: Instant,
}

impl Default for LinuxLook {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxLook {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(LinuxLookInner {
                ids: HashMap::new(),
                swept: Instant::now(),
            }),
        }
    }

    pub fn out(&self, pkt: &[u8]) -> Vec<u8> {
        let Ok(mut s) = parse_packet(pkt) else {
            return pkt.to_vec();
        };
        let now = Instant::now();
        let dst = s.effective_dst();
        let mss = if dst.is_ipv6() { MSS_V6 } else { MSS_V4 };
        let key = (dst, s.src_port, s.dst_port);
        {
            let mut st = self.inner.lock();
            if now.saturating_duration_since(st.swept) > Duration::from_secs(60) {
                st.ids
                    .retain(|_, (_, at)| now.saturating_duration_since(*at) <= Duration::from_secs(300));
                st.swept = now;
            }
            if (s.flags & FLAG_SYN) != 0 {
                s.id = 0;
                s.window = if parse_offer(&s.options).ts {
                    (65535 / (mss - 12)) * (mss - 12)
                } else {
                    SYN_WINDOW
                };
                st.ids.remove(&key);
            } else {
                let entry = st.ids.entry(key).or_insert_with(|| {
                    let mut b = [0u8; 2];
                    rand::thread_rng().fill_bytes(&mut b);
                    (u16::from_be_bytes(b), now)
                });
                s.id = entry.0;
                entry.0 = entry.0.wrapping_add(1);
                entry.1 = now;
            }
        }
        build_packet(&s).unwrap_or_else(|| pkt.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faketcp_handshake_fingerprint_data_and_rfc5961_rst() {
        let cli_ip = [10, 0, 0, 2];
        let srv_ip = [198, 51, 100, 10];
        let cli = FakeTcpEndpoint::new(cli_ip, 54321, srv_ip, 15301, 0x1020_3040, false);
        let srv = FakeTcpEndpoint::new(srv_ip, 15301, cli_ip, 54321, 0x5060_7080, true);

        // 1. SYN carries Windows desktop fingerprint (TTL=128, win=64240, 12B options, no timestamps)
        let syn = cli.open().expect("SYN");
        let parsed_syn = parse_packet(&syn).unwrap();
        assert_eq!(parsed_syn.ttl, 128);
        assert_eq!(parsed_syn.window, 64240);
        assert_eq!(parsed_syn.flags, FLAG_SYN);
        assert_eq!(parsed_syn.options, vec![2, 4, 5, 180, 1, 3, 3, 8, 1, 1, 4, 2]);
        assert!(!cli.established());

        // 2. Server SYN-ACK carries Linux fingerprint (TTL=64, ipID=0, win=64240)
        let (synacks, del0) = srv.on_packet(&syn);
        assert!(del0.is_empty());
        assert_eq!(synacks.len(), 1);
        let parsed_sa = parse_packet(&synacks[0]).unwrap();
        assert_eq!(parsed_sa.ttl, 64);
        assert_eq!(parsed_sa.id, 0);
        assert_eq!(parsed_sa.flags, FLAG_SYN | FLAG_ACK);

        // 3. Client completes handshake with ACK
        let (acks, del1) = cli.on_packet(&synacks[0]);
        assert!(del1.is_empty());
        assert!(cli.established());
        let (rep2, del2) = srv.on_packet(&acks[0]);
        assert!(rep2.is_empty() && del2.is_empty());
        assert!(srv.established());

        // 4. Data segment PSH|ACK + 20B TCP header (no options)
        let data_pkt = cli.seal(b"hello-faketcp").unwrap();
        let parsed_d = parse_packet(&data_pkt).unwrap();
        assert!(parsed_d.options.is_empty());
        assert_eq!(parsed_d.flags, FLAG_PSH | FLAG_ACK);
        let (_, delivered) = srv.on_packet(&data_pkt);
        assert_eq!(delivered, vec![b"hello-faketcp".to_vec()]);

        // 5. Cap312 PSH-elision on interior TLS records + coalesced RX record splitting
        let mut r1 = vec![0x17, 0x03, 0x03, 0x00, 0x04];
        r1.extend_from_slice(b"AAAA");
        let mut r2 = vec![0x17, 0x03, 0x03, 0x00, 0x05];
        r2.extend_from_slice(b"BBBBB");
        let run = cli.seal_run(&[&r1, &r2], true).unwrap();
        assert_eq!(parse_packet(&run[0]).unwrap().flags, FLAG_ACK);
        assert_eq!(parse_packet(&run[1]).unwrap().flags, FLAG_PSH | FLAG_ACK);

        let mut coalesced = r1.clone();
        coalesced.extend_from_slice(&r2);
        let coal_pkt = cli.seal(&coalesced).unwrap();
        let (_, split_rx) = srv.on_packet(&coal_pkt);
        assert_eq!(split_rx, vec![r1, r2]);

        // 6. RFC 5961 RST resistance:
        let oow_rst = build_packet(&FakeTcpSegment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_addr: None,
            dst_addr: None,
            src_port: 15301,
            dst_port: 54321,
            seq: 0x5060_7081u32.wrapping_add(1_000_000),
            ack: 0,
            flags: FLAG_RST,
            payload: Vec::new(),
            options: Vec::new(),
            window: 0,
            id: 1,
            label: 0,
            ttl: 64,
        })
        .unwrap();
        let (r_oow, _) = cli.on_packet(&oow_rst);
        assert!(r_oow.is_empty());
        assert!(cli.established());

        let inw_rst = build_packet(&FakeTcpSegment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_addr: None,
            dst_addr: None,
            src_port: 15301,
            dst_port: 54321,
            seq: 0x5060_7081u32.wrapping_add(100),
            ack: 0,
            flags: FLAG_RST,
            payload: Vec::new(),
            options: Vec::new(),
            window: 0,
            id: 2,
            label: 0,
            ttl: 64,
        })
        .unwrap();
        let (r_inw, _) = cli.on_packet(&inw_rst);
        assert_eq!(r_inw.len(), 1);
        assert_eq!(parse_packet(&r_inw[0]).unwrap().flags, FLAG_ACK);
        assert!(cli.established());

        let exact_rst = build_packet(&FakeTcpSegment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_addr: None,
            dst_addr: None,
            src_port: 15301,
            dst_port: 54321,
            seq: 0x5060_7081,
            ack: 0,
            flags: FLAG_RST,
            payload: Vec::new(),
            options: Vec::new(),
            window: 0,
            id: 3,
            label: 0,
            ttl: 64,
        })
        .unwrap();
        let (r_ex, _) = cli.on_packet(&exact_rst);
        assert!(r_ex.is_empty());
        assert!(cli.is_closed());
    }

    #[test]
    fn faketcp_ipv6_handshake_and_data_roundtrip() {
        let cli_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let srv_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let cli = FakeTcpEndpoint::new(cli_ip, 51000, srv_ip, 443, 0xAA55_1234, false);
        let srv = FakeTcpEndpoint::new(srv_ip, 443, cli_ip, 51000, 0xBB66_5678, true);

        let syn = cli.open().expect("v6 SYN");
        assert_eq!(syn[0] >> 4, 6);
        let psyn = parse_packet(&syn).unwrap();
        assert_eq!(psyn.effective_src(), cli_ip);
        assert_eq!(psyn.effective_dst(), srv_ip);
        assert_eq!(psyn.options[0..4], [2, 4, (MSS_V6 >> 8) as u8, (MSS_V6 & 0xFF) as u8]);
        assert!(psyn.label != 0);

        let (synacks, _) = srv.on_packet(&syn);
        assert_eq!(synacks.len(), 1);
        let (acks, _) = cli.on_packet(&synacks[0]);
        assert!(cli.established());
        let _ = srv.on_packet(&acks[0]);
        assert!(srv.established());

        let d = cli.seal(b"hello-v6-faketcp").unwrap();
        let (_, rx) = srv.on_packet(&d);
        assert_eq!(rx, vec![b"hello-v6-faketcp".to_vec()]);
    }
}
