// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Syscall-free IPv4+TCP framing, one's-complement checksums, Windows desktop / Linux server
//! stack fingerprinting, RFC 5961 RST resistance, and per-connection `FakeTcpEndpoint` state
//! machine (`internal/faketcp/{faketcp,conn,stack}.go`).

use parking_lot::Mutex;
use rand::RngCore;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const FLAG_FIN: u8 = 1 << 0;
pub const FLAG_SYN: u8 = 1 << 1;
pub const FLAG_RST: u8 = 1 << 2;
pub const FLAG_PSH: u8 = 1 << 3;
pub const FLAG_ACK: u8 = 1 << 4;

pub const IPV4_HDR_LEN: usize = 20;
pub const TCP_HDR_LEN: usize = 20;
pub const HDR_OVERHEAD: usize = IPV4_HDR_LEN + TCP_HDR_LEN; // 40 (+12 vs IPv4+UDP)
pub const MAX_PAYLOAD: usize = 0xFFFF - HDR_OVERHEAD; // 65495

const MSS: u16 = 1460;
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
    #[error("faketcp: not an IPv4/TCP packet")]
    NotTcp,
    #[error("faketcp: bad TCP checksum")]
    BadChecksum,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeTcpSegment {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
    pub options: Vec<u8>,
    pub window: u16,
    pub id: u16,
    pub ttl: u8,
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
/// When `tcp` already contains the transmitted checksum and `payload` is empty, returns `0` iff valid.
pub fn tcp_checksum(src: [u8; 4], dst: [u8; 4], tcp: &[u8], payload: &[u8]) -> u16 {
    let tcp_len = tcp.len() + payload.len();
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    // Note: `tcp` is always even length when building (header is multiple of 4 bytes).
    let s = add_sum(add_sum(add_sum(0, &pseudo), tcp), payload);
    finish_sum(s)
}

/// Marshals a complete IPv4+TCP packet with both IPv4 header and TCP checksums.
pub fn build_packet(s: &FakeTcpSegment) -> Option<Vec<u8>> {
    if !s.options.len().is_multiple_of(4) || s.options.len() > 40 {
        return None;
    }
    let hdr = TCP_HDR_LEN + s.options.len();
    let total = IPV4_HDR_LEN + hdr + s.payload.len();
    if total > 0xFFFF {
        return None;
    }
    let mut b = vec![0u8; total];

    // IPv4 header
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    b[4..6].copy_from_slice(&s.id.to_be_bytes());
    b[6] = 0x40; // Don't Fragment
    b[8] = s.ttl;
    b[9] = 6; // TCP
    b[12..16].copy_from_slice(&s.src_ip);
    b[16..20].copy_from_slice(&s.dst_ip);
    let ip_csum = internet_checksum(&b[..IPV4_HDR_LEN]);
    b[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // TCP header
    let t = &mut b[IPV4_HDR_LEN..];
    t[0..2].copy_from_slice(&s.src_port.to_be_bytes());
    t[2..4].copy_from_slice(&s.dst_port.to_be_bytes());
    t[4..8].copy_from_slice(&s.seq.to_be_bytes());
    t[8..12].copy_from_slice(&s.ack.to_be_bytes());
    t[12] = ((hdr / 4) as u8) << 4;
    t[13] = s.flags;
    t[14..16].copy_from_slice(&s.window.to_be_bytes());
    t[TCP_HDR_LEN..hdr].copy_from_slice(&s.options);
    t[hdr..].copy_from_slice(&s.payload);
    let tcp_csum = tcp_checksum(s.src_ip, s.dst_ip, &t[..hdr], &s.payload);
    t[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    Some(b)
}

/// Decodes an IPv4+TCP packet and verifies its TCP checksum.
pub fn parse_packet(b: &[u8]) -> Result<FakeTcpSegment, FakeTcpError> {
    if b.len() < IPV4_HDR_LEN {
        return Err(FakeTcpError::Short);
    }
    if (b[0] >> 4) != 4 || b[9] != 6 {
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
    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&b[12..16]);
    dst_ip.copy_from_slice(&b[16..20]);

    let t = &b[ihl..total];
    let data_off = ((t[12] >> 4) as usize) * 4;
    if data_off < TCP_HDR_LEN || data_off > t.len() {
        return Err(FakeTcpError::Short);
    }
    if tcp_checksum(src_ip, dst_ip, t, &[]) != 0 {
        return Err(FakeTcpError::BadChecksum);
    }

    Ok(FakeTcpSegment {
        src_ip,
        dst_ip,
        src_port: u16::from_be_bytes([t[0], t[1]]),
        dst_port: u16::from_be_bytes([t[2], t[3]]),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        window: u16::from_be_bytes([t[14], t[15]]),
        options: t[TCP_HDR_LEN..data_off].to_vec(),
        id: u16::from_be_bytes([b[4], b[5]]),
        ttl: b[8],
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
}

/// Thread-safe Fake-TCP connection state machine with OS stack fingerprinting and RFC 5961
/// RST resistance (`faketcp.Endpoint`).
pub struct FakeTcpEndpoint {
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    local_port: u16,
    remote_port: u16,
    is_server: bool,
    inner: Mutex<EndpointInner>,
}

impl FakeTcpEndpoint {
    pub fn new(
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        isn: u32,
        is_server: bool,
    ) -> Self {
        Self {
            local_ip,
            remote_ip,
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
            }),
        }
    }

    fn syn_options(&self, st: &EndpointInner) -> Vec<u8> {
        if !self.is_server {
            // Windows desktop SYN options: MSS=1460, NOP, WScale=8, NOP, NOP, SACKPerm (12B)
            return vec![
                2,
                4,
                (MSS >> 8) as u8,
                (MSS & 0xFF) as u8,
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
        let mut o = vec![2, 4, (MSS >> 8) as u8, (MSS & 0xFF) as u8];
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
        build_packet(&FakeTcpSegment {
            src_ip: self.local_ip,
            dst_ip: self.remote_ip,
            src_port: self.local_port,
            dst_port: self.remote_port,
            seq: st.snd_seq,
            ack: st.rcv_seq,
            flags,
            payload: payload.to_vec(),
            options,
            window,
            id,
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

    /// Processes an inbound IPv4/TCP packet. Returns `(reply_packets_to_send, delivered_payloads)`.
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
            deliver.push(s.payload);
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
    ids: HashMap<([u8; 4], u16, u16), (u16, Instant)>,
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
        let key = (s.dst_ip, s.src_port, s.dst_port);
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
                    (65535 / (MSS - 12)) * (MSS - 12)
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

        // 5. RFC 5961 RST resistance:
        //    (a) out-of-window RST -> dropped silently, stays established
        let oow_rst = build_packet(&FakeTcpSegment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_port: 15301,
            dst_port: 54321,
            seq: 0x5060_7081u32.wrapping_add(1_000_000),
            ack: 0,
            flags: FLAG_RST,
            payload: Vec::new(),
            options: Vec::new(),
            window: 0,
            id: 1,
            ttl: 64,
        })
        .unwrap();
        let (r_oow, _) = cli.on_packet(&oow_rst);
        assert!(r_oow.is_empty());
        assert!(cli.established());

        //    (b) in-window off-seq RST -> challenge ACK, stays established
        let inw_rst = build_packet(&FakeTcpSegment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_port: 15301,
            dst_port: 54321,
            seq: 0x5060_7081u32.wrapping_add(100),
            ack: 0,
            flags: FLAG_RST,
            payload: Vec::new(),
            options: Vec::new(),
            window: 0,
            id: 2,
            ttl: 64,
        })
        .unwrap();
        let (r_inw, _) = cli.on_packet(&inw_rst);
        assert_eq!(r_inw.len(), 1);
        assert_eq!(parse_packet(&r_inw[0]).unwrap().flags, FLAG_ACK);
        assert!(cli.established());

        //    (c) exact rcv_seq RST -> closes endpoint
        let exact_rst = build_packet(&FakeTcpSegment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_port: 15301,
            dst_port: 54321,
            seq: 0x5060_7081,
            ack: 0,
            flags: FLAG_RST,
            payload: Vec::new(),
            options: Vec::new(),
            window: 0,
            id: 3,
            ttl: 64,
        })
        .unwrap();
        let (r_ex, _) = cli.on_packet(&exact_rst);
        assert!(r_ex.is_empty());
        assert!(cli.is_closed());
    }
}
