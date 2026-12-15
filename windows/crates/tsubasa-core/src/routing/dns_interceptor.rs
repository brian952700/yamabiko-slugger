use crate::routing::SplitRules;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    qname: String,
    qtype: u16,
}

struct CacheEntry {
    dns_payload: Vec<u8>,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PendingKey {
    src_ip: u32,
    src_port: u16,
    tx_id: u16,
}

struct PendingQuery {
    qname: String,
    qtype: u16,
    created_at: Instant,
    resolved: bool,
    domestic_finished: bool,
    buffered_remote_dns: Option<Vec<u8>>,
}

struct State {
    stopped: bool,
    cache: HashMap<CacheKey, CacheEntry>,
    pending: HashMap<PendingKey, PendingQuery>,
}

/// Pure Rust Layer-3 UDP:53 Smart-DNS interceptor for TUN-based Rule Mode.
/// - Direct domains (`*.cn` + curated list) -> direct UDP query to domestic DNS (`223.5.5.5` / `119.29.29.29`).
/// - Unknown `A` domains -> concurrent race between domestic DNS and in-band tunnel DNS (`1.1.1.1`):
///   only accepts domestic response when `RCODE == 0` and ALL A-record answers are strict public direct IPv4s.
/// - `AAAA` queries -> instant empty `NOERROR` reply to prevent IPv6 leaks/stalls on IPv4-only tunnels.
pub struct PacketDNSInterceptor {
    virtual_dns_ip: u32,
    remote_dns_ip: u32,
    domestic_dns_ips: Vec<Ipv4Addr>,
    rt: tokio::runtime::Handle,
    send_to_tunnel: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    deliver_to_tun: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    state: Arc<Mutex<State>>,
}

impl PacketDNSInterceptor {
    const MAX_CACHE: usize = 512;
    const MAX_PENDING: usize = 256;

    pub fn new(
        virtual_dns: Ipv4Addr,
        remote_dns: Ipv4Addr,
        rt: tokio::runtime::Handle,
        send_to_tunnel: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        deliver_to_tun: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    ) -> Arc<Self> {
        let domestic_dns_ips = SplitRules::DOMESTIC_DNS_SERVERS
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
        Arc::new(Self {
            virtual_dns_ip: u32::from(virtual_dns),
            remote_dns_ip: u32::from(remote_dns),
            domestic_dns_ips,
            rt,
            send_to_tunnel,
            deliver_to_tun,
            state: Arc::new(Mutex::new(State {
                stopped: false,
                cache: HashMap::new(),
                pending: HashMap::new(),
            })),
        })
    }

    pub fn stop(&self) {
        let mut st = self.state.lock();
        st.stopped = true;
        st.pending.clear();
        st.cache.clear();
    }

    pub fn intercept_outbound(self: &Arc<Self>, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        if self.state.lock().stopped {
            return packets;
        }
        let mut passthrough = Vec::with_capacity(packets.len());
        for pkt in packets {
            if self.is_virtual_dns_query(&pkt) {
                self.handle_outbound_dns(&pkt);
            } else {
                passthrough.push(pkt);
            }
        }
        passthrough
    }

    pub fn intercept_inbound(self: &Arc<Self>, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        if self.state.lock().stopped {
            return packets;
        }
        let mut out = Vec::with_capacity(packets.len());
        for pkt in packets {
            match self.handle_inbound_maybe_dns(&pkt) {
                InboundAction::PassThrough => out.push(pkt),
                InboundAction::Deliver(rewritten) => out.push(rewritten),
                InboundAction::Drop => {}
            }
        }
        out
    }

    fn is_virtual_dns_query(&self, pkt: &[u8]) -> bool {
        if pkt.len() < 40 {
            return false;
        }
        if (pkt[0] >> 4) != 4 || pkt[9] != 17 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return false;
        }
        let dst_ip = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        if dst_ip != self.virtual_dns_ip {
            return false;
        }
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        dst_port == 53
    }

    fn handle_outbound_dns(self: &Arc<Self>, pkt: &[u8]) {
        let Some((src_ip, src_port, _dst_ip, _dst_port, dns)) = Self::parse_ipv4_udp(pkt) else {
            return;
        };
        if dns.len() < 12 {
            return;
        }
        let tx_id = u16::from_be_bytes([dns[0], dns[1]]);
        let Some((qname, qtype)) = Self::parse_dns_question(dns) else {
            self.forward_in_band_to_remote(src_ip, src_port, tx_id, String::new(), 0, dns, false);
            return;
        };

        // Fast empty NOERROR for AAAA (avoid IPv6 leaks/stalls on IPv4-only tunnel).
        if qtype == 28 {
            if let Some(empty) = Self::build_empty_noerror(dns) {
                let ip = Self::build_ipv4_udp(self.virtual_dns_ip, 53, src_ip, src_port, &empty);
                (self.deliver_to_tun)(vec![ip]);
            }
            return;
        }

        // Check in-memory cache first.
        let ckey = CacheKey {
            qname: qname.clone(),
            qtype,
        };
        let cached = {
            let mut st = self.state.lock();
            if let Some(entry) = st.cache.get(&ckey) {
                if Instant::now() < entry.expires_at {
                    Some(entry.dns_payload.clone())
                } else {
                    st.cache.remove(&ckey);
                    None
                }
            } else {
                None
            }
        };
        if let Some(mut resp) = cached {
            if resp.len() >= 2 {
                resp[0] = (tx_id >> 8) as u8;
                resp[1] = (tx_id & 0xFF) as u8;
                let ip = Self::build_ipv4_udp(self.virtual_dns_ip, 53, src_ip, src_port, &resp);
                (self.deliver_to_tun)(vec![ip]);
                return;
            }
        }

        // Fast-path known direct domains -> domestic DNS only (fallback to tunnel if domestic fails).
        if SplitRules::shared().is_direct_domain(&qname) {
            let me = Arc::clone(self);
            let dns_vec = dns.to_vec();
            let qn = qname.clone();
            self.rt.spawn(async move {
                if let Some(resp) = me.query_domestic_dns(&dns_vec).await {
                    me.cache_answer(&qn, qtype, &resp);
                    let ip = Self::build_ipv4_udp(me.virtual_dns_ip, 53, src_ip, src_port, &resp);
                    (me.deliver_to_tun)(vec![ip]);
                } else {
                    me.forward_in_band_to_remote(src_ip, src_port, tx_id, qn, qtype, &dns_vec, false);
                }
            });
            return;
        }

        // Non-A queries (HTTPS/SVCB/TXT/SRV/etc.) go straight through tunnel.
        if qtype != 1 {
            self.forward_in_band_to_remote(src_ip, src_port, tx_id, qname, qtype, dns, false);
            return;
        }

        // Unknown A domain: concurrent race between domestic DNS and in-band tunnel DNS.
        self.forward_in_band_to_remote(src_ip, src_port, tx_id, qname.clone(), qtype, dns, true);
        let me = Arc::clone(self);
        let dns_vec = dns.to_vec();
        let pkey = PendingKey {
            src_ip,
            src_port,
            tx_id,
        };
        self.rt.spawn(async move {
            let dom_resp = me.query_domestic_dns(&dns_vec).await;
            let accept_dom = dom_resp
                .as_deref()
                .is_some_and(Self::is_clean_direct_a_response);

            let to_deliver: Option<Vec<u8>> = {
                let mut st = me.state.lock();
                if st.stopped {
                    return;
                }
                let Some(pq) = st.pending.get_mut(&pkey) else {
                    return;
                };
                if pq.resolved {
                    return;
                }
                if accept_dom {
                    pq.resolved = true;
                    st.pending.remove(&pkey);
                    dom_resp
                } else {
                    pq.domestic_finished = true;
                    if let Some(rem) = pq.buffered_remote_dns.take() {
                        pq.resolved = true;
                        st.pending.remove(&pkey);
                        Some(rem)
                    } else {
                        None
                    }
                }
            };

            if let Some(resp) = to_deliver {
                me.cache_answer(&qname, qtype, &resp);
                let ip = Self::build_ipv4_udp(me.virtual_dns_ip, 53, src_ip, src_port, &resp);
                (me.deliver_to_tun)(vec![ip]);
            }
        });
    }

    fn forward_in_band_to_remote(
        &self,
        src_ip: u32,
        src_port: u16,
        tx_id: u16,
        qname: String,
        qtype: u16,
        dns: &[u8],
        wait_for_domestic: bool,
    ) {
        let pkey = PendingKey {
            src_ip,
            src_port,
            tx_id,
        };
        {
            let mut st = self.state.lock();
            if st.stopped {
                return;
            }
            if st.pending.len() >= Self::MAX_PENDING {
                let cutoff = Instant::now() - Duration::from_secs(6);
                st.pending.retain(|_, v| v.created_at > cutoff);
            }
            st.pending.insert(
                pkey,
                PendingQuery {
                    qname,
                    qtype,
                    created_at: Instant::now(),
                    resolved: false,
                    domestic_finished: !wait_for_domestic,
                    buffered_remote_dns: None,
                },
            );
        }
        let nat_pkt = Self::build_ipv4_udp(src_ip, src_port, self.remote_dns_ip, 53, dns);
        (self.send_to_tunnel)(nat_pkt);
    }

    fn handle_inbound_maybe_dns(&self, pkt: &[u8]) -> InboundAction {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
            return InboundAction::PassThrough;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return InboundAction::PassThrough;
        }
        let src_ip = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        if src_ip != self.remote_dns_ip {
            return InboundAction::PassThrough;
        }
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        if src_port != 53 {
            return InboundAction::PassThrough;
        }
        let Some((_s, _sp, dst_ip, dst_port, dns)) = Self::parse_ipv4_udp(pkt) else {
            return InboundAction::PassThrough;
        };
        if dns.len() < 12 {
            return InboundAction::PassThrough;
        }
        let tx_id = u16::from_be_bytes([dns[0], dns[1]]);
        let pkey = PendingKey {
            src_ip: dst_ip,
            src_port: dst_port,
            tx_id,
        };

        let decision = {
            let mut st = self.state.lock();
            let Some(pq) = st.pending.get_mut(&pkey) else {
                return InboundAction::PassThrough;
            };
            if pq.resolved {
                st.pending.remove(&pkey);
                return InboundAction::Drop;
            }
            if pq.domestic_finished {
                let qn = pq.qname.clone();
                let qt = pq.qtype;
                pq.resolved = true;
                st.pending.remove(&pkey);
                Some((qn, qt))
            } else {
                // Buffer remote reply briefly until domestic finishes (<= ~600ms timeout)
                // so a fast clean CN response can still win; if domestic takes too long, deliver immediately.
                if pq.created_at.elapsed() > Duration::from_millis(350) {
                    let qn = pq.qname.clone();
                    let qt = pq.qtype;
                    pq.resolved = true;
                    st.pending.remove(&pkey);
                    Some((qn, qt))
                } else {
                    pq.buffered_remote_dns = Some(dns.to_vec());
                    return InboundAction::Drop;
                }
            }
        };

        if let Some((qn, qt)) = decision {
            if !qn.is_empty() {
                self.cache_answer(&qn, qt, dns);
            }
            let rewritten = Self::build_ipv4_udp(self.virtual_dns_ip, 53, dst_ip, dst_port, dns);
            return InboundAction::Deliver(rewritten);
        }
        InboundAction::Drop
    }

    async fn query_domestic_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        let sock = tokio::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            .await
            .ok()?;
        let mut buf = [0u8; 2048];
        for &server in &self.domestic_dns_ips {
            let target = SocketAddrV4::new(server, 53);
            if sock.send_to(query, target).await.is_err() {
                continue;
            }
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(700), sock.recv_from(&mut buf)).await
            {
                if n >= 12 && buf[0] == query[0] && buf[1] == query[1] {
                    return Some(buf[..n].to_vec());
                }
            }
        }
        None
    }

    fn cache_answer(&self, qname: &str, qtype: u16, dns: &[u8]) {
        if dns.len() < 12 || (dns[3] & 0x0F) != 0 {
            return;
        }
        let mut st = self.state.lock();
        if st.cache.len() >= Self::MAX_CACHE {
            let now = Instant::now();
            st.cache.retain(|_, v| v.expires_at > now);
            if st.cache.len() >= Self::MAX_CACHE {
                st.cache.clear();
            }
        }
        st.cache.insert(
            CacheKey {
                qname: qname.to_string(),
                qtype,
            },
            CacheEntry {
                dns_payload: dns.to_vec(),
                expires_at: Instant::now() + Duration::from_secs(120),
            },
        );
    }

    pub fn parse_dns_question(dns: &[u8]) -> Option<(String, u16)> {
        if dns.len() < 12 {
            return None;
        }
        let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
        if qdcount == 0 {
            return None;
        }
        let mut off = 12usize;
        let mut labels = Vec::new();
        while off < dns.len() {
            let len = dns[off] as usize;
            off += 1;
            if len == 0 {
                break;
            }
            if (len & 0xC0) != 0 || off + len > dns.len() {
                return None;
            }
            let lbl = std::str::from_utf8(&dns[off..off + len]).ok()?;
            labels.push(lbl.to_ascii_lowercase());
            off += len;
        }
        if off + 4 > dns.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        Some((labels.join("."), qtype))
    }

    /// Returns true iff DNS response has RCODE==0, >= 1 `A` answer, and EVERY `A` IP is a strict public direct IPv4.
    pub fn is_clean_direct_a_response(dns: &[u8]) -> bool {
        if dns.len() < 12 || (dns[3] & 0x0F) != 0 {
            return false;
        }
        let qdcount = u16::from_be_bytes([dns[4], dns[5]]) as usize;
        let ancount = u16::from_be_bytes([dns[6], dns[7]]) as usize;
        if ancount == 0 {
            return false;
        }
        let mut off = 12usize;
        for _ in 0..qdcount {
            let Some(next) = Self::skip_dns_name(dns, off) else {
                return false;
            };
            off = next + 4;
            if off > dns.len() {
                return false;
            }
        }
        let rules = SplitRules::shared();
        let mut a_count = 0usize;
        for _ in 0..ancount {
            let Some(next) = Self::skip_dns_name(dns, off) else {
                return false;
            };
            if next + 10 > dns.len() {
                return false;
            }
            let rtype = u16::from_be_bytes([dns[next], dns[next + 1]]);
            let rdlen = u16::from_be_bytes([dns[next + 8], dns[next + 9]]) as usize;
            let rdata_start = next + 10;
            if rdata_start + rdlen > dns.len() {
                return false;
            }
            if rtype == 1 && rdlen == 4 {
                let ip = u32::from_be_bytes([
                    dns[rdata_start],
                    dns[rdata_start + 1],
                    dns[rdata_start + 2],
                    dns[rdata_start + 3],
                ]);
                if !rules.is_direct_public_ipv4(ip) {
                    return false;
                }
                a_count += 1;
            }
            off = rdata_start + rdlen;
        }
        a_count > 0
    }

    fn skip_dns_name(dns: &[u8], mut off: usize) -> Option<usize> {
        let mut hops = 0;
        while off < dns.len() && hops < 64 {
            let b = dns[off];
            if b == 0 {
                return Some(off + 1);
            }
            if (b & 0xC0) == 0xC0 {
                return if off + 2 <= dns.len() {
                    Some(off + 2)
                } else {
                    None
                };
            }
            off += 1 + (b as usize);
            hops += 1;
        }
        None
    }

    fn build_empty_noerror(query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let end_q = Self::skip_dns_name(query, 12)? + 4;
        if end_q > query.len() {
            return None;
        }
        let mut out = Vec::with_capacity(end_q);
        out.extend_from_slice(&query[0..end_q]);
        out[2] = 0x81; // QR=1, RD=1
        out[3] = 0x80; // RA=1, RCODE=0
        out[4..6].copy_from_slice(&1u16.to_be_bytes());
        out[6..12].fill(0);
        Some(out)
    }

    fn parse_ipv4_udp(pkt: &[u8]) -> Option<(u32, u16, u32, u16, &[u8])> {
        if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 {
            return None;
        }
        let src_ip = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        let dst_ip = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
        if udp_len < 8 || ihl + udp_len > pkt.len() {
            return None;
        }
        Some((src_ip, src_port, dst_ip, dst_port, &pkt[ihl + 8..ihl + udp_len]))
    }

    pub fn build_ipv4_udp(
        src_ip: u32,
        src_port: u16,
        dst_ip: u32,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6] = 0x40; // DF
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip.to_be_bytes());
        pkt[16..20].copy_from_slice(&dst_ip.to_be_bytes());
        let ip_csum = internet_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);

        let udp_csum = udp_checksum(src_ip, dst_ip, &pkt[20..]);
        pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
        pkt
    }
}

enum InboundAction {
    PassThrough,
    Deliver(Vec<u8>),
    Drop,
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum(src_ip: u32, dst_ip: u32, udp_seg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += (src_ip >> 16) + (src_ip & 0xFFFF);
    sum += (dst_ip >> 16) + (dst_ip & 0xFFFF);
    sum += 17u32;
    sum += udp_seg.len() as u32;
    let mut i = 0;
    while i + 1 < udp_seg.len() {
        sum += u16::from_be_bytes([udp_seg[i], udp_seg[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_seg.len() {
        sum += (udp_seg[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xFFFF } else { res }
}
