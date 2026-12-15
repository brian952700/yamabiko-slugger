use crate::netstack::UserspaceNetStack;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tsubasa_core::{PacketDNSInterceptor, SplitRules};

#[derive(Clone)]
struct DnsCacheEntry {
    ip: Ipv4Addr,
    direct: bool,
    expires_at: Instant,
}

struct ProxyState {
    rule_mode: bool,
    remote_dns: Vec<Ipv4Addr>,
    netstack: Option<Arc<UserspaceNetStack>>,
    cache: HashMap<String, DnsCacheEntry>,
    stop_notify: Option<Arc<Notify>>,
}

/// Pure Rust mixed SOCKS5 + HTTP/HTTPS CONNECT proxy with Rule Mode Smart-DNS.
/// Direct traffic bypasses straight to OS TCP; remote traffic flows over `UserspaceNetStack` -> `TsubasaEngine`.
pub struct LocalProxyServer {
    state: Arc<Mutex<ProxyState>>,
    running: Arc<AtomicBool>,
}

impl LocalProxyServer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(ProxyState {
                rule_mode: true,
                remote_dns: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
                netstack: None,
                cache: HashMap::new(),
                stop_notify: None,
            })),
            running: Arc::new(AtomicBool::new(false)),
        })
    }

    pub async fn start(
        self: &Arc<Self>,
        ports: &[u16],
        netstack: Arc<UserspaceNetStack>,
        dns_servers: &[String],
        rule_mode: bool,
        rt: &tokio::runtime::Handle,
    ) -> Result<(), String> {
        self.stop();

        let mut unique_ports: Vec<u16> = ports.iter().copied().filter(|&p| p > 0).collect();
        unique_ports.sort_unstable();
        unique_ports.dedup();
        if unique_ports.is_empty() {
            unique_ports = vec![1080, 1081];
        }

        let mut listeners = Vec::with_capacity(unique_ports.len());
        for p in unique_ports {
            let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, p))
                .await
                .map_err(|e| format!("代理端口 127.0.0.1:{p} 监听失败: {e}"))?;
            listeners.push(l);
        }

        let parsed_dns: Vec<Ipv4Addr> = dns_servers
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
        let stop_sig = Arc::new(Notify::new());
        {
            let mut st = self.state.lock();
            st.rule_mode = rule_mode;
            st.remote_dns = if parsed_dns.is_empty() {
                vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
            } else {
                parsed_dns
            };
            st.netstack = Some(netstack);
            st.cache.clear();
            st.stop_notify = Some(Arc::clone(&stop_sig));
        }
        self.running.store(true, Ordering::Release);

        for listener in listeners {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            let rt_h = rt.clone();
            rt.spawn(async move {
                loop {
                    tokio::select! {
                        res = listener.accept() => {
                            match res {
                                Ok((sock, _)) => {
                                    let _ = sock.set_nodelay(true);
                                    let me_c = Arc::clone(&me);
                                    rt_h.spawn(async move {
                                        me_c.handle_client(sock).await;
                                    });
                                }
                                Err(_) => break,
                            }
                        }
                        _ = stop.notified() => break,
                    }
                }
            });
        }
        Ok(())
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        let sig = {
            let mut st = self.state.lock();
            st.netstack = None;
            st.cache.clear();
            st.stop_notify.take()
        };
        if let Some(s) = sig {
            s.notify_waiters();
        }
    }

    pub fn set_rule_mode(&self, enabled: bool) {
        let mut st = self.state.lock();
        st.rule_mode = enabled;
        st.cache.clear();
    }

    async fn handle_client(self: &Arc<Self>, mut client: TcpStream) {
        let mut first = [0u8; 1];
        if client.read_exact(&mut first).await.is_err() {
            return;
        }
        if first[0] == 0x05 {
            self.handle_socks5(client).await;
        } else {
            self.handle_http(client, first[0]).await;
        }
    }

    async fn handle_socks5(self: &Arc<Self>, mut client: TcpStream) {
        let mut nmethods = [0u8; 1];
        if client.read_exact(&mut nmethods).await.is_err() {
            return;
        }
        let mut methods = vec![0u8; nmethods[0] as usize];
        if client.read_exact(&mut methods).await.is_err() {
            return;
        }
        if client.write_all(&[0x05, 0x00]).await.is_err() {
            return;
        }

        let mut hdr = [0u8; 4];
        if client.read_exact(&mut hdr).await.is_err() {
            return;
        }
        if hdr[0] != 0x05 || hdr[1] != 0x01 {
            let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
        }
        let host = match hdr[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                if client.read_exact(&mut ip).await.is_err() {
                    return;
                }
                Ipv4Addr::from(ip).to_string()
            }
            0x03 => {
                let mut len = [0u8; 1];
                if client.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut dom = vec![0u8; len[0] as usize];
                if client.read_exact(&mut dom).await.is_err() {
                    return;
                }
                match String::from_utf8(dom) {
                    Ok(s) => s,
                    Err(_) => return,
                }
            }
            0x04 => {
                let mut ip6 = [0u8; 16];
                if client.read_exact(&mut ip6).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return;
            }
            _ => return,
        };
        let mut port_b = [0u8; 2];
        if client.read_exact(&mut port_b).await.is_err() {
            return;
        }
        let port = u16::from_be_bytes(port_b);

        let Ok((target_ip, direct)) = self.resolve_target(&host).await else {
            let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
        };

        if direct {
            let Ok(upstream) = tokio::time::timeout(
                Duration::from_secs(10),
                TcpStream::connect(SocketAddrV4::new(target_ip, port)),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .ok_or(()) else {
                let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return;
            };
            let _ = upstream.set_nodelay(true);
            if client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() {
                return;
            }
            relay_direct(client, upstream).await;
        } else {
            let Some(ns) = self.state.lock().netstack.clone() else {
                let _ = client.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return;
            };
            let Ok(tun_stream) = ns.connect_tcp(target_ip, port).await else {
                let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return;
            };
            if client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() {
                return;
            }
            relay_tunnel(client, tun_stream, None).await;
        }
    }

    async fn handle_http(self: &Arc<Self>, mut client: TcpStream, first_byte: u8) {
        let mut req = Vec::with_capacity(1024);
        req.push(first_byte);
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            if let Some(pos) = find_subslice(&req, b"\r\n\r\n") {
                break pos + 4;
            }
            if req.len() > 16384 {
                return;
            }
            match tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => req.extend_from_slice(&tmp[..n]),
                _ => return,
            }
        };

        let header_str = String::from_utf8_lossy(&req[..header_end]);
        let mut lines = header_str.split("\r\n");
        let Some(req_line) = lines.next() else { return };
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
            return;
        };

        if method.eq_ignore_ascii_case("CONNECT") {
            let Some((host, port)) = parse_host_port(target, 443) else {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                return;
            };
            let Ok((target_ip, direct)) = self.resolve_target(&host).await else {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return;
            };
            let leftover = if req.len() > header_end {
                Some(req[header_end..].to_vec())
            } else {
                None
            };
            if direct {
                let Ok(mut upstream) = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(SocketAddrV4::new(target_ip, port)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .ok_or(()) else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = upstream.set_nodelay(true);
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if let Some(extra) = leftover {
                    if upstream.write_all(&extra).await.is_err() {
                        return;
                    }
                }
                relay_direct(client, upstream).await;
            } else {
                let Some(ns) = self.state.lock().netstack.clone() else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let Ok(tun_stream) = ns.connect_tcp(target_ip, port).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                relay_tunnel(client, tun_stream, leftover).await;
            }
        } else {
            // Plain HTTP proxy request: extract host & rewrite absolute-URI to origin-form.
            let (host, port, path) = if let Ok(u) = url::Url::parse(target) {
                let h = u.host_str().unwrap_or("").to_string();
                let p = u.port_or_known_default().unwrap_or(80);
                let mut pq = u.path().to_string();
                if let Some(q) = u.query() {
                    pq.push('?');
                    pq.push_str(q);
                }
                (h, p, pq)
            } else {
                let host_hdr = lines
                    .clone()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("host") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();
                let Some((h, p)) = parse_host_port(&host_hdr, 80) else {
                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    return;
                };
                (h, p, target.to_string())
            };

            let Ok((target_ip, direct)) = self.resolve_target(&host).await else {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return;
            };

            let mut rebuilt = format!("{method} {path} {version}\r\n");
            for l in lines {
                if l.is_empty() {
                    continue;
                }
                if let Some((k, _)) = l.split_once(':') {
                    if k.eq_ignore_ascii_case("proxy-connection") {
                        continue;
                    }
                }
                rebuilt.push_str(l);
                rebuilt.push_str("\r\n");
            }
            rebuilt.push_str("Connection: close\r\n\r\n");
            let mut initial = rebuilt.into_bytes();
            if req.len() > header_end {
                initial.extend_from_slice(&req[header_end..]);
            }

            if direct {
                let Ok(mut upstream) = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(SocketAddrV4::new(target_ip, port)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .ok_or(()) else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = upstream.set_nodelay(true);
                if upstream.write_all(&initial).await.is_err() {
                    return;
                }
                relay_direct(client, upstream).await;
            } else {
                let Some(ns) = self.state.lock().netstack.clone() else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let Ok(tun_stream) = ns.connect_tcp(target_ip, port).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                relay_tunnel(client, tun_stream, Some(initial)).await;
            }
        }
    }

    async fn resolve_target(&self, raw_host: &str) -> Result<(Ipv4Addr, bool), String> {
        let host = raw_host.trim().trim_matches(|c| c == '[' || c == ']');
        let (rule_mode, remote_dns, netstack) = {
            let st = self.state.lock();
            (st.rule_mode, st.remote_dns.clone(), st.netstack.clone())
        };

        // 1. Literal IPv4
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            let u = u32::from(ip);
            if SplitRules::is_local_or_private_ipv4(u) {
                return Ok((ip, true));
            }
            if rule_mode && SplitRules::shared().is_direct_public_ipv4(u) {
                return Ok((ip, true));
            }
            return Ok((ip, false));
        }

        // 2. Localhost / .local
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".lan") {
            return Ok((Ipv4Addr::LOCALHOST, true));
        }

        // 3. Cache check
        {
            let mut st = self.state.lock();
            if let Some(entry) = st.cache.get(&lower) {
                if Instant::now() < entry.expires_at {
                    return Ok((entry.ip, entry.direct));
                }
                st.cache.remove(&lower);
            }
        }

        // 4. Rule Mode fast-path direct domain -> domestic DNS
        let query = build_dns_a_query(&lower);
        if rule_mode && SplitRules::shared().is_direct_domain(&lower) {
            if let Some(resp) = query_domestic_dns(&query).await {
                if let Some(ip) = extract_first_a(&resp) {
                    self.put_cache(lower, ip, true);
                    return Ok((ip, true));
                }
            }
        }

        // 5. Rule Mode Smart-DNS race (domestic vs tunnel)
        if rule_mode {
            let ns_clone = netstack.clone();
            let q_dom = query.clone();
            let q_rem = query.clone();
            let dom_fut = query_domestic_dns(&q_dom);
            let rem_fut = async move {
                let ns = ns_clone?;
                for srv in remote_dns {
                    if let Some(r) = ns.query_dns(srv, q_rem.clone()).await {
                        return Some(r);
                    }
                }
                None
            };
            let (dom_resp, rem_resp) = tokio::join!(dom_fut, rem_fut);
            if let Some(ref dr) = dom_resp {
                if PacketDNSInterceptor::is_clean_direct_a_response(dr) {
                    if let Some(ip) = extract_first_a(dr) {
                        self.put_cache(lower, ip, true);
                        return Ok((ip, true));
                    }
                }
            }
            if let Some(ref rr) = rem_resp {
                if let Some(ip) = extract_first_a(rr) {
                    let is_dir = SplitRules::shared().is_direct_public_ipv4(u32::from(ip));
                    self.put_cache(lower, ip, is_dir);
                    return Ok((ip, is_dir));
                }
            }
            if let Some(ref dr) = dom_resp {
                if let Some(ip) = extract_first_a(dr) {
                    let is_dir = SplitRules::shared().is_direct_public_ipv4(u32::from(ip));
                    self.put_cache(lower, ip, is_dir);
                    return Ok((ip, is_dir));
                }
            }
            return Err(format!("DNS 解析失败: {host}"));
        }

        // 6. Global Mode: strictly resolve over tunnel DNS (preventing DNS leaks)
        if let Some(ns) = netstack {
            for srv in remote_dns {
                if let Some(resp) = ns.query_dns(srv, query.clone()).await {
                    if let Some(ip) = extract_first_a(&resp) {
                        self.put_cache(lower, ip, false);
                        return Ok((ip, false));
                    }
                }
            }
        }
        Err(format!("隧道 DNS 解析失败: {host}"))
    }

    fn put_cache(&self, host: String, ip: Ipv4Addr, direct: bool) {
        let mut st = self.state.lock();
        if st.cache.len() >= 1024 {
            let now = Instant::now();
            st.cache.retain(|_, v| v.expires_at > now);
            if st.cache.len() >= 1024 {
                st.cache.clear();
            }
        }
        st.cache.insert(
            host,
            DnsCacheEntry {
                ip,
                direct,
                expires_at: Instant::now() + Duration::from_secs(120),
            },
        );
    }
}

async fn relay_direct(mut a: TcpStream, mut b: TcpStream) {
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

async fn relay_tunnel(
    client: TcpStream,
    tun: crate::netstack::TunnelTcpStream,
    initial: Option<Vec<u8>>,
) {
    let crate::netstack::TunnelTcpStream { mut rx, tx, wake } = tun;
    let (mut c_rd, mut c_wr) = client.into_split();
    if let Some(init) = initial {
        if tx.send(init).await.is_err() {
            return;
        }
        wake.notify_one();
    }
    let up = async {
        let mut buf = vec![0u8; 16384];
        loop {
            match c_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                    wake.notify_one();
                }
            }
        }
        drop(tx);
        wake.notify_one();
    };
    let down = async {
        while let Some(chunk) = rx.recv().await {
            if c_wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = c_wr.shutdown().await;
    };
    tokio::join!(up, down);
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((t.to_string(), default_port))
}

fn build_dns_a_query(host: &str) -> Vec<u8> {
    let tx_id: u16 = rand::random();
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            continue;
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

async fn query_domestic_dns(query: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    let mut buf = [0u8; 2048];
    for &srv in SplitRules::DOMESTIC_DNS_SERVERS {
        let Ok(ip) = srv.parse::<Ipv4Addr>() else { continue };
        if sock.send_to(query, SocketAddrV4::new(ip, 53)).await.is_err() {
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

fn extract_first_a(dns: &[u8]) -> Option<Ipv4Addr> {
    if dns.len() < 12 || (dns[3] & 0x0F) != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let an = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_name(dns, off)? + 4;
        if off > dns.len() {
            return None;
        }
    }
    for _ in 0..an {
        off = skip_name(dns, off)?;
        if off + 10 > dns.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        let rdlen = u16::from_be_bytes([dns[off + 8], dns[off + 9]]) as usize;
        off += 10;
        if off + rdlen > dns.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                dns[off],
                dns[off + 1],
                dns[off + 2],
                dns[off + 3],
            ));
        }
        off += rdlen;
    }
    None
}

fn skip_name(dns: &[u8], mut off: usize) -> Option<usize> {
    let mut hops = 0;
    while off < dns.len() && hops < 64 {
        let b = dns[off];
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return if off + 2 <= dns.len() { Some(off + 2) } else { None };
        }
        off += 1 + b as usize;
        hops += 1;
    }
    None
}
