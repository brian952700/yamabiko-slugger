use crate::netstack::UserspaceNetStack;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tsubasa_core::{PacketDNSInterceptor, SplitRules, TsubasaEngine, TsubasaStream};

/// Well-spaced high ports across distinct bands so Windows Hyper-V / WSL2 / WinNAT
/// 100-port TCP exclusion ranges (which commonly block 1080/1081 with WSAEACCES 10013)
/// cannot block all candidates; OS-assigned port 0 is used as final fallback.
const FALLBACK_PROXY_PORTS: &[u16] = &[
    17890, 27890, 37890, 47890, 18080, 28080, 38080, 48080, 19880, 29880, 39880,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundProxyPorts {
    pub socks_port: u16,
    pub http_port: u16,
}

#[derive(Clone)]
struct DnsCacheEntry {
    ip: Ipv4Addr,
    direct: bool,
    expires_at: Instant,
}

#[derive(Clone)]
struct DirectDecisionEntry {
    /// `Some(ip)` means connect directly to `ip`; `None` means open remote `TsubasaStream` directly.
    ip: Option<Ipv4Addr>,
    expires_at: Instant,
}

enum OutboundTarget {
    DirectV4(Ipv4Addr),
    DirectV6(Ipv6Addr),
    Stream(TsubasaStream),
    TunnelV4(Ipv4Addr),
}

struct ProxyState {
    rule_mode: bool,
    remote_dns: Vec<Ipv4Addr>,
    netstack: Option<Arc<UserspaceNetStack>>,
    engine: Option<Arc<TsubasaEngine>>,
    cache: HashMap<String, DnsCacheEntry>,
    direct_cache: HashMap<String, DirectDecisionEntry>,
    stop_notify: Option<Arc<Notify>>,
    stop_flag: Option<Arc<AtomicBool>>,
    accept_tasks: Vec<JoinHandle<()>>,
}

/// Pure Rust mixed SOCKS5 + HTTP/HTTPS CONNECT proxy with Rule Mode Smart-DNS.
/// - Direct traffic bypasses straight to OS TCP.
/// - Remote traffic opens native 1-RTT BBR + Tail-FEC `TsubasaStream` directly when
///   `engine.streams_available()` is true (bypassing `smoltcp` and double-TCP completely!).
/// - Gracefully falls back to `UserspaceNetStack` (`smoltcp`) when `!engine.streams_available()`.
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
                engine: None,
                cache: HashMap::new(),
                direct_cache: HashMap::new(),
                stop_notify: None,
                stop_flag: None,
                accept_tasks: Vec::new(),
            })),
            running: Arc::new(AtomicBool::new(false)),
        })
    }

    pub async fn start(
        self: &Arc<Self>,
        socks_port: u16,
        http_port: u16,
        netstack: Arc<UserspaceNetStack>,
        engine: Arc<TsubasaEngine>,
        dns_servers: &[String],
        rule_mode: bool,
        rt: &tokio::runtime::Handle,
    ) -> Result<BoundProxyPorts, String> {
        self.stop().await;

        let (listeners, bound, fallback_note) = bind_proxy_listeners(socks_port, http_port).await?;

        if let Some(note) = fallback_note {
            engine.log(note);
        }
        if bound.socks_port == bound.http_port {
            engine.log(format!(
                "local mixed proxy listening on 127.0.0.1:{}",
                bound.http_port
            ));
        } else {
            engine.log(format!(
                "local proxy listening on 127.0.0.1:{} (SOCKS5/HTTP) & 127.0.0.1:{} (HTTP/SOCKS5)",
                bound.socks_port, bound.http_port
            ));
        }

        let parsed_dns: Vec<Ipv4Addr> = dns_servers
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
        let stop_sig = Arc::new(Notify::new());
        let stop_flag = Arc::new(AtomicBool::new(false));
        {
            let mut st = self.state.lock();
            st.rule_mode = rule_mode;
            st.remote_dns = if parsed_dns.is_empty() {
                vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
            } else {
                parsed_dns
            };
            st.netstack = Some(netstack);
            st.engine = Some(engine);
            st.cache.clear();
            st.direct_cache.clear();
            st.stop_notify = Some(Arc::clone(&stop_sig));
            st.stop_flag = Some(Arc::clone(&stop_flag));
        }
        self.running.store(true, Ordering::Release);

        let mut tasks = Vec::with_capacity(listeners.len());
        for listener in listeners {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            let flag = Arc::clone(&stop_flag);
            let rt_h = rt.clone();
            tasks.push(rt.spawn(async move {
                while !flag.load(Ordering::Acquire) {
                    tokio::select! {
                        res = listener.accept() => {
                            match res {
                                Ok((sock, _)) => {
                                    if flag.load(Ordering::Acquire) {
                                        break;
                                    }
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
            }));
        }
        self.state.lock().accept_tasks = tasks;
        Ok(bound)
    }

    pub async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        let (sig, flag, tasks) = {
            let mut st = self.state.lock();
            st.netstack = None;
            st.engine = None;
            st.cache.clear();
            st.direct_cache.clear();
            (
                st.stop_notify.take(),
                st.stop_flag.take(),
                std::mem::take(&mut st.accept_tasks),
            )
        };
        if let Some(f) = flag {
            f.store(true, Ordering::Release);
        }
        if let Some(s) = sig {
            s.notify_waiters();
        }
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
    }

    pub fn set_rule_mode(&self, enabled: bool) {
        let mut st = self.state.lock();
        st.rule_mode = enabled;
        st.cache.clear();
        st.direct_cache.clear();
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
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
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
                Ipv6Addr::from(ip6).to_string()
            }
            _ => {
                let _ = client
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return;
            }
        };
        let mut port_b = [0u8; 2];
        if client.read_exact(&mut port_b).await.is_err() {
            return;
        }
        let port = u16::from_be_bytes(port_b);

        let Ok(outbound) = self.resolve_outbound(&host, port).await else {
            let code = if hdr[3] == 0x04 { 0x08 } else { 0x04 };
            let _ = client
                .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        };

        let stop = self.state.lock().stop_notify.clone();
        match outbound {
            OutboundTarget::DirectV4(target_ip) => {
                let Ok(upstream) = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(SocketAddrV4::new(target_ip, port)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .ok_or(()) else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let _ = upstream.set_nodelay(true);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                relay_direct(client, upstream).await;
            }
            OutboundTarget::DirectV6(target_ip6) => {
                let Ok(upstream) = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(SocketAddrV6::new(target_ip6, port, 0, 0)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .ok_or(()) else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let _ = upstream.set_nodelay(true);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                relay_direct(client, upstream).await;
            }
            OutboundTarget::Stream(stream) => {
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    stream.close();
                    return;
                }
                relay_stream(client, stream, None, stop).await;
            }
            OutboundTarget::TunnelV4(target_ip) => {
                let Some(ns) = self.state.lock().netstack.clone() else {
                    let _ = client
                        .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let Ok(tun_stream) = ns.connect_tcp(target_ip, port).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                relay_tunnel(client, tun_stream, None).await;
            }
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
        let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
        else {
            return;
        };

        let stop = self.state.lock().stop_notify.clone();

        if method.eq_ignore_ascii_case("CONNECT") {
            let Some((host, port)) = parse_host_port(target, 443) else {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                return;
            };
            let Ok(outbound) = self.resolve_outbound(&host, port).await else {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return;
            };
            let leftover = if req.len() > header_end {
                Some(req[header_end..].to_vec())
            } else {
                None
            };
            match outbound {
                OutboundTarget::DirectV4(target_ip) => {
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
                }
                OutboundTarget::DirectV6(target_ip6) => {
                    let Ok(mut upstream) = tokio::time::timeout(
                        Duration::from_secs(10),
                        TcpStream::connect(SocketAddrV6::new(target_ip6, port, 0, 0)),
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
                }
                OutboundTarget::Stream(stream) => {
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        stream.close();
                        return;
                    }
                    relay_stream(client, stream, leftover, stop).await;
                }
                OutboundTarget::TunnelV4(target_ip) => {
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

            let Ok(outbound) = self.resolve_outbound(&host, port).await else {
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

            match outbound {
                OutboundTarget::DirectV4(target_ip) => {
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
                }
                OutboundTarget::DirectV6(target_ip6) => {
                    let Ok(mut upstream) = tokio::time::timeout(
                        Duration::from_secs(10),
                        TcpStream::connect(SocketAddrV6::new(target_ip6, port, 0, 0)),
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
                }
                OutboundTarget::Stream(stream) => {
                    relay_stream(client, stream, Some(initial), stop).await;
                }
                OutboundTarget::TunnelV4(target_ip) => {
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
    }

    async fn resolve_outbound(
        &self,
        raw_host: &str,
        port: u16,
    ) -> Result<OutboundTarget, String> {
        let host = raw_host.trim().trim_matches(|c| c == '[' || c == ']');
        if host.is_empty() {
            return Err("empty host".into());
        }
        let engine = self.state.lock().engine.clone();
        let use_streams = engine.as_ref().is_some_and(|e| e.streams_available());

        // IPv6 literal?
        if let Ok(ip6) = host.parse::<Ipv6Addr>() {
            if is_local_or_private_ipv6(ip6) {
                return Ok(OutboundTarget::DirectV6(ip6));
            }
            if use_streams {
                let eng = engine.unwrap();
                let s = eng
                    .open_stream(&format!("[{ip6}]:{port}"))
                    .map_err(|e| e.to_string())?;
                return Ok(OutboundTarget::Stream(s));
            }
            return Err("IPv6 target unsupported without CAP_STREAM".into());
        }

        if use_streams {
            if let Some(direct_ip) = self.try_resolve_direct_for_stream(host).await {
                return Ok(OutboundTarget::DirectV4(direct_ip));
            }
            let eng = engine.unwrap();
            let s = eng
                .open_stream(&format!("{host}:{port}"))
                .map_err(|e| e.to_string())?;
            return Ok(OutboundTarget::Stream(s));
        }

        let (ip, direct) = self.resolve_target(host).await?;
        if direct {
            Ok(OutboundTarget::DirectV4(ip))
        } else {
            Ok(OutboundTarget::TunnelV4(ip))
        }
    }

    /// Fast Rule/Global routing decision when `TsubasaStream` (server-side DNS) is active.
    /// Returns `Some(direct_ip)` if the host should connect directly on Windows; returns `None`
    /// if the proxy should open a `TsubasaStream` directly to `host:port` (1-RTT remote DNS!).
    async fn try_resolve_direct_for_stream(&self, raw_host: &str) -> Option<Ipv4Addr> {
        let host = raw_host.trim().trim_matches(|c| c == '[' || c == ']');
        if host.is_empty() {
            return None;
        }
        let rule_mode = self.state.lock().rule_mode;

        // 1. Literal IPv4
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            let u = u32::from(ip);
            let is_direct = SplitRules::is_local_or_private_ipv4(u)
                || (rule_mode && SplitRules::shared().is_direct_public_ipv4(u));
            return if is_direct { Some(ip) } else { None };
        }

        // 2. Localhost / LAN hostnames
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return Some(Ipv4Addr::LOCALHOST);
        }
        if lower.ends_with(".local") || lower.ends_with(".lan") || !lower.contains('.') {
            return resolve_system_ipv4(&lower).await;
        }

        // 3. Global Mode: send domain straight to server in 1-RTT OPEN without any local DNS query!
        if !rule_mode {
            return None;
        }

        // 4. Direct-decision cache
        {
            let mut st = self.state.lock();
            if let Some(entry) = st.direct_cache.get(&lower) {
                if Instant::now() < entry.expires_at {
                    return entry.ip;
                }
                st.direct_cache.remove(&lower);
            }
        }

        // 5. Known direct domain -> domestic DNS (or local OS fallback)
        let query = build_dns_a_query(&lower);
        if SplitRules::shared().is_direct_domain(&lower) {
            if let Some(resp) = query_domestic_dns(&query, Duration::from_millis(800)).await {
                if let Some(ip) = extract_first_a(&resp) {
                    self.put_direct_cache(lower, Some(ip));
                    return Some(ip);
                }
            }
            if let Some(sys_ip) = resolve_system_ipv4(&lower).await {
                self.put_direct_cache(lower, Some(sys_ip));
                return Some(sys_ip);
            }
            return None;
        }

        // 5b. Curated overseas proxy domains or Strict Privacy DNS mode:
        //     NEVER probe plaintext domestic UDP:53; open remote TsubasaStream directly!
        if SplitRules::shared().is_proxy_domain(&lower) || SplitRules::shared().strict_privacy_dns()
        {
            return None;
        }

        // 6. Unknown domain in Rule Mode: fast domestic Smart-DNS probe (~15ms, 300ms timeout).
        // ONLY direct if domestic returns clean public CN IPv4s; otherwise open remote stream immediately!
        if let Some(resp) = query_domestic_primary(&query, Duration::from_millis(300)).await {
            if PacketDNSInterceptor::is_clean_direct_a_response(&resp) {
                if let Some(ip) = extract_first_a(&resp) {
                    self.put_direct_cache(lower, Some(ip));
                    return Some(ip);
                }
            }
        }
        self.put_direct_cache(lower, None);
        None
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

        // 2. Localhost / LAN (.local, .lan, single-label)
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return Ok((Ipv4Addr::LOCALHOST, true));
        }
        if lower.ends_with(".local") || lower.ends_with(".lan") || !lower.contains('.') {
            if let Some(ip) = resolve_system_ipv4(&lower).await {
                return Ok((ip, true));
            }
            return Err(format!("本地主机解析失败: {host}"));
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
            if let Some(resp) = query_domestic_dns(&query, Duration::from_millis(700)).await {
                if let Some(ip) = extract_first_a(&resp) {
                    self.put_cache(lower, ip, true);
                    return Ok((ip, true));
                }
            }
        }

        // 5. Rule Mode Smart-DNS race (skipping plaintext domestic probe for curated proxy
        //    suffixes or when Strict Privacy DNS is enabled).
        let skip_domestic =
            SplitRules::shared().is_proxy_domain(&lower) || SplitRules::shared().strict_privacy_dns();
        if rule_mode && !skip_domestic {
            let ns_clone = netstack.clone();
            let q_dom = query.clone();
            let q_rem = query.clone();
            let dom_fut = query_domestic_dns(&q_dom, Duration::from_millis(700));
            let rem_fut = async move {
                let ns = ns_clone?;
                for srv in remote_dns {
                    if let Some(r) = ns.query_dns(srv, q_rem.clone()).await {
                        return Some(r);
                    }
                }
                None
            };
            tokio::pin!(dom_fut);
            tokio::pin!(rem_fut);
            tokio::select! {
                dom_resp = &mut dom_fut => {
                    if let Some(ref dr) = dom_resp {
                        if PacketDNSInterceptor::is_clean_direct_a_response(dr) {
                            if let Some(ip) = extract_first_a(dr) {
                                self.put_cache(lower, ip, true);
                                return Ok((ip, true));
                            }
                        }
                    }
                    if let Some(ref rr) = rem_fut.await {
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
                rem_resp = &mut rem_fut => {
                    // Hold briefly (60ms) matching PacketDNSInterceptor so a fast clean CN
                    // domestic answer can still win without incurring full 700ms timeout stalls.
                    if let Ok(Some(ref dr)) = tokio::time::timeout(Duration::from_millis(60), &mut dom_fut).await {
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
                    if let Some(ref dr) = dom_fut.await {
                        if let Some(ip) = extract_first_a(dr) {
                            let is_dir = SplitRules::shared().is_direct_public_ipv4(u32::from(ip));
                            self.put_cache(lower, ip, is_dir);
                            return Ok((ip, is_dir));
                        }
                    }
                    return Err(format!("DNS 解析失败: {host}"));
                }
            }
        }

        // 6. Global Mode (or proxy-suffix / strict-privacy fast path): strictly resolve over tunnel DNS.
        if let Some(ns) = netstack {
            for srv in remote_dns {
                if let Some(resp) = ns.query_dns(srv, query.clone()).await {
                    if let Some(ip) = extract_first_a(&resp) {
                        let is_dir = rule_mode
                            && !SplitRules::shared().is_proxy_domain(&lower)
                            && SplitRules::shared().is_direct_public_ipv4(u32::from(ip));
                        self.put_cache(lower, ip, is_dir);
                        return Ok((ip, is_dir));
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

    fn put_direct_cache(&self, host: String, ip: Option<Ipv4Addr>) {
        let mut st = self.state.lock();
        if st.direct_cache.len() >= 1024 {
            let now = Instant::now();
            st.direct_cache.retain(|_, v| v.expires_at > now);
            if st.direct_cache.len() >= 1024 {
                st.direct_cache.clear();
            }
        }
        st.direct_cache.insert(
            host,
            DirectDecisionEntry {
                ip,
                expires_at: Instant::now() + Duration::from_secs(120),
            },
        );
    }
}

async fn bind_fallback_mixed_listener(
    skip_ports: &[u16],
) -> Result<(TcpListener, u16), std::io::Error> {
    for &p in FALLBACK_PROXY_PORTS {
        if skip_ports.contains(&p) {
            continue;
        }
        if let Ok(listener) = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, p)).await {
            let actual = listener.local_addr().map(|a| a.port()).unwrap_or(p);
            return Ok((listener, actual));
        }
    }
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let actual = listener.local_addr()?.port();
    Ok((listener, actual))
}

async fn bind_proxy_listeners(
    preferred_socks: u16,
    preferred_http: u16,
) -> Result<(Vec<TcpListener>, BoundProxyPorts, Option<String>), String> {
    let req_socks = if preferred_socks > 0 { preferred_socks } else { 1080 };
    let req_http = if preferred_http > 0 { preferred_http } else { 1081 };

    if req_socks == req_http {
        match TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, req_socks)).await {
            Ok(l) => {
                return Ok((
                    vec![l],
                    BoundProxyPorts {
                        socks_port: req_socks,
                        http_port: req_socks,
                    },
                    None,
                ));
            }
            Err(first_err) => {
                let (l, bound) = bind_fallback_mixed_listener(&[req_socks])
                    .await
                    .map_err(|e| {
                        format!(
                            "代理端口 127.0.0.1:{req_socks} 监听失败 ({first_err})，且自动分配备用端口失败: {e}"
                        )
                    })?;
                let note = format!(
                    "preferred proxy port 127.0.0.1:{req_socks} unavailable ({first_err}); switched to mixed proxy 127.0.0.1:{bound}"
                );
                return Ok((
                    vec![l],
                    BoundProxyPorts {
                        socks_port: bound,
                        http_port: bound,
                    },
                    Some(note),
                ));
            }
        }
    }

    let socks_res = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, req_socks)).await;
    let http_res = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, req_http)).await;

    match (socks_res, http_res) {
        (Ok(l_socks), Ok(l_http)) => Ok((
            vec![l_socks, l_http],
            BoundProxyPorts {
                socks_port: req_socks,
                http_port: req_http,
            },
            None,
        )),
        (Err(socks_err), Ok(l_http)) => {
            let note = format!(
                "proxy port 127.0.0.1:{req_socks} unavailable ({socks_err}); sharing mixed proxy on 127.0.0.1:{req_http}"
            );
            Ok((
                vec![l_http],
                BoundProxyPorts {
                    socks_port: req_http,
                    http_port: req_http,
                },
                Some(note),
            ))
        }
        (Ok(l_socks), Err(http_err)) => {
            let note = format!(
                "proxy port 127.0.0.1:{req_http} unavailable ({http_err}); sharing mixed proxy on 127.0.0.1:{req_socks}"
            );
            Ok((
                vec![l_socks],
                BoundProxyPorts {
                    socks_port: req_socks,
                    http_port: req_socks,
                },
                Some(note),
            ))
        }
        (Err(socks_err), Err(http_err)) => {
            let (l, bound) = bind_fallback_mixed_listener(&[req_socks, req_http])
                .await
                .map_err(|e| {
                    format!(
                        "代理端口 127.0.0.1:{req_socks}/{req_http} 监听失败 ({socks_err}; {http_err})，且自动分配备用端口失败: {e}"
                    )
                })?;
            let note = format!(
                "preferred proxy ports 127.0.0.1:{req_socks}/{req_http} unavailable ({socks_err}); switched to mixed proxy 127.0.0.1:{bound}"
            );
            Ok((
                vec![l],
                BoundProxyPorts {
                    socks_port: bound,
                    http_port: bound,
                },
                Some(note),
            ))
        }
    }
}

async fn relay_direct(mut a: TcpStream, mut b: TcpStream) {
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

/// High-speed async bidirectional splice between a local TCP client and a native
/// BBR + Tail-FEC `TsubasaStream`, bypassing `smoltcp` and double-TCP completely.
async fn relay_stream(
    client: TcpStream,
    stream: TsubasaStream,
    initial: Option<Vec<u8>>,
    stop: Option<Arc<Notify>>,
) {
    let (mut c_rd, mut c_wr) = client.into_split();
    if let Some(init) = initial {
        if stream.write(&init).await.is_err() {
            stream.close();
            return;
        }
    }

    let s_up = stream.clone();
    let s_dn = stream.clone();
    let stop_up = stop.clone();
    let stop_dn = stop;

    let up = async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let read_res = match &stop_up {
                Some(sig) => tokio::select! {
                    r = c_rd.read(&mut buf) => r,
                    _ = sig.notified() => {
                        s_up.close();
                        return;
                    }
                },
                None => c_rd.read(&mut buf).await,
            };
            match read_res {
                Ok(0) => {
                    s_up.close_write();
                    return;
                }
                Ok(n) => {
                    if s_up.write(&buf[..n]).await.is_err() {
                        return;
                    }
                }
                Err(_) => {
                    s_up.reset(4);
                    return;
                }
            }
        }
    };

    let down = async move {
        loop {
            let read_res = match &stop_dn {
                Some(sig) => tokio::select! {
                    r = s_dn.read(65536, None) => r,
                    _ = sig.notified() => {
                        s_dn.close();
                        break;
                    }
                },
                None => s_dn.read(65536, None).await,
            };
            match read_res {
                Ok(chunk) if chunk.is_empty() => {
                    let _ = c_wr.shutdown().await;
                    break;
                }
                Ok(chunk) => {
                    if c_wr.write_all(&chunk).await.is_err() {
                        s_dn.reset(4);
                        break;
                    }
                }
                Err(_) => {
                    let _ = c_wr.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::join!(up, down);
    stream.close();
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
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            if let Some(p_str) = after.strip_prefix(':') {
                if let Ok(port) = p_str.parse::<u16>() {
                    return Some((h.to_string(), port));
                }
            }
            return Some((h.to_string(), default_port));
        }
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((t.to_string(), default_port))
}

fn is_local_or_private_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.octets();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    // fe80::/10 link-local
    if seg[0] == 0xFE && (seg[1] & 0xC0) == 0x80 {
        return true;
    }
    // fc00::/7 unique local (ULA)
    if (seg[0] & 0xFE) == 0xFC {
        return true;
    }
    false
}

async fn resolve_system_ipv4(host: &str) -> Option<Ipv4Addr> {
    let addrs = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::net::lookup_host((host, 0)),
    )
    .await
    .ok()?
    .ok()?;
    for sa in addrs {
        if let std::net::SocketAddr::V4(v4) = sa {
            return Some(*v4.ip());
        }
    }
    None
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

async fn query_domestic_primary(query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let first = SplitRules::DOMESTIC_DNS_SERVERS.first()?;
    let ip = first.parse::<Ipv4Addr>().ok()?;
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    if sock
        .send_to(query, SocketAddrV4::new(ip, 53))
        .await
        .is_err()
    {
        return None;
    }
    let mut buf = [0u8; 2048];
    if let Ok(Ok((n, _))) = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        if n >= 12 && buf[0] == query[0] && buf[1] == query[1] {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

async fn query_domestic_dns(query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    let mut buf = [0u8; 2048];
    for &srv in SplitRules::DOMESTIC_DNS_SERVERS {
        let Ok(ip) = srv.parse::<Ipv4Addr>() else {
            continue;
        };
        if sock
            .send_to(query, SocketAddrV4::new(ip, 53))
            .await
            .is_err()
        {
            continue;
        }
        if let Ok(Ok((n, _))) = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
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
            return if off + 2 <= dns.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        off += 1 + b as usize;
        hops += 1;
    }
    None
}
