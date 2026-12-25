use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tsubasa_core::{no_http3, LinkOnlyFilter, Refuser6, TsubasaEngine};

/// Pinned SHA-256 digest of official Wintun 0.14.1 `wintun/bin/amd64/wintun.dll`
/// (extracted from `https://www.wintun.net/builds/wintun-0.14.1.zip`, archive SHA-256
/// `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`).
pub const EXPECTED_WINTUN_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

/// RFC 1918, APIPA link-local, and RFC 6598 CGNAT IPv4 prefixes that always stay on the
/// physical default gateway (both Rule Mode and Global Mode) so LAN devices, routers, SMB
/// shares, and ISP CGNAT gateways remain reachable. WinTun's on-link interface route
/// (e.g. `10.9.0.0/24`) still wins over `10.0.0.0/8` via longest-prefix match.
#[allow(dead_code)]
pub const LAN_BYPASS_CIDRS: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
];

/// Verifies `wintun.dll` is a regular file (never a symlink) and matches the pinned
/// official Wintun 0.14.1 amd64 SHA-256 digest.
#[allow(dead_code)]
pub fn verify_wintun_sha256(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("无法访问 wintun.dll ({}): {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(format!(
            "安全检查失败：wintun.dll 必须是常规文件（拒绝符号链接或目录）: {}",
            path.display()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("读取 wintun.dll 失败 ({}): {e}", path.display()))?;
    let actual = tsubasa_core::sha256_hex(&bytes);
    if actual != EXPECTED_WINTUN_AMD64_SHA256 {
        return Err(format!(
            "wintun.dll SHA-256 校验失败（预期 {EXPECTED_WINTUN_AMD64_SHA256}，实际 {actual}）"
        ));
    }
    Ok(())
}

/// Resolves the absolute `%SystemRoot%\System32\netsh.exe` path (fallback `C:\Windows`),
/// preventing PATH / working-directory binary hijacking.
#[allow(dead_code)]
pub fn resolve_netsh_path_from(system_root: Option<&str>) -> PathBuf {
    let root = system_root
        .map(str::trim)
        .filter(|s| {
            let b = s.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
                && !s.contains("..")
                && !s.contains('\0')
                && !s.contains('\r')
                && !s.contains('\n')
        })
        .unwrap_or(r"C:\Windows")
        .trim_end_matches(|c| c == '\\' || c == '/');
    let mut p = PathBuf::from(root);
    p.push("System32");
    p.push("netsh.exe");
    p
}

#[allow(dead_code)]
pub fn resolve_netsh_path() -> PathBuf {
    let sr = std::env::var("SystemRoot").ok();
    resolve_netsh_path_from(sr.as_deref())
}

/// Strictly validates a TUN interface IPv4 CIDR (`a.b.c.d/p`, prefix `8..=30`, canonical IPv4,
/// non-unspecified/loopback/multicast/broadcast).
pub fn parse_strict_tun_cidr(cidr: &str) -> Result<(Ipv4Addr, u8), String> {
    let trimmed = cidr.trim();
    let (ip_str, pref_str) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("TUN 地址 CIDR 格式无效: {cidr}"))?;
    if ip_str != ip_str.trim() || pref_str != pref_str.trim() || pref_str.contains('/') {
        return Err(format!("TUN 地址 CIDR 包含非法字符: {cidr}"));
    }
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("TUN IPv4 地址无效: {ip_str}"))?;
    if ip.to_string() != ip_str
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return Err(format!("TUN IPv4 地址不在允许范围内: {ip_str}"));
    }
    if pref_str.is_empty() || !pref_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("TUN CIDR 前缀长度无效: {pref_str}"));
    }
    let prefix: u8 = pref_str
        .parse()
        .map_err(|_| format!("TUN CIDR 前缀长度无效: {pref_str}"))?;
    if !(8..=30).contains(&prefix) {
        return Err(format!("TUN CIDR 前缀长度必须在 8..=30 之间: /{prefix}"));
    }
    Ok((ip, prefix))
}

/// Strictly validates IPv4 DNS server strings before passing canonical `Ipv4Addr`s to `netsh.exe`.
pub fn parse_strict_ipv4_dns(servers: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    if servers.len() > 8 {
        return Err("DNS 服务器数量超过上限 (8)".into());
    }
    let mut out = Vec::with_capacity(servers.len());
    for raw in servers {
        let s = raw.trim();
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| format!("DNS 服务器必须为合法 IPv4 地址: {raw}"))?;
        if ip.to_string() != s
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return Err(format!("DNS IPv4 地址不在允许范围内: {raw}"));
        }
        out.push(ip);
    }
    Ok(out)
}

/// Global IPv6 unicast prefix (`third_party/tsubasa/netcfg/hostnet.go:15`).
/// Routing `2000::/3` into the IPv4-only WinTun adapter prevents IPv6 leaks while leaving
/// link-local (`fe80::/10`) and LAN ULA traffic untouched; `Refuser6` immediately answers
/// any global IPv6 packets reaching WinTun with TCP RST / ICMPv6 Unreachable so Happy Eyeballs
/// falls back to IPv4 without stall.
#[allow(dead_code)]
pub const GLOBAL_IPV6_PREFIX: &str = "2000::/3";

/// Builds the `netsh` arguments to install or remove the `2000::/3` IPv6 sink route on `adapter_name`
/// (`third_party/tsubasa/netcfg/hostnet.go:32`).
#[allow(dead_code)]
pub fn ipv6_sink_netsh_args(adapter_name: &str, add: bool) -> Vec<String> {
    let verb = if add { "add" } else { "delete" };
    let mut args = vec![
        "interface".to_string(),
        "ipv6".to_string(),
        verb.to_string(),
        "route".to_string(),
        format!("prefix={GLOBAL_IPV6_PREFIX}"),
        format!("interface={adapter_name}"),
    ];
    if add {
        args.push("metric=1".to_string());
    }
    args.push("store=active".to_string());
    args
}

/// Probes whether the host still has a global IPv6 route via an address not owned by our TUN
/// (`third_party/tsubasa/netcfg/wayout.go:11`). Connects a UDPv6 socket to RFC 3849 `2001:db8::1:9`
/// without transmitting any bytes and inspects the kernel-selected local address.
#[allow(dead_code)]
pub fn ipv6_way_out(tun_v6_addrs: &[Ipv6Addr]) -> Option<Ipv6Addr> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2001:db8::1]:9").ok()?;
    let SocketAddr::V6(local) = sock.local_addr().ok()? else {
        return None;
    };
    let ip = *local.ip();
    if ip.is_unspecified() || ip.is_loopback() || tun_v6_addrs.contains(&ip) {
        None
    } else {
        Some(ip)
    }
}

/// Classifies an outbound TUN packet:
/// 1. Drops link-only multicast / TUN subnet broadcast / IPv6 link-local via `LinkOnlyFilter`.
/// 2. Refuses global IPv6 via `Refuser6` (TCP RST / rate-limited ICMPv6 Unreachable).
/// 3. When `block_http3` is true (streams active & `allow_http3 == false`), answers outbound
///    UDP:443 QUIC Initials with RFC 9000 Version Negotiation (`no_http3`) back into WinTun so
///    browsers immediately use TCP/HTTP2 over Tsubasa streams.
/// 4. Forwards remaining IPv4 packets to the tunnel.
#[allow(dead_code)]
pub fn filter_outbound_tun_packet(
    link_only: &LinkOnlyFilter,
    refuser: &mut Refuser6,
    block_http3: bool,
    pkt: &[u8],
    now: Instant,
    v4_out: &mut Vec<Vec<u8>>,
    local_replies: &mut Vec<Vec<u8>>,
) {
    if pkt.is_empty() || !link_only.allow_outbound(pkt) {
        return;
    }
    match pkt[0] >> 4 {
        4 => {
            if block_http3 {
                if let Some(vn) = no_http3(pkt) {
                    local_replies.push(vn);
                    return;
                }
            }
            v4_out.push(pkt.to_vec());
        }
        6 => {
            if let Some(reply) = refuser.refuse(pkt, now) {
                local_replies.push(reply);
            }
        }
        _ => {}
    }
}

/// Legacy wrapper kept for unit tests and IPv4/IPv6 splitting without `LinkOnlyFilter`/`no_http3`.
#[allow(dead_code)]
pub fn split_v4_and_refuse_v6(
    refuser: &mut Refuser6,
    pkt: &[u8],
    now: Instant,
    v4_out: &mut Vec<Vec<u8>>,
    v6_replies: &mut Vec<Vec<u8>>,
) {
    if pkt.is_empty() {
        return;
    }
    match pkt[0] >> 4 {
        4 => v4_out.push(pkt.to_vec()),
        6 => {
            if let Some(reply) = refuser.refuse(pkt, now) {
                v6_replies.push(reply);
            }
        }
        _ => {}
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use tsubasa_core::{PacketDNSInterceptor, SplitRules};
    use parking_lot::Mutex;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use windows::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
        InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_INET, SOCKADDR_IN};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ADAPTER_NAME: &str = "Yamabiko";

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct PhysicalGateway {
        luid_val: u64,
        next_hop: Ipv4Addr,
    }

    pub struct WindowsTunDevice {
        adapter_name: String,
        luid_val: u64,
        session: Arc<wintun::Session>,
        _adapter: Arc<wintun::Adapter>,
        engine: Arc<TsubasaEngine>,
        installed_routes: Mutex<Vec<MIB_IPFORWARD_ROW2>>,
        ipv6_sink_installed: AtomicBool,
        dns_interceptor: Mutex<Option<Arc<PacketDNSInterceptor>>>,
        server_ip: Mutex<Option<Ipv4Addr>>,
        rule_mode: AtomicBool,
        allow_http3: AtomicBool,
        stopped: Arc<AtomicBool>,
    }

    impl WindowsTunDevice {
        pub fn start(
            tun_addr_cidr: &str,
            mtu: usize,
            server_host: &str,
            dns_servers: &[String],
            rule_mode: bool,
            allow_http3: bool,
            engine: Arc<TsubasaEngine>,
            rt: &tokio::runtime::Handle,
        ) -> Result<Arc<Self>, String> {
            let wintun = load_wintun()?;
            let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME) {
                Ok(a) => a,
                Err(_) => wintun::Adapter::create(&wintun, ADAPTER_NAME, "Yamabiko", None)
                    .map_err(|e| format!("创建 WinTun 虚拟网卡失败（请确认以管理员或系统服务运行）: {e}"))?,
            };
            let luid_val = unsafe { adapter.get_luid().Value };
            let (local_ip, prefix) = parse_strict_tun_cidr(tun_addr_cidr)?;
            let parsed_dns = parse_strict_ipv4_dns(dns_servers)?;
            let mask = ipv4_mask(prefix);

            // Configure interface IPv4, MTU, and DNS via explicit System32\netsh.exe.
            run_netsh(&[
                "interface",
                "ip",
                "set",
                "address",
                &format!("name={ADAPTER_NAME}"),
                "source=static",
                &format!("addr={local_ip}"),
                &format!("mask={mask}"),
            ])?;
            let _ = run_netsh(&[
                "interface",
                "ipv4",
                "set",
                "subinterface",
                ADAPTER_NAME,
                &format!("mtu={}", mtu.clamp(576, 1500)),
                "store=active",
            ]);

            let active_dns: Vec<Ipv4Addr> = if rule_mode {
                vec![SplitRules::virtual_dns_ip(tun_addr_cidr)]
            } else if parsed_dns.is_empty() {
                vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
            } else {
                parsed_dns.clone()
            };
            apply_dns_netsh(&active_dns)?;

            let session = Arc::new(
                adapter
                    .start_session(wintun::MAX_RING_CAPACITY)
                    .map_err(|e| format!("启动 WinTun 会话失败: {e}"))?,
            );

            let srv_ip = resolve_server_ipv4(server_host);
            let dev = Arc::new(Self {
                adapter_name: ADAPTER_NAME.to_string(),
                luid_val,
                session: Arc::clone(&session),
                _adapter: adapter,
                engine: Arc::clone(&engine),
                installed_routes: Mutex::new(Vec::new()),
                ipv6_sink_installed: AtomicBool::new(false),
                dns_interceptor: Mutex::new(None),
                server_ip: Mutex::new(srv_ip),
                rule_mode: AtomicBool::new(rule_mode),
                allow_http3: AtomicBool::new(allow_http3),
                stopped: Arc::new(AtomicBool::new(false)),
            });

            if rule_mode {
                let vdns = SplitRules::virtual_dns_ip(tun_addr_cidr);
                let remote_dns = parsed_dns
                    .first()
                    .copied()
                    .unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
                let eng_tx = Arc::clone(&engine);
                let dev_rx = Arc::clone(&dev);
                let interceptor = PacketDNSInterceptor::new(
                    vdns,
                    remote_dns,
                    rt.clone(),
                    Arc::new(move |pkt| eng_tx.push_packets(&[pkt])),
                    Arc::new(move |pkts| dev_rx.write_packets(&pkts)),
                );
                interceptor.set_suppress_https_svcb(!allow_http3);
                *dev.dns_interceptor.lock() = Some(interceptor);
            }

            // Install physical bypass routes + split default routes (0.0.0.0/1 & 128.0.0.0/1).
            dev.install_all_routes(rule_mode)?;

            // Dedicated blocking WinTun reader thread (minimum latency, zero Tokio worker starvation).
            // Wires L3 `LinkOnlyFilter`, Wire v2 `Refuser6`, and `no_http3` RFC 9000 QUIC Version
            // Negotiation when streams are active and `allow_http3 == false`.
            let dev_rd = Arc::clone(&dev);
            let eng_rd = Arc::clone(&engine);
            let link_only = LinkOnlyFilter::new(local_ip, prefix);
            std::thread::Builder::new()
                .name("yamabiko-wintun-rx".into())
                .spawn(move || {
                    let mut refuser6 = Refuser6::new();
                    while !dev_rd.stopped.load(Ordering::Acquire) {
                        match dev_rd.session.receive_blocking() {
                            Ok(pkt) => {
                                let now = Instant::now();
                                let block_http3 = !allow_http3 && eng_rd.streams_available();
                                let mut batch = Vec::with_capacity(32);
                                let mut local_replies = Vec::new();
                                filter_outbound_tun_packet(
                                    &link_only,
                                    &mut refuser6,
                                    block_http3,
                                    pkt.bytes(),
                                    now,
                                    &mut batch,
                                    &mut local_replies,
                                );
                                for _ in 0..31 {
                                    match dev_rd.session.try_receive() {
                                        Ok(Some(p2)) => {
                                            filter_outbound_tun_packet(
                                                &link_only,
                                                &mut refuser6,
                                                block_http3,
                                                p2.bytes(),
                                                now,
                                                &mut batch,
                                                &mut local_replies,
                                            );
                                        }
                                        _ => break,
                                    }
                                }
                                if !local_replies.is_empty() {
                                    dev_rd.write_packets(&local_replies);
                                }
                                if batch.is_empty() {
                                    continue;
                                }
                                let ic = dev_rd.dns_interceptor.lock().clone();
                                let forward = if let Some(ic) = ic {
                                    ic.intercept_outbound(batch)
                                } else {
                                    batch
                                };
                                if !forward.is_empty() {
                                    eng_rd.push_packets(&forward);
                                }
                            }
                            Err(_) => {
                                if dev_rd.stopped.load(Ordering::Acquire) {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }
                    }
                })
                .map_err(|e| format!("启动 WinTun 读取线程失败: {e}"))?;

            // Physical gateway transition watcher (Wi-Fi <-> Ethernet <-> Hotspot handoff).
            let dev_watch = Arc::clone(&dev);
            let eng_watch = Arc::clone(&engine);
            rt.spawn(async move {
                let mut last_gw = find_physical_default_gateway(dev_watch.luid_val);
                let mut iv = tokio::time::interval(Duration::from_millis(1500));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    iv.tick().await;
                    if dev_watch.stopped.load(Ordering::Acquire) {
                        break;
                    }
                    let cur = find_physical_default_gateway(dev_watch.luid_val);
                    if cur.is_some() && cur != last_gw {
                        last_gw = cur;
                        let rm = dev_watch.rule_mode.load(Ordering::Acquire);
                        let _ = dev_watch.install_all_routes(rm);
                        eng_watch.handle_network_path_change();
                    }
                }
            });

            Ok(dev)
        }

        pub fn adapter_name(&self) -> &str {
            &self.adapter_name
        }

        pub fn deliver_inbound(&self, packets: Vec<Vec<u8>>) {
            if self.stopped.load(Ordering::Acquire) || packets.is_empty() {
                return;
            }
            let ic = self.dns_interceptor.lock().clone();
            let final_pkts = if let Some(ic) = ic {
                ic.intercept_inbound(packets)
            } else {
                packets
            };
            self.write_packets(&final_pkts);
        }

        pub fn write_packets(&self, packets: &[Vec<u8>]) {
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            for pkt in packets {
                if pkt.is_empty() || pkt.len() > 65535 {
                    continue;
                }
                if let Ok(mut w) = self.session.allocate_send_packet(pkt.len() as u16) {
                    w.bytes_mut().copy_from_slice(pkt);
                    self.session.send_packet(w);
                }
            }
        }

        pub fn set_rule_mode(
            self: &Arc<Self>,
            rule_mode: bool,
            tun_addr_cidr: &str,
            dns_servers: &[String],
            engine: Arc<TsubasaEngine>,
            rt: &tokio::runtime::Handle,
        ) -> Result<(), String> {
            let _ = parse_strict_tun_cidr(tun_addr_cidr)?;
            let parsed_dns = parse_strict_ipv4_dns(dns_servers)?;
            self.rule_mode.store(rule_mode, Ordering::Release);
            let old = self.dns_interceptor.lock().take();
            if let Some(old) = old {
                old.stop();
            }
            if rule_mode {
                let vdns = SplitRules::virtual_dns_ip(tun_addr_cidr);
                let remote_dns = parsed_dns
                    .first()
                    .copied()
                    .unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
                let eng_tx = Arc::clone(&engine);
                let dev_rx = Arc::clone(self);
                let ic = PacketDNSInterceptor::new(
                    vdns,
                    remote_dns,
                    rt.clone(),
                    Arc::new(move |pkt| eng_tx.push_packets(&[pkt])),
                    Arc::new(move |pkts| dev_rx.write_packets(&pkts)),
                );
                ic.set_suppress_https_svcb(!self.allow_http3.load(Ordering::Acquire));
                *self.dns_interceptor.lock() = Some(ic);
                apply_dns_netsh(&[vdns])?;
            } else {
                let list = if parsed_dns.is_empty() {
                    vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
                } else {
                    parsed_dns
                };
                apply_dns_netsh(&list)?;
            }
            self.install_all_routes(rule_mode)
        }

        fn install_all_routes(&self, rule_mode: bool) -> Result<(), String> {
            self.clear_routes();
            let phys = find_physical_default_gateway(self.luid_val);
            let mut added = Vec::with_capacity(if rule_mode { 4200 } else { 16 });

            if let Some(gw) = phys {
                // 1. Server host /32 bypass via physical gateway
                if let Some(sip) = *self.server_ip.lock() {
                    if let Some(row) = add_ipv4_route(sip, 32, gw.next_hop, gw.luid_val, 5) {
                        added.push(row);
                    }
                }
                // 2. Always keep RFC 1918, link-local (169.254.0.0/16), and CGNAT (100.64.0.0/10)
                //    on the physical gateway in both Rule and Global modes (WinTun's on-link /24
                //    still wins over 10.0.0.0/8 by longest-prefix match).
                for &(net, prefix_len) in LAN_BYPASS_CIDRS {
                    if let Some(row) = add_ipv4_route(net, prefix_len, gw.next_hop, gw.luid_val, 5) {
                        added.push(row);
                    }
                }
                // 3. All CN bypass CIDRs in Rule Mode (in-process iphlpapi, ~50ms)
                if rule_mode {
                    for cidr in SplitRules::shared().bypass_cidrs(32) {
                        if let Some(row) =
                            add_ipv4_route(cidr.address(), cidr.prefix_len, gw.next_hop, gw.luid_val, 5)
                        {
                            added.push(row);
                        }
                    }
                }
            }

            // 3. Split default routes (0.0.0.0/1 + 128.0.0.0/1) via WinTun adapter (on-link 0.0.0.0, metric 1)
            if let Some(r1) = add_ipv4_route(Ipv4Addr::new(0, 0, 0, 0), 1, Ipv4Addr::UNSPECIFIED, self.luid_val, 1) {
                added.push(r1);
            }
            if let Some(r2) = add_ipv4_route(Ipv4Addr::new(128, 0, 0, 0), 1, Ipv4Addr::UNSPECIFIED, self.luid_val, 1) {
                added.push(r2);
            }
            *self.installed_routes.lock() = added;

            // 4. Sink global IPv6 (2000::/3) into WinTun when the host has an IPv6 way out,
            //    so Refuser6 immediately answers IPv6 traffic and prevents leaks.
            let had_v6_way_out = ipv6_way_out(&[]).is_some();
            let sink_args = ipv6_sink_netsh_args(&self.adapter_name, true);
            if run_netsh_owned(&sink_args).is_ok() {
                self.ipv6_sink_installed.store(true, Ordering::Release);
                if let Some(leak_src) = ipv6_way_out(&[]) {
                    self.engine.log(format!(
                        "ipv6: {GLOBAL_IPV6_PREFIX} sunk into {} + Refuser6 active (host way-out check: {leak_src})",
                        self.adapter_name
                    ));
                } else {
                    self.engine.log(format!(
                        "ipv6: {GLOBAL_IPV6_PREFIX} sunk into {} + Refuser6 active (zero IPv6 leak)",
                        self.adapter_name
                    ));
                }
            } else if had_v6_way_out {
                self.engine.log(format!(
                    "ipv6: host has global IPv6 way out and installing {GLOBAL_IPV6_PREFIX} sink on {} failed",
                    self.adapter_name
                ));
            }
            Ok(())
        }

        fn clear_routes(&self) {
            let old = std::mem::take(&mut *self.installed_routes.lock());
            for row in old {
                unsafe {
                    let _ = DeleteIpForwardEntry2(&row);
                }
            }
            if self.ipv6_sink_installed.swap(false, Ordering::AcqRel) {
                let del_args = ipv6_sink_netsh_args(&self.adapter_name, false);
                let _ = run_netsh_owned(&del_args);
            }
        }

        pub fn stop(&self) {
            if self.stopped.swap(true, Ordering::AcqRel) {
                return;
            }
            let ic = self.dns_interceptor.lock().take();
            if let Some(ic) = ic {
                ic.stop();
            }
            self.clear_routes();
            let _ = self.session.shutdown();
        }
    }

    impl Drop for WindowsTunDevice {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn load_wintun() -> Result<wintun::Wintun, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "无法解析可执行文件所在目录".to_string())?;
        let candidate: PathBuf = dir.join("wintun.dll");
        verify_wintun_sha256(&candidate)?;
        unsafe { wintun::load_from_path(&candidate) }
            .map_err(|e| format!("加载 wintun.dll 失败 ({}): {e}", candidate.display()))
    }

    fn find_physical_default_gateway(exclude_luid: u64) -> Option<PhysicalGateway> {
        unsafe {
            let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            if GetIpForwardTable2(AF_INET, &mut table).is_err() || table.is_null() {
                return None;
            }
            let count = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
            let mut best: Option<(u32, PhysicalGateway)> = None;
            for r in rows {
                let luid = r.InterfaceLuid.Value;
                if luid == exclude_luid || r.Loopback {
                    continue;
                }
                if r.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let nh = Ipv4Addr::from(u32::from_be(r.NextHop.Ipv4.sin_addr.S_un.S_addr));
                if nh.is_unspecified() || nh.is_loopback() {
                    continue;
                }
                let metric = r.Metric;
                if best.is_none_or(|(m, _)| metric < m) {
                    best = Some((
                        metric,
                        PhysicalGateway {
                            luid_val: luid,
                            next_hop: nh,
                        },
                    ));
                }
            }
            FreeMibTable(table as *const _);
            best.map(|(_, gw)| gw)
        }
    }

    fn make_sockaddr_ipv4(ip: Ipv4Addr) -> SOCKADDR_INET {
        let mut sa = SOCKADDR_INET::default();
        sa.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        sa
    }

    fn add_ipv4_route(
        dest: Ipv4Addr,
        prefix_len: u8,
        next_hop: Ipv4Addr,
        luid_val: u64,
        metric: u32,
    ) -> Option<MIB_IPFORWARD_ROW2> {
        unsafe {
            let mut row = MIB_IPFORWARD_ROW2::default();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = NET_LUID_LH { Value: luid_val };
            row.DestinationPrefix.Prefix = make_sockaddr_ipv4(dest);
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop = make_sockaddr_ipv4(next_hop);
            row.Metric = metric;
            let rc = CreateIpForwardEntry2(&row);
            if rc.is_ok() {
                Some(row)
            } else {
                None
            }
        }
    }

    fn run_netsh(args: &[&str]) -> Result<(), String> {
        let netsh = resolve_netsh_path();
        let out = Command::new(&netsh)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("netsh ({}) 执行失败: {e}", netsh.display()))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(format!("netsh 失败: {stdout} {err}"));
        }
        Ok(())
    }

    fn run_netsh_owned(args: &[String]) -> Result<(), String> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_netsh(&refs)
    }

    fn apply_dns_netsh(servers: &[Ipv4Addr]) -> Result<(), String> {
        if let Some(first) = servers.first() {
            run_netsh(&[
                "interface",
                "ip",
                "set",
                "dns",
                &format!("name={ADAPTER_NAME}"),
                "source=static",
                &format!("addr={first}"),
                "register=NONE",
                "validate=no",
            ])?;
            for (idx, srv) in servers.iter().enumerate().skip(1) {
                let _ = run_netsh(&[
                    "interface",
                    "ip",
                    "add",
                    "dns",
                    &format!("name={ADAPTER_NAME}"),
                    &format!("addr={srv}"),
                    &format!("index={}", idx + 1),
                    "validate=no",
                ]);
            }
        }
        Ok(())
    }

    fn ipv4_mask(prefix: u8) -> Ipv4Addr {
        let m = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        Ipv4Addr::from(m)
    }

    fn resolve_server_ipv4(host: &str) -> Option<Ipv4Addr> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Some(ip);
        }
        use std::net::ToSocketAddrs;
        (host, 443)
            .to_socket_addrs()
            .ok()?
            .find_map(|sa| match sa {
                std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                _ => None,
            })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub struct WindowsTunDevice;

    impl WindowsTunDevice {
        pub fn start(
            _tun_addr_cidr: &str,
            _mtu: usize,
            _server_host: &str,
            _dns_servers: &[String],
            _rule_mode: bool,
            _allow_http3: bool,
            _engine: Arc<TsubasaEngine>,
            _rt: &tokio::runtime::Handle,
        ) -> Result<Arc<Self>, String> {
            Err("TUN 模式仅在 Windows 上可用（当前非 Windows 平台请使用代理模式）".into())
        }
        pub fn adapter_name(&self) -> &str { "" }
        pub fn deliver_inbound(&self, _packets: Vec<Vec<u8>>) {}
        pub fn set_rule_mode(
            self: &Arc<Self>,
            _rule_mode: bool,
            _tun_addr_cidr: &str,
            _dns_servers: &[String],
            _engine: Arc<TsubasaEngine>,
            _rt: &tokio::runtime::Handle,
        ) -> Result<(), String> {
            Ok(())
        }
        pub fn stop(&self) {}
    }
}

pub use imp::WindowsTunDevice;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_win_splits_ipv4_and_refuses_ipv6_tcp_syn_with_rst() {
        let mut refuser = Refuser6::new();
        let mut v4_out = Vec::new();
        let mut v6_replies = Vec::new();
        let now = Instant::now();

        // Minimal IPv4 packet passes straight to v4_out.
        let v4_pkt = vec![0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 0, 42, 1, 1, 1, 1];
        split_v4_and_refuse_v6(&mut refuser, &v4_pkt, now, &mut v4_out, &mut v6_replies);
        assert_eq!(v4_out.len(), 1);
        assert!(v6_replies.is_empty());

        // IPv6 TCP SYN gets an immediate RST reply injected back to WinTun and does not enter v4_out.
        let mut v6_syn = vec![0u8; 60];
        v6_syn[0] = 0x60;
        v6_syn[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6_syn[6] = 6; // TCP
        v6_syn[7] = 64;
        v6_syn[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        v6_syn[24..40].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
        v6_syn[40..42].copy_from_slice(&54321u16.to_be_bytes());
        v6_syn[42..44].copy_from_slice(&443u16.to_be_bytes());
        v6_syn[44..48].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        v6_syn[52] = 5 << 4;
        v6_syn[53] = 0x02; // SYN
        split_v4_and_refuse_v6(&mut refuser, &v6_syn, now, &mut v4_out, &mut v6_replies);
        assert_eq!(v4_out.len(), 1);
        assert_eq!(v6_replies.len(), 1);
        assert_eq!(v6_replies[0][0] >> 4, 6);
        assert_eq!(v6_replies[0][6], 6); // TCP
        assert_eq!(v6_replies[0][53], 0x14); // RST | ACK

        // Verify netsh sink args match upstream 2000::/3 active store.
        let add_args = ipv6_sink_netsh_args("Yamabiko", true);
        assert!(add_args.contains(&"prefix=2000::/3".to_string()));
        assert!(add_args.contains(&"interface=Yamabiko".to_string()));
        assert!(add_args.contains(&"store=active".to_string()));
        let del_args = ipv6_sink_netsh_args("Yamabiko", false);
        assert_eq!(del_args[2], "delete");

        // ipv6_way_out runs cleanly without panicking on any host.
        let _ = ipv6_way_out(&[]);
    }

    #[test]
    fn tun_win_filter_drops_link_only_and_answers_http3_when_enabled() {
        let link_only = LinkOnlyFilter::from_tun_cidr("10.9.0.42/24");
        let mut refuser = Refuser6::new();
        let mut v4_out = Vec::new();
        let mut replies = Vec::new();
        let now = Instant::now();

        // Multicast & subnet broadcast are dropped silently
        let mcast = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 0, 42, 224, 0, 0, 251];
        let bcast = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 0, 42, 10, 9, 0, 255];
        filter_outbound_tun_packet(&link_only, &mut refuser, true, &mcast, now, &mut v4_out, &mut replies);
        filter_outbound_tun_packet(&link_only, &mut refuser, true, &bcast, now, &mut v4_out, &mut replies);
        assert!(v4_out.is_empty());
        assert!(replies.is_empty());

        // UDP:443 QUIC Initial (>= 1200B) answered with QUIC Version Negotiation when block_http3 == true
        let mut q = vec![0u8; 20 + 8 + 1200];
        q[0] = 0x45;
        let tot = q.len() as u16;
        q[2..4].copy_from_slice(&tot.to_be_bytes());
        q[8] = 64;
        q[9] = 17;
        q[12..16].copy_from_slice(&[10, 9, 0, 42]);
        q[16..20].copy_from_slice(&[1, 1, 1, 1]);
        q[20..22].copy_from_slice(&50000u16.to_be_bytes());
        q[22..24].copy_from_slice(&443u16.to_be_bytes());
        q[24..26].copy_from_slice(&1208u16.to_be_bytes());
        q[28] = 0xc3;
        q[29..33].copy_from_slice(&1u32.to_be_bytes());
        q[33] = 8;
        q[34..42].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        q[42] = 4;
        q[43..47].copy_from_slice(&[9, 10, 11, 12]);

        filter_outbound_tun_packet(&link_only, &mut refuser, true, &q, now, &mut v4_out, &mut replies);
        assert!(v4_out.is_empty(), "blocked HTTP/3 Initial must not enter tunnel");
        assert_eq!(replies.len(), 1);
        assert_eq!(&replies[0][28..33], &[0xc0, 0, 0, 0, 0]);

        // With allow_http3 (block_http3 == false), QUIC Initial forwards normally
        filter_outbound_tun_packet(&link_only, &mut refuser, false, &q, now, &mut v4_out, &mut replies);
        assert_eq!(v4_out.len(), 1);
    }

    #[test]
    fn tun_win_hardening_helpers_validate_netsh_dns_cidr_lan_and_wintun_hash() {
        // Explicit SystemRoot\System32\netsh.exe resolution
        let p = resolve_netsh_path_from(Some(r"D:\Windows"));
        assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("netsh.exe"));
        assert!(p.to_string_lossy().contains("System32"));
        assert!(p.to_string_lossy().starts_with(r"D:\Windows"));

        // Invalid SystemRoot falls back to C:\Windows\System32\netsh.exe
        let fallback = resolve_netsh_path_from(Some(r"C:\Windows\..\evil"));
        assert!(fallback.to_string_lossy().starts_with(r"C:\Windows"));

        // Strict TUN CIDR validation
        assert_eq!(
            parse_strict_tun_cidr("10.9.0.42/24").unwrap(),
            (Ipv4Addr::new(10, 9, 0, 42), 24)
        );
        assert!(parse_strict_tun_cidr("127.0.0.1/24").is_err());
        assert!(parse_strict_tun_cidr("0.0.0.0/24").is_err());
        assert!(parse_strict_tun_cidr("10.9.0.42/32").is_err());
        assert!(parse_strict_tun_cidr("10.9.0.42/24 & calc.exe").is_err());

        // Strict IPv4 DNS validation
        let dns = parse_strict_ipv4_dns(&["1.1.1.1".into(), "10.9.0.254".into()]).unwrap();
        assert_eq!(dns, vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(10, 9, 0, 254)]);
        assert!(parse_strict_ipv4_dns(&["1.1.1.1 & whoami".into()]).is_err());
        assert!(parse_strict_ipv4_dns(&["127.0.0.1".into()]).is_err());
        assert!(parse_strict_ipv4_dns(&["0.0.0.0".into()]).is_err());
        assert!(parse_strict_ipv4_dns(&["224.0.0.1".into()]).is_err());

        // LAN bypass CIDRs cover RFC 1918 + link-local + CGNAT
        assert_eq!(LAN_BYPASS_CIDRS.len(), 5);
        assert!(LAN_BYPASS_CIDRS.contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(LAN_BYPASS_CIDRS.contains(&(Ipv4Addr::new(172, 16, 0, 0), 12)));
        assert!(LAN_BYPASS_CIDRS.contains(&(Ipv4Addr::new(192, 168, 0, 0), 16)));
        assert!(LAN_BYPASS_CIDRS.contains(&(Ipv4Addr::new(169, 254, 0, 0), 16)));
        assert!(LAN_BYPASS_CIDRS.contains(&(Ipv4Addr::new(100, 64, 0, 0), 10)));

        // Wintun SHA-256 verification rejects tampered file and missing file
        let tmp_bad = std::env::temp_dir().join(format!(
            "yamabiko-bad-wintun-{}.dll",
            std::process::id()
        ));
        std::fs::write(&tmp_bad, b"not-a-real-wintun-dll").unwrap();
        let err = verify_wintun_sha256(&tmp_bad).unwrap_err();
        assert!(err.contains("SHA-256"));
        let _ = std::fs::remove_file(&tmp_bad);
        assert!(verify_wintun_sha256(&tmp_bad).is_err());
    }
}
