use std::sync::Arc;
use tsubasa_core::TsubasaEngine;

#[cfg(windows)]
mod imp {
    use super::*;
    use std::net::Ipv4Addr;
    use tsubasa_core::{PacketDNSInterceptor, SplitRules};
    use parking_lot::Mutex;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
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
        installed_routes: Mutex<Vec<MIB_IPFORWARD_ROW2>>,
        dns_interceptor: Mutex<Option<Arc<PacketDNSInterceptor>>>,
        server_ip: Mutex<Option<Ipv4Addr>>,
        rule_mode: AtomicBool,
        stopped: Arc<AtomicBool>,
    }

    impl WindowsTunDevice {
        pub fn start(
            tun_addr_cidr: &str,
            mtu: usize,
            server_host: &str,
            dns_servers: &[String],
            rule_mode: bool,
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
            let (local_ip, prefix) = parse_cidr(tun_addr_cidr);
            let mask = ipv4_mask(prefix);

            // Configure interface IPv4, MTU, and DNS via silent netsh.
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

            let active_dns: Vec<String> = if rule_mode {
                vec![SplitRules::virtual_dns_ip(tun_addr_cidr).to_string()]
            } else if dns_servers.is_empty() {
                vec!["1.1.1.1".into(), "8.8.8.8".into()]
            } else {
                dns_servers.to_vec()
            };
            apply_dns_netsh(&active_dns);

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
                installed_routes: Mutex::new(Vec::new()),
                dns_interceptor: Mutex::new(None),
                server_ip: Mutex::new(srv_ip),
                rule_mode: AtomicBool::new(rule_mode),
                stopped: Arc::new(AtomicBool::new(false)),
            });

            if rule_mode {
                let vdns = SplitRules::virtual_dns_ip(tun_addr_cidr);
                let remote_dns = dns_servers
                    .first()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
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
                *dev.dns_interceptor.lock() = Some(interceptor);
            }

            // Install physical bypass routes + split default routes (0.0.0.0/1 & 128.0.0.0/1).
            dev.install_all_routes(rule_mode)?;

            // Dedicated blocking WinTun reader thread (minimum latency, zero Tokio worker starvation).
            let dev_rd = Arc::clone(&dev);
            let eng_rd = Arc::clone(&engine);
            std::thread::Builder::new()
                .name("yamabiko-wintun-rx".into())
                .spawn(move || {
                    while !dev_rd.stopped.load(Ordering::Acquire) {
                        match dev_rd.session.receive_blocking() {
                            Ok(pkt) => {
                                let bytes = pkt.bytes();
                                if bytes.is_empty() || (bytes[0] >> 4) != 4 {
                                    continue;
                                }
                                let mut batch = vec![bytes.to_vec()];
                                for _ in 0..31 {
                                    match dev_rd.session.try_receive() {
                                        Ok(Some(p2)) => {
                                            let b2 = p2.bytes();
                                            if !b2.is_empty() && (b2[0] >> 4) == 4 {
                                                batch.push(b2.to_vec());
                                            }
                                        }
                                        _ => break,
                                    }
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
            self.rule_mode.store(rule_mode, Ordering::Release);
            let old = self.dns_interceptor.lock().take();
            if let Some(old) = old {
                old.stop();
            }
            if rule_mode {
                let vdns = SplitRules::virtual_dns_ip(tun_addr_cidr);
                let remote_dns = dns_servers
                    .first()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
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
                *self.dns_interceptor.lock() = Some(ic);
                apply_dns_netsh(&[vdns.to_string()]);
            } else {
                let list = if dns_servers.is_empty() {
                    vec!["1.1.1.1".into(), "8.8.8.8".into()]
                } else {
                    dns_servers.to_vec()
                };
                apply_dns_netsh(&list);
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
                // 2. All 4,139 bypass CIDRs in Rule Mode (in-process iphlpapi, ~50ms)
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
            Ok(())
        }

        fn clear_routes(&self) {
            let old = std::mem::take(&mut *self.installed_routes.lock());
            for row in old {
                unsafe {
                    let _ = DeleteIpForwardEntry2(&row);
                }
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
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate: PathBuf = dir.join("wintun.dll");
                if candidate.exists() {
                    if let Ok(w) = unsafe { wintun::load_from_path(&candidate) } {
                        return Ok(w);
                    }
                }
            }
        }
        unsafe { wintun::load() }.map_err(|e| format!("未找到 wintun.dll，无法启动 TUN 模式: {e}"))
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
        let out = Command::new("netsh")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("netsh 执行失败: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(format!("netsh 失败: {stdout} {err}"));
        }
        Ok(())
    }

    fn apply_dns_netsh(servers: &[String]) {
        if let Some(first) = servers.first() {
            let _ = run_netsh(&[
                "interface",
                "ip",
                "set",
                "dns",
                &format!("name={ADAPTER_NAME}"),
                "source=static",
                &format!("addr={first}"),
                "register=NONE",
                "validate=no",
            ]);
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
    }

    fn parse_cidr(cidr: &str) -> (Ipv4Addr, u8) {
        let mut parts = cidr.split('/');
        let ip = parts
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(10, 9, 0, 42));
        let pref = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(24)
            .clamp(8, 30);
        (ip, pref)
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
