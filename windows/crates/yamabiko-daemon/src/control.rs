use crate::netstack::UserspaceNetStack;
use crate::proxy::LocalProxyServer;
use crate::sysproxy;
use crate::tun_win::{parse_strict_ipv4_dns, parse_strict_tun_cidr, WindowsTunDevice};
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tsubasa_core::transport::udp_multipath::UDPMultiPath;
use tsubasa_core::{
    decode_hex, derive_psk_hex, ObfsMode, Obfuscator, ServerEndpoint, SplitRules,
    TelemetrySnapshot, TsubasaEngine, TunnelConfig, WireShaper, PSK_SIZE,
};

pub const DAEMON_VERSION: &str = "3.3.0-rust";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Returns the platform-appropriate control authentication token file path:
/// - Windows Service mode: `%ProgramData%\Yamabiko\control.token`
/// - Windows User mode: `%LOCALAPPDATA%\Yamabiko\control.token`
/// - Non-Windows preview: `$HOME/.yamabiko-preview/{service-,}control.token`
pub fn control_token_path(is_service: bool) -> PathBuf {
    #[cfg(windows)]
    {
        if is_service {
            let base = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            base.join("Yamabiko").join("control.token")
        } else {
            let base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            base.join("Yamabiko").join("control.token")
        }
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".yamabiko-preview"))
            .unwrap_or_else(|| PathBuf::from("/tmp/yamabiko-preview"));
        let name = if is_service {
            "service-control.token"
        } else {
            "control.token"
        };
        base.join(name)
    }
}

/// Generates a 256-bit cryptographically random hex Bearer token using OS CSPRNG.
pub fn generate_control_token() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let mut hex = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Constant-time byte-slice equality check (resistant to timing side-channels).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn reject_symlink_path(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("拒绝符号链接路径: {}", path.display()));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!("拒绝重解析点路径: {}", path.display()));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("检查路径失败 ({}): {e}", path.display())),
    }
}

fn write_control_token_file(path: &Path, token: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        reject_symlink_path(parent)?;
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建控制令牌目录失败 ({}): {e}", parent.display()))?;
        reject_symlink_path(parent)?;
    }
    reject_symlink_path(path)?;

    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("control.token"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let _ = std::fs::remove_file(&tmp_path);

    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("创建临时控制令牌文件失败 ({}): {e}", tmp_path.display()))?;
        f.write_all(token.as_bytes())
            .and_then(|_| f.flush())
            .map_err(|e| format!("写入控制令牌失败: {e}"))?;
    }

    #[cfg(windows)]
    {
        // On Windows `std::fs::rename` fails if the destination already exists.
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("原子更新控制令牌失败 ({}): {e}", path.display())
    })?;
    Ok(())
}

fn remove_control_token_if_owned(path: &Path, expected_token: &str) {
    if let Ok(existing) = std::fs::read_to_string(path) {
        if constant_time_eq(existing.trim().as_bytes(), expected_token.as_bytes()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Validates a `/connect` payload before touching WinTun, `netsh.exe`, or local listeners.
pub fn validate_connect_request(req: &DaemonConnectRequest) -> Result<(), String> {
    if !req.mode.eq_ignore_ascii_case("proxy") && !req.mode.eq_ignore_ascii_case("tun") {
        return Err(format!("无效的流量模式: {}", req.mode));
    }
    if req.socks_port != 0 && req.socks_port < 1024 {
        return Err(format!("SOCKS5 端口必须为 0 或 >= 1024: {}", req.socks_port));
    }
    if req.http_port != 0 && req.http_port < 1024 {
        return Err(format!("HTTP 端口必须为 0 或 >= 1024: {}", req.http_port));
    }
    let rp = req.tunnel.routing_policy.trim();
    if !rp.is_empty() && !rp.eq_ignore_ascii_case("rule") && !rp.eq_ignore_ascii_case("global") {
        return Err(format!("无效的分流策略: {}", req.tunnel.routing_policy));
    }
    let ep = ServerEndpoint::parse(&req.tunnel.server)
        .ok_or_else(|| "服务器地址格式无效（需要 主机:端口）".to_string())?;
    if ep.host.is_empty()
        || ep.host.len() > 255
        || !ep
            .host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(format!("服务器主机名包含非法字符: {}", ep.host));
    }
    if ep.port == 0 {
        return Err("服务器端口无效".into());
    }
    parse_strict_tun_cidr(&req.tunnel.tun_addr)?;
    parse_strict_ipv4_dns(&req.tunnel.dns)?;
    if req.tunnel.tun_mtu != 0 && !(576..=1500).contains(&req.tunnel.tun_mtu) {
        return Err(format!("TUN MTU 必须在 576..=1500 之间: {}", req.tunnel.tun_mtu));
    }
    let sni = req.tunnel.tcp_sni.trim();
    if !sni.is_empty()
        && (sni.len() > 255
            || !sni
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    {
        return Err(format!("TLS SNI 包含非法字符: {sni}"));
    }
    let tr = req.tunnel.transport.trim().to_ascii_lowercase();
    if !tr.is_empty()
        && !matches!(
            tr.as_str(),
            "auto" | "udp" | "tcp" | "faketcp" | "faketcp-auto"
        )
    {
        return Err(format!("无效的传输通道: {}", req.tunnel.transport));
    }
    let look = req.tunnel.look.trim().to_ascii_lowercase();
    if !look.is_empty() && look != "quic" && look != "tls" {
        return Err(format!("无效的浏览器拟态模式: {}", req.tunnel.look));
    }
    let look_name = req.tunnel.look_name.trim();
    if !look_name.is_empty()
        && (look_name.len() > 255
            || !look_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    {
        return Err(format!("伪装域名 (look_name) 包含非法字符: {look_name}"));
    }
    if !look.is_empty() && req.tunnel.effective_look_name().is_empty() {
        return Err(format!("浏览器拟态模式 look={look} 需要配置伪装域名 (look_name / sni)"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct DaemonConnectRequest {
    pub tunnel: TunnelConfig,
    #[serde(default = "default_mode")]
    pub mode: String, // "proxy" | "tun"
    #[serde(default = "default_socks")]
    pub socks_port: u16,
    #[serde(default = "default_http")]
    pub http_port: u16,
}

fn default_mode() -> String { "proxy".into() }
fn default_socks() -> u16 { 1080 }
fn default_http() -> u16 { 1081 }

#[derive(Debug, Deserialize)]
struct DaemonModeRequest {
    mode: String,
}

#[derive(Debug, Deserialize)]
struct DaemonPolicyRequest {
    policy: String,
}

#[derive(Debug, Deserialize)]
struct DaemonRulesRequest {
    version: String,
    #[serde(rename = "packedBase64")]
    packed_base64: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeCheckSpec {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub psk_hex: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub look: String,
    #[serde(default)]
    pub look_name: String,
    #[serde(default)]
    pub tcp_sni: String,
    #[serde(default = "default_true")]
    pub obfs_enabled: bool,
    #[serde(default)]
    pub obfs_prefix: String,
    #[serde(default = "default_true")]
    pub enable_pq: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct DaemonNodeCheckRequest {
    nodes: Vec<NodeCheckSpec>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeCheckResult {
    pub id: String,
    pub name: String,
    pub server: String,
    /// `"ok"` | `"unchecked"` | `"timeout"`
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
struct DaemonNodeCheckResponse {
    ok: bool,
    results: Vec<NodeCheckResult>,
}

#[derive(Debug, Serialize)]
pub struct DaemonStatusResponse {
    ok: bool,
    running: bool,
    mode: String,
    #[serde(rename = "routingPolicy")]
    routing_policy: String,
    #[serde(rename = "tunName")]
    tun_name: String,
    #[serde(rename = "socksPort")]
    socks_port: u16,
    #[serde(rename = "httpPort")]
    http_port: u16,
    #[serde(rename = "isService")]
    is_service: bool,
    version: String,
    telemetry: TelemetrySnapshot,
}

#[derive(Debug, Serialize)]
struct SimpleError {
    ok: bool,
    error: String,
}

struct ControllerState {
    running: bool,
    mode: String,
    routing_policy: String,
    socks_port: u16,
    http_port: u16,
    active_tunnel: Option<TunnelConfig>,
    netstack: Option<Arc<UserspaceNetStack>>,
    tun_dev: Option<Arc<WindowsTunDevice>>,
}

pub struct DaemonController {
    rt: tokio::runtime::Handle,
    is_service: bool,
    engine: Arc<TsubasaEngine>,
    proxy: Arc<LocalProxyServer>,
    op_lock: tokio::sync::Mutex<()>,
    state: Mutex<ControllerState>,
}

impl DaemonController {
    pub fn new(rt: tokio::runtime::Handle, is_service: bool) -> Arc<Self> {
        let engine = TsubasaEngine::new(rt.clone());
        let proxy = LocalProxyServer::new();
        Arc::new(Self {
            rt,
            is_service,
            engine,
            proxy,
            op_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(ControllerState {
                running: false,
                mode: "proxy".into(),
                routing_policy: "rule".into(),
                socks_port: 1080,
                http_port: 1081,
                active_tunnel: None,
                netstack: None,
                tun_dev: None,
            }),
        })
    }

    pub async fn connect(&self, req: DaemonConnectRequest) -> Result<(), String> {
        validate_connect_request(&req)?;
        let _guard = self.op_lock.lock().await;
        self.disconnect_locked().await;

        let ep = ServerEndpoint::parse(&req.tunnel.server)
            .ok_or_else(|| "服务器地址格式无效".to_string())?;
        let tr = req.tunnel.transport.trim().to_ascii_lowercase();
        if tr == "faketcp" || tr == "faketcp-auto" {
            let probe = crate::faketcp_win::probe_windivert_availability(self.is_service, None);
            let port_note = if req.tunnel.fake_tcp_port > 0 {
                format!(" (fake_tcp_port={})", req.tunnel.fake_tcp_port)
            } else {
                String::new()
            };
            self.engine.log(format!(
                "faketcp-win{port_note}: {}",
                probe.status_message()
            ));
        }
        let rule_mode = req.tunnel.is_rule_mode();
        let want_tun = req.mode.eq_ignore_ascii_case("tun");
        let socks_port = if req.socks_port > 0 { req.socks_port } else { 1080 };
        let http_port = if req.http_port > 0 { req.http_port } else { 1081 };

        if want_tun {
            // TUN mode: WinTun + iphlpapi routes + Smart-DNS interceptor
            let tun = WindowsTunDevice::start(
                &req.tunnel.tun_addr,
                req.tunnel.tun_mtu,
                &ep.host,
                &req.tunnel.dns,
                rule_mode,
                req.tunnel.allow_http3,
                Arc::clone(&self.engine),
                &self.rt,
            )?;

            let tun_rx = Arc::clone(&tun);
            if let Err(e) = self
                .engine
                .start(
                    req.tunnel.clone(),
                    Arc::new(move |pkts| tun_rx.deliver_inbound(pkts)),
                )
                .await
            {
                tun.stop();
                return Err(e.to_string());
            }

            if !self.is_service {
                let _ = sysproxy::disable();
            }

            let mut st = self.state.lock();
            st.running = true;
            st.mode = "tun".into();
            st.routing_policy = if rule_mode { "rule".into() } else { "global".into() };
            st.socks_port = socks_port;
            st.http_port = http_port;
            st.active_tunnel = Some(req.tunnel);
            st.tun_dev = Some(tun);
            st.netstack = None;
            drop(st);
            self.schedule_post_connect_trim();
            Ok(())
        } else {
            // Proxy mode: Zero-Admin smoltcp userspace IPv4/TCP/UDP stack + SOCKS5/HTTP proxy
            let eng_tx = Arc::clone(&self.engine);
            let netstack = UserspaceNetStack::start(
                &req.tunnel.tun_addr,
                req.tunnel.tun_mtu,
                &self.rt,
                Arc::new(move |pkts| eng_tx.push_packets(pkts)),
            );

            let ns_rx = Arc::clone(&netstack);
            if let Err(e) = self
                .engine
                .start(
                    req.tunnel.clone(),
                    Arc::new(move |pkts| ns_rx.inject_inbound(pkts)),
                )
                .await
            {
                netstack.stop();
                return Err(e.to_string());
            }

            let bound = match self
                .proxy
                .start(
                    socks_port,
                    http_port,
                    Arc::clone(&netstack),
                    Arc::clone(&self.engine),
                    &req.tunnel.dns,
                    rule_mode,
                    &self.rt,
                )
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    self.engine.stop();
                    netstack.stop();
                    return Err(e);
                }
            };

            let mut st = self.state.lock();
            st.running = true;
            st.mode = "proxy".into();
            st.routing_policy = if rule_mode { "rule".into() } else { "global".into() };
            st.socks_port = bound.socks_port;
            st.http_port = bound.http_port;
            st.active_tunnel = Some(req.tunnel);
            st.netstack = Some(netstack);
            st.tun_dev = None;
            drop(st);
            self.schedule_post_connect_trim();
            Ok(())
        }
    }

    fn schedule_post_connect_trim(&self) {
        self.rt.spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            crate::service_win::trim_working_set();
        });
    }

    /// Probes candidate nodes concurrently over plain `tokio::net::UdpSocket` (NEVER loading
    /// `WinDivert.dll`!). Matches upstream `yamabiko v312.25` `/nodes` behavior:
    /// - Caps total probe wall time to 6 seconds with up to 16 concurrent workers.
    /// - Leaves TCP-only (`tcp` / `look=tls`) and `faketcp + look` nodes `"unchecked"`.
    /// - Marks unanswered `faketcp` / `faketcp-auto` nodes `"unchecked"` instead of dead.
    pub async fn check_nodes(&self, nodes: Vec<NodeCheckSpec>) -> Vec<NodeCheckResult> {
        let count = nodes.len().min(64);
        let sem = Arc::new(tokio::sync::Semaphore::new(16));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        let mut handles = Vec::with_capacity(count);

        for (idx, spec) in nodes.into_iter().take(count).enumerate() {
            let sem_c = Arc::clone(&sem);
            handles.push(self.rt.spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let res = probe_single_node(spec, deadline).await;
                (idx, res)
            }));
        }

        let mut ordered: Vec<Option<NodeCheckResult>> = vec![None; count];
        for h in handles {
            if let Ok((idx, res)) = h.await {
                if idx < ordered.len() {
                    ordered[idx] = Some(res);
                }
            }
        }
        ordered.into_iter().flatten().collect()
    }

    pub async fn disconnect(&self) {
        let _guard = self.op_lock.lock().await;
        self.disconnect_locked().await;
    }

    async fn disconnect_locked(&self) {
        self.proxy.stop().await;
        self.engine.stop();
        let (old_ns, old_tun) = {
            let mut st = self.state.lock();
            st.running = false;
            st.active_tunnel = None;
            (st.netstack.take(), st.tun_dev.take())
        };
        if let Some(ns) = old_ns {
            ns.stop();
        }
        if let Some(tun) = old_tun {
            tun.stop();
        }
    }

    pub async fn set_mode(&self, new_mode: String) -> Result<(), String> {
        let (running, cur_tunnel, socks, http) = {
            let st = self.state.lock();
            (st.running, st.active_tunnel.clone(), st.socks_port, st.http_port)
        };
        if !running {
            let mut st = self.state.lock();
            st.mode = if new_mode.eq_ignore_ascii_case("tun") {
                "tun".into()
            } else {
                "proxy".into()
            };
            return Ok(());
        }
        let Some(tunnel) = cur_tunnel else {
            return Ok(());
        };
        self.connect(DaemonConnectRequest {
            tunnel,
            mode: new_mode,
            socks_port: socks,
            http_port: http,
        })
        .await
    }

    pub async fn set_policy(&self, policy: String) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        let rule_mode = !policy.eq_ignore_ascii_case("global");
        let (running, mode, tun_dev, active_tunnel) = {
            let mut st = self.state.lock();
            let pol = if rule_mode { "rule".to_string() } else { "global".to_string() };
            st.routing_policy = pol.clone();
            if let Some(ref mut t) = st.active_tunnel {
                t.routing_policy = pol;
            }
            (st.running, st.mode.clone(), st.tun_dev.clone(), st.active_tunnel.clone())
        };
        if !running {
            self.engine.set_routing_policy(rule_mode);
            return Ok(());
        }
        // Keep LocalTCPBridge's virtual DNS IP synchronized with the active policy.
        self.engine.set_routing_policy(rule_mode);
        if mode == "proxy" {
            self.proxy.set_rule_mode(rule_mode);
        } else if let (Some(tun), Some(cfg)) = (tun_dev, active_tunnel) {
            tun.set_rule_mode(
                rule_mode,
                &cfg.tun_addr,
                &cfg.dns,
                Arc::clone(&self.engine),
                &self.rt,
            )?;
        }
        self.engine.log(format!(
            "routing policy switched -> {}",
            if rule_mode { "rule" } else { "global" }
        ));
        Ok(())
    }

    pub async fn apply_rules(&self, version: String, packed_base64: String) -> Result<(String, usize), String> {
        let count = SplitRules::shared()
            .apply_packed_base64(&packed_base64, &version)
            .ok_or_else(|| "规则数据无效".to_string())?;
        let ver = SplitRules::shared().rule_version();
        let (running, mode, policy) = {
            let st = self.state.lock();
            (st.running, st.mode.clone(), st.routing_policy.clone())
        };
        if running && policy == "rule" {
            if mode == "proxy" {
                self.proxy.set_rule_mode(true);
            } else {
                let _ = self.set_policy("rule".into()).await;
            }
        }
        self.engine
            .log(format!("split rules updated -> {ver} ({count} CIDRs)"));
        Ok((ver, count))
    }

    pub fn status(&self) -> DaemonStatusResponse {
        let st = self.state.lock();
        DaemonStatusResponse {
            ok: true,
            running: st.running,
            mode: st.mode.clone(),
            routing_policy: st.routing_policy.clone(),
            tun_name: st
                .tun_dev
                .as_ref()
                .map(|t| t.adapter_name().to_string())
                .unwrap_or_default(),
            socks_port: st.socks_port,
            http_port: st.http_port,
            is_service: self.is_service,
            version: DAEMON_VERSION.to_string(),
            telemetry: self.engine.telemetry_snapshot(),
        }
    }
}

pub async fn run_control_server(
    port: u16,
    is_service: bool,
    stop_notify: Arc<Notify>,
) -> Result<(), String> {
    if !is_service {
        sysproxy::recover_if_dirty();
    }

    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| format!("控制面端口 127.0.0.1:{port} 绑定失败: {e}"))?;
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);

    let token_path = control_token_path(is_service);
    let auth_token = Arc::new(generate_control_token());
    write_control_token_file(&token_path, &auth_token)?;

    let res = run_control_server_on_listener(
        listener,
        actual_port,
        is_service,
        Arc::clone(&auth_token),
        stop_notify,
    )
    .await;
    remove_control_token_if_owned(&token_path, &auth_token);
    res
}

async fn run_control_server_on_listener(
    listener: TcpListener,
    expected_port: u16,
    is_service: bool,
    auth_token: Arc<String>,
    stop_notify: Arc<Notify>,
) -> Result<(), String> {
    let rt = tokio::runtime::Handle::current();
    let controller = DaemonController::new(rt.clone(), is_service);

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let ctrl = Arc::clone(&controller);
                        let stop = Arc::clone(&stop_notify);
                        let tok = Arc::clone(&auth_token);
                        rt.spawn(async move {
                            handle_http_conn(stream, expected_port, tok, ctrl, stop).await;
                        });
                    }
                    Err(_) => break,
                }
            }
            _ = stop_notify.notified() => break,
        }
    }

    controller.disconnect().await;
    Ok(())
}

fn is_allowed_host_header(host: &str, expected_port: u16) -> bool {
    let h = host.trim();
    let expected_ip = format!("127.0.0.1:{expected_port}");
    let expected_local = format!("localhost:{expected_port}");
    h.eq_ignore_ascii_case(&expected_ip) || h.eq_ignore_ascii_case(&expected_local)
}

async fn handle_http_conn(
    mut stream: TcpStream,
    expected_port: u16,
    auth_token: Arc<String>,
    ctrl: Arc<DaemonController>,
    stop_notify: Arc<Notify>,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            write_json(
                &mut stream,
                413,
                &SimpleError {
                    ok: false,
                    error: "headers too large".into(),
                },
            )
            .await;
            return;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    };

    let Ok(header_str) = std::str::from_utf8(&buf[..header_end - 4]) else {
        write_json(
            &mut stream,
            400,
            &SimpleError {
                ok: false,
                error: "invalid header encoding".into(),
            },
        )
        .await;
        return;
    };

    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(path), Some(_ver)) = (parts.next(), parts.next(), parts.next()) else {
        write_json(
            &mut stream,
            400,
            &SimpleError {
                ok: false,
                error: "malformed request line".into(),
            },
        )
        .await;
        return;
    };
    let method = method.to_string();
    let path = path.to_string();

    let mut host_hdr: Option<&str> = None;
    let mut auth_hdr: Option<&str> = None;
    let mut content_len_hdr: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            write_json(
                &mut stream,
                400,
                &SimpleError {
                    ok: false,
                    error: "malformed header".into(),
                },
            )
            .await;
            return;
        };
        let key = k.trim();
        let val = v.trim();

        // Reject browser-originated cross-origin / fetch requests immediately (blocks CSRF & DNS rebinding).
        if key.eq_ignore_ascii_case("origin")
            || key.eq_ignore_ascii_case("sec-fetch-site")
            || key.eq_ignore_ascii_case("sec-fetch-mode")
            || key.eq_ignore_ascii_case("sec-fetch-dest")
        {
            write_json(
                &mut stream,
                403,
                &SimpleError {
                    ok: false,
                    error: "browser cross-origin requests are forbidden".into(),
                },
            )
            .await;
            return;
        }

        if key.eq_ignore_ascii_case("transfer-encoding") {
            write_json(
                &mut stream,
                400,
                &SimpleError {
                    ok: false,
                    error: "transfer-encoding is not supported".into(),
                },
            )
            .await;
            return;
        }

        if key.eq_ignore_ascii_case("host") {
            if host_hdr.is_some() {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: "duplicate host header".into(),
                    },
                )
                .await;
                return;
            }
            host_hdr = Some(val);
        } else if key.eq_ignore_ascii_case("authorization") {
            if auth_hdr.is_some() {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: "duplicate authorization header".into(),
                    },
                )
                .await;
                return;
            }
            auth_hdr = Some(val);
        } else if key.eq_ignore_ascii_case("content-length") {
            if content_len_hdr.is_some() {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: "duplicate content-length header".into(),
                    },
                )
                .await;
                return;
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: "invalid content-length".into(),
                    },
                )
                .await;
                return;
            }
            let Ok(cl) = val.parse::<usize>() else {
                write_json(
                    &mut stream,
                    413,
                    &SimpleError {
                        ok: false,
                        error: "payload too large".into(),
                    },
                )
                .await;
                return;
            };
            content_len_hdr = Some(cl);
        }
    }

    // Strict Host validation (blocks DNS rebinding).
    let Some(host_val) = host_hdr else {
        write_json(
            &mut stream,
            403,
            &SimpleError {
                ok: false,
                error: "missing host header".into(),
            },
        )
        .await;
        return;
    };
    if !is_allowed_host_header(host_val, expected_port) {
        write_json(
            &mut stream,
            403,
            &SimpleError {
                ok: false,
                error: "forbidden host header".into(),
            },
        )
        .await;
        return;
    }

    // Constant-time Bearer authentication required on ALL endpoints (including /health).
    let authorized = auth_hdr
        .and_then(|v| v.split_once(' '))
        .is_some_and(|(scheme, tok)| {
            scheme.eq_ignore_ascii_case("bearer")
                && constant_time_eq(tok.trim().as_bytes(), auth_token.as_bytes())
        });
    if !authorized {
        write_json(
            &mut stream,
            401,
            &SimpleError {
                ok: false,
                error: "unauthorized".into(),
            },
        )
        .await;
        return;
    }

    let content_len = content_len_hdr.unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        write_json(
            &mut stream,
            413,
            &SimpleError {
                ok: false,
                error: "payload too large".into(),
            },
        )
        .await;
        return;
    }
    let Some(total_needed) = header_end.checked_add(content_len) else {
        write_json(
            &mut stream,
            413,
            &SimpleError {
                ok: false,
                error: "payload too large".into(),
            },
        )
        .await;
        return;
    };
    while buf.len() < total_needed {
        if buf.len() > header_end + MAX_BODY_BYTES {
            write_json(
                &mut stream,
                413,
                &SimpleError {
                    ok: false,
                    error: "payload too large".into(),
                },
            )
            .await;
            return;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    }
    let body = &buf[header_end..total_needed];

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            #[derive(Serialize)]
            struct Health {
                ok: bool,
                version: &'static str,
                #[serde(rename = "isService")]
                is_service: bool,
            }
            write_json(
                &mut stream,
                200,
                &Health {
                    ok: true,
                    version: DAEMON_VERSION,
                    is_service: ctrl.is_service,
                },
            )
            .await;
        }
        ("GET", "/status") => {
            write_json(&mut stream, 200, &ctrl.status()).await;
        }
        ("GET", "/logs") => {
            write_json(&mut stream, 200, &ctrl.engine.logs_snapshot()).await;
        }
        ("POST", "/connect") => match serde_json::from_slice::<DaemonConnectRequest>(body) {
            Ok(req) => {
                if let Err(e) = validate_connect_request(&req) {
                    write_json(&mut stream, 400, &SimpleError { ok: false, error: e }).await;
                } else {
                    match ctrl.connect(req).await {
                        Ok(()) => write_json(&mut stream, 200, &ctrl.status()).await,
                        Err(e) => {
                            write_json(&mut stream, 500, &SimpleError { ok: false, error: e }).await
                        }
                    }
                }
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: format!("invalid json: {e}"),
                    },
                )
                .await
            }
        },
        ("POST", "/disconnect") => {
            ctrl.disconnect().await;
            write_json(&mut stream, 200, &ctrl.status()).await;
        }
        ("POST", "/mode") => match serde_json::from_slice::<DaemonModeRequest>(body) {
            Ok(req) => {
                if !req.mode.eq_ignore_ascii_case("proxy")
                    && !req.mode.eq_ignore_ascii_case("tun")
                {
                    write_json(
                        &mut stream,
                        400,
                        &SimpleError {
                            ok: false,
                            error: format!("invalid mode: {}", req.mode),
                        },
                    )
                    .await;
                } else {
                    match ctrl.set_mode(req.mode).await {
                        Ok(()) => write_json(&mut stream, 200, &ctrl.status()).await,
                        Err(e) => {
                            write_json(&mut stream, 500, &SimpleError { ok: false, error: e }).await
                        }
                    }
                }
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: format!("invalid json: {e}"),
                    },
                )
                .await
            }
        },
        ("POST", "/policy") => match serde_json::from_slice::<DaemonPolicyRequest>(body) {
            Ok(req) => {
                if !req.policy.eq_ignore_ascii_case("rule")
                    && !req.policy.eq_ignore_ascii_case("global")
                {
                    write_json(
                        &mut stream,
                        400,
                        &SimpleError {
                            ok: false,
                            error: format!("invalid policy: {}", req.policy),
                        },
                    )
                    .await;
                } else {
                    match ctrl.set_policy(req.policy).await {
                        Ok(()) => write_json(&mut stream, 200, &ctrl.status()).await,
                        Err(e) => {
                            write_json(&mut stream, 500, &SimpleError { ok: false, error: e }).await
                        }
                    }
                }
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: format!("invalid json: {e}"),
                    },
                )
                .await
            }
        },
        ("POST", "/rules") => match serde_json::from_slice::<DaemonRulesRequest>(body) {
            Ok(req) => match ctrl.apply_rules(req.version, req.packed_base64).await {
                Ok((ver, count)) => {
                    #[derive(Serialize)]
                    struct RulesReply {
                        ok: bool,
                        version: String,
                        count: usize,
                    }
                    write_json(
                        &mut stream,
                        200,
                        &RulesReply {
                            ok: true,
                            version: ver,
                            count,
                        },
                    )
                    .await;
                }
                Err(e) => write_json(&mut stream, 400, &SimpleError { ok: false, error: e }).await,
            },
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: format!("invalid json: {e}"),
                    },
                )
                .await
            }
        },
        ("POST", "/nodes/check") => match serde_json::from_slice::<DaemonNodeCheckRequest>(body) {
            Ok(req) => {
                let results = ctrl.check_nodes(req.nodes).await;
                write_json(
                    &mut stream,
                    200,
                    &DaemonNodeCheckResponse { ok: true, results },
                )
                .await;
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &SimpleError {
                        ok: false,
                        error: format!("invalid json: {e}"),
                    },
                )
                .await
            }
        },
        ("POST", "/shutdown") => {
            ctrl.disconnect().await;
            write_json(&mut stream, 200, &serde_json::json!({ "ok": true })).await;
            stop_notify.notify_waiters();
        }
        _ => {
            write_json(
                &mut stream,
                404,
                &SimpleError {
                    ok: false,
                    error: "not found".into(),
                },
            )
            .await;
        }
    }
}

async fn write_json<T: Serialize>(stream: &mut TcpStream, status: u16, payload: &T) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;
}

/// Non-WinDivert UDP handshake reachability probe for a single node (`yamabiko v312.25`).
async fn probe_single_node(spec: NodeCheckSpec, deadline: std::time::Instant) -> NodeCheckResult {
    let tr = spec.transport.trim().to_ascii_lowercase();
    let look = spec.look.trim().to_ascii_lowercase();
    let is_faketcp = tr == "faketcp" || tr == "faketcp-auto";
    let base = |status: &'static str, rtt_ms: Option<u64>, error: Option<String>| NodeCheckResult {
        id: spec.id.clone(),
        name: spec.name.clone(),
        server: spec.server.clone(),
        status,
        rtt_ms,
        error,
    };

    // Never probe TCP-only nodes or Fake-TCP + look (never load WinDivert for probes!).
    if tr == "tcp" || look == "tls" || (is_faketcp && !look.is_empty()) {
        return base("unchecked", None, None);
    }
    let Some(ep) = ServerEndpoint::parse(&spec.server) else {
        return base("timeout", None, Some("服务器地址无效".into()));
    };
    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    if rem.is_zero() {
        return base(if is_faketcp { "unchecked" } else { "timeout" }, None, None);
    }

    let psk_hex = if !spec.psk_hex.trim().is_empty() {
        spec.psk_hex.trim().to_string()
    } else if !spec.password.trim().is_empty() {
        let pw = spec.password.trim().to_string();
        match tokio::task::spawn_blocking(move || derive_psk_hex(&pw)).await {
            Ok(h) => h,
            Err(_) => return base("timeout", None, Some("密钥派生失败".into())),
        }
    } else {
        return base("unchecked", None, Some("未配置密钥".into()));
    };
    let Some(psk) = decode_hex(&psk_hex).filter(|b| b.len() == PSK_SIZE) else {
        return base("timeout", None, Some("密钥格式无效".into()));
    };

    let look_quic = look == "quic";
    let look_name = if !spec.look_name.trim().is_empty() {
        spec.look_name.trim().to_string()
    } else {
        spec.tcp_sni.trim().to_string()
    };
    if look_quic && look_name.is_empty() {
        return base("unchecked", None, Some("缺少伪装域名".into()));
    }

    let mode = ObfsMode::from_wire_name(&spec.obfs_prefix);
    let allow_cap312 = look_quic || !spec.obfs_enabled || mode.supports_cap312();
    let shaper: Option<Arc<dyn WireShaper>> = if !look_quic && spec.obfs_enabled {
        Some(Arc::new(Obfuscator::new(&psk, mode)))
    } else {
        None
    };

    let rem_s = deadline
        .saturating_duration_since(std::time::Instant::now())
        .as_secs_f64()
        .clamp(0.5, 3.5);
    let cancel: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(move || std::time::Instant::now() >= deadline);

    match UDPMultiPath::dial_path0(
        &ep,
        &psk,
        shaper,
        None,
        spec.enable_pq,
        allow_cap312,
        false,
        look_quic,
        &look_name,
        rem_s,
        cancel,
    )
    .await
    {
        Ok((_, p0)) => base("ok", Some(p0.hs_rtt.as_millis().max(1) as u64), None),
        Err(e) => {
            if is_faketcp {
                base("unchecked", None, None)
            } else {
                base("timeout", None, Some(e.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn raw_http(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect");
        s.write_all(req.as_bytes()).await.expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn control_server_enforces_auth_host_origin_sec_fetch_body_and_input_validation() {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = generate_control_token();
        assert_eq!(token.len(), 64);
        assert!(constant_time_eq(token.as_bytes(), token.as_bytes()));
        assert!(!constant_time_eq(token.as_bytes(), b"wrong"));

        let stop = Arc::new(Notify::new());
        let stop_srv = Arc::clone(&stop);
        let tok_srv = Arc::new(token.clone());
        let srv = tokio::spawn(async move {
            let _ = run_control_server_on_listener(listener, port, false, tok_srv, stop_srv).await;
        });

        // 1. Unauthenticated GET /health -> 401
        let r = raw_http(port, &format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 401"), "got: {r}");

        // 2. Wrong Bearer token -> 401
        let r = raw_http(
            port,
            &format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer deadbeef\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 401"), "got: {r}");

        // 3. Evil Host (DNS rebinding) even with valid token -> 403
        let r = raw_http(
            port,
            &format!("GET /health HTTP/1.1\r\nHost: evil.example:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "got: {r}");

        // 4. Origin header (CSRF) even with valid token -> 403
        let r = raw_http(
            port,
            &format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "got: {r}");

        // 5. Sec-Fetch-Site header even with valid token -> 403
        let r = raw_http(
            port,
            &format!("GET /health HTTP/1.1\r\nHost: localhost:{port}\r\nSec-Fetch-Site: cross-site\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "got: {r}");

        // 6. Negative Content-Length -> 400
        let r = raw_http(
            port,
            &format!("POST /policy HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: -1\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "got: {r}");

        // 7. Oversized Content-Length -> 413
        let r = raw_http(
            port,
            &format!("POST /rules HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 99999999\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 413"), "got: {r}");

        // 8. Authenticated GET /health + localhost Host -> 200
        let r = raw_http(
            port,
            &format!("GET /health HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"), "got: {r}");

        // 9. Malicious /connect payloads (DNS injection, bad tunAddr, bad server, privileged port) -> 400
        let bad_payloads = [
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1 & calc.exe"] },
                "mode": "tun", "socks_port": 1080, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "127.0.0.1/24", "dns": ["1.1.1.1"] },
                "mode": "tun", "socks_port": 1080, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "evil.com;whoami:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1"] },
                "mode": "proxy", "socks_port": 1080, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1"] },
                "mode": "proxy", "socks_port": 80, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1"], "look": "http3", "look_name": "www.cloudflare.com" },
                "mode": "proxy", "socks_port": 1080, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1"], "look": "quic" },
                "mode": "proxy", "socks_port": 1080, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1"], "look": "quic", "look_name": "bad;host.com" },
                "mode": "proxy", "socks_port": 1080, "http_port": 1081
            }),
            serde_json::json!({
                "tunnel": { "server": "1.2.3.4:443", "psk_hex": "00", "tun_addr": "10.9.0.42/24", "dns": ["1.1.1.1"], "transport": "kcp" },
                "mode": "proxy", "socks_port": 1080, "http_port": 1081
            }),
        ];
        for p in bad_payloads {
            let body = serde_json::to_string(&p).unwrap();
            let req = format!(
                "POST /connect HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let r = raw_http(port, &req).await;
            assert!(r.starts_with("HTTP/1.1 400"), "expected 400 for {body}, got: {r}");
        }

        // 10. Valid v3.2.0 look=quic & faketcp-auto payloads pass validate_connect_request
        let good_look: DaemonConnectRequest = serde_json::from_value(serde_json::json!({
            "tunnel": {
                "server": "1.2.3.4:443",
                "psk_hex": "00",
                "tun_addr": "10.9.0.42/24",
                "dns": ["1.1.1.1"],
                "transport": "faketcp-auto",
                "look": "quic",
                "look_name": "www.cloudflare.com",
                "fake_tcp_port": 25443,
                "enable_pq": true
            },
            "mode": "proxy",
            "socks_port": 1080,
            "http_port": 1081
        }))
        .unwrap();
        assert!(validate_connect_request(&good_look).is_ok());

        // 11. POST /nodes/check leaves tcp & faketcp+look nodes "unchecked" (never loads WinDivert)
        let check_body = serde_json::json!({
            "nodes": [
                {
                    "id": "n-tcp",
                    "name": "TCP Node",
                    "server": "127.0.0.1:443",
                    "password": "secret",
                    "transport": "tcp"
                },
                {
                    "id": "n-fake-look",
                    "name": "FakeTCP Look",
                    "server": "127.0.0.1:443",
                    "password": "secret",
                    "transport": "faketcp",
                    "look": "tls",
                    "look_name": "www.cloudflare.com"
                }
            ]
        })
        .to_string();
        let req_check = format!(
            "POST /nodes/check HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{check_body}",
            check_body.len()
        );
        let r_check = raw_http(port, &req_check).await;
        assert!(r_check.starts_with("HTTP/1.1 200"), "got: {r_check}");
        assert!(r_check.contains("\"n-tcp\"") && r_check.contains("\"unchecked\""));
        assert!(r_check.contains("\"n-fake-look\""));

        stop.notify_waiters();
        let _ = srv.await;
    }
}
