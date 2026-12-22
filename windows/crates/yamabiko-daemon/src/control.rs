use crate::netstack::UserspaceNetStack;
use crate::proxy::LocalProxyServer;
use crate::sysproxy;
use crate::tun_win::WindowsTunDevice;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tsubasa_core::{ServerEndpoint, SplitRules, TelemetrySnapshot, TsubasaEngine, TunnelConfig};

pub const DAEMON_VERSION: &str = "3.1.0-rust";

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
        let _guard = self.op_lock.lock().await;
        self.disconnect_locked().await;

        let ep = ServerEndpoint::parse(&req.tunnel.server)
            .ok_or_else(|| "服务器地址格式无效".to_string())?;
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
            Ok(())
        }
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
            return Ok(());
        }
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

    let rt = tokio::runtime::Handle::current();
    let controller = DaemonController::new(rt.clone(), is_service);

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let ctrl = Arc::clone(&controller);
                        let stop = Arc::clone(&stop_notify);
                        rt.spawn(async move {
                            handle_http_conn(stream, ctrl, stop).await;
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

async fn handle_http_conn(
    mut stream: TcpStream,
    ctrl: Arc<DaemonController>,
    stop_notify: Arc<Notify>,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 65536 {
            return;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    };

    let (method, path, content_len) = {
        let header_str = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = header_str.split("\r\n");
        let Some(req_line) = lines.next() else { return };
        let mut parts = req_line.split_whitespace();
        let (Some(m), Some(p)) = (parts.next(), parts.next()) else {
            return;
        };
        let cl: usize = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        (m.to_string(), p.to_string(), cl)
    };

    if content_len > 2 * 1024 * 1024 {
        write_json(&mut stream, 413, &SimpleError { ok: false, error: "payload too large".into() }).await;
        return;
    }
    while buf.len() < header_end + content_len {
        match tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    }
    let body = &buf[header_end..header_end + content_len];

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
            Ok(req) => match ctrl.connect(req).await {
                Ok(()) => write_json(&mut stream, 200, &ctrl.status()).await,
                Err(e) => write_json(&mut stream, 500, &SimpleError { ok: false, error: e }).await,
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
        ("POST", "/disconnect") => {
            ctrl.disconnect().await;
            write_json(&mut stream, 200, &ctrl.status()).await;
        }
        ("POST", "/mode") => match serde_json::from_slice::<DaemonModeRequest>(body) {
            Ok(req) => match ctrl.set_mode(req.mode).await {
                Ok(()) => write_json(&mut stream, 200, &ctrl.status()).await,
                Err(e) => write_json(&mut stream, 500, &SimpleError { ok: false, error: e }).await,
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
        ("POST", "/policy") => match serde_json::from_slice::<DaemonPolicyRequest>(body) {
            Ok(req) => match ctrl.set_policy(req.policy).await {
                Ok(()) => write_json(&mut stream, 200, &ctrl.status()).await,
                Err(e) => write_json(&mut stream, 500, &SimpleError { ok: false, error: e }).await,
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
