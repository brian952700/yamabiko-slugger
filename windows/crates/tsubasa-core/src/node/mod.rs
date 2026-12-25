// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::transport::{ServerEndpoint, TelemetrySnapshot, TunnelConfig};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingPolicy {
    Rule,
    Global,
}

impl Default for RoutingPolicy {
    fn default() -> Self {
        Self::Rule
    }
}

impl RoutingPolicy {
    pub fn title(self) -> &'static str {
        match self {
            Self::Rule => "规则模式",
            Self::Global => "全局模式",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Self::Rule => "智能分流本地直连与远端隧道流量",
            Self::Global => "所有公网流量均经隧道传输",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppearancePreference {
    System,
    Light,
    Dark,
}

impl Default for AppearancePreference {
    fn default() -> Self {
        Self::System
    }
}

impl AppearancePreference {
    pub fn title(self) -> &'static str {
        match self {
            Self::System => "跟随系统",
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShinkansenLine {
    pub id: usize,
    pub name: &'static str,
    pub kana: &'static str,
    pub light_hex: u32,
    pub dark_hex: u32,
}

impl ShinkansenLine {
    pub const ALL: [ShinkansenLine; 6] = [
        ShinkansenLine {
            id: 0,
            name: "Yamabiko",
            kana: "やまびこ",
            light_hex: 0x008803,
            dark_hex: 0x30D158,
        },
        ShinkansenLine {
            id: 1,
            name: "Tsubasa",
            kana: "つばさ",
            light_hex: 0x6A3D9A,
            dark_hex: 0xBF5AF2,
        },
        ShinkansenLine {
            id: 2,
            name: "Hayabusa",
            kana: "はやぶさ",
            light_hex: 0x00866B,
            dark_hex: 0x40C8E0,
        },
        ShinkansenLine {
            id: 3,
            name: "Komachi",
            kana: "こまち",
            light_hex: 0xC8102E,
            dark_hex: 0xFF375F,
        },
        ShinkansenLine {
            id: 4,
            name: "Kagayaki",
            kana: "かがやき",
            light_hex: 0x0071E3,
            dark_hex: 0x0A84FF,
        },
        ShinkansenLine {
            id: 5,
            name: "Toki",
            kana: "とき",
            light_hex: 0xD9457A,
            dark_hex: 0xFF6482,
        },
    ];

    pub fn at(idx: usize) -> Self {
        Self::ALL.get(idx).copied().unwrap_or(Self::ALL[0])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LookConfig {
    #[serde(default)]
    pub line: usize,
    #[serde(default)]
    pub appearance: AppearancePreference,
}

impl Default for LookConfig {
    fn default() -> Self {
        Self {
            line: 0,
            appearance: AppearancePreference::System,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tun_addr: String,
    #[serde(default = "default_mtu")]
    pub tun_mtu: usize,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub tcp_sni: String,
    #[serde(default)]
    pub tcp_insecure: bool,
    #[serde(default = "default_port_hop")]
    pub port_hop: String,
    #[serde(default = "default_hop_interval")]
    pub port_hop_interval: String,
    #[serde(default = "default_paths")]
    pub paths: usize,
    #[serde(default = "default_true")]
    pub obfs_enabled: bool,
    #[serde(default = "default_obfs")]
    pub obfs_prefix: String,
    #[serde(default = "default_true")]
    pub fec_enabled: bool,
    #[serde(default = "default_fec_gen")]
    pub fec_gen: usize,
    #[serde(default = "default_fec_min")]
    pub fec_min: usize,
    #[serde(default = "default_fec_target")]
    pub fec_target: f64,
    #[serde(default = "default_true")]
    pub fec_harq: bool,
    #[serde(default = "default_true")]
    pub reorder: bool,
    #[serde(default = "default_keepalive")]
    pub keepalive: String,
    #[serde(default = "default_dns")]
    pub dns: Vec<String>,
    #[serde(default)]
    pub look: String,
    #[serde(default)]
    pub look_name: String,
    #[serde(default = "default_true")]
    pub enable_pq: bool,
    #[serde(default)]
    pub fake_tcp_port: u16,
    #[serde(default)]
    pub also: String,
}

fn default_mtu() -> usize { 1280 }
fn default_transport() -> String { "auto".into() }
fn default_port_hop() -> String { "15000-15999".into() }
fn default_hop_interval() -> String { "120s".into() }
fn default_paths() -> usize { 4 }
fn default_true() -> bool { true }
fn default_obfs() -> String { "quic".into() }
fn default_fec_gen() -> usize { 16 }
fn default_fec_min() -> usize { 0 }
fn default_fec_target() -> f64 { 0.001 }
fn default_keepalive() -> String { "15s".into() }
fn default_dns() -> Vec<String> { vec!["1.1.1.1".into(), "8.8.8.8".into()] }

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("server", &self.server)
            .field("password", &"[REDACTED]")
            .field("tun_addr", &self.tun_addr)
            .field("tun_mtu", &self.tun_mtu)
            .field("transport", &self.transport)
            .field("tcp_sni", &self.tcp_sni)
            .field("tcp_insecure", &self.tcp_insecure)
            .field("port_hop", &self.port_hop)
            .field("port_hop_interval", &self.port_hop_interval)
            .field("paths", &self.paths)
            .field("obfs_enabled", &self.obfs_enabled)
            .field("obfs_prefix", &self.obfs_prefix)
            .field("fec_enabled", &self.fec_enabled)
            .field("fec_gen", &self.fec_gen)
            .field("fec_min", &self.fec_min)
            .field("fec_target", &self.fec_target)
            .field("fec_harq", &self.fec_harq)
            .field("reorder", &self.reorder)
            .field("keepalive", &self.keepalive)
            .field("dns", &self.dns)
            .field("look", &self.look)
            .field("look_name", &self.look_name)
            .field("enable_pq", &self.enable_pq)
            .field("fake_tcp_port", &self.fake_tcp_port)
            .field("also", &self.also)
            .finish()
    }
}

impl NodeConfig {
    pub fn empty_template() -> Self {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros())
            .unwrap_or(0);
        Self {
            id: format!("node-{micros}"),
            name: String::new(),
            server: String::new(),
            password: String::new(),
            tun_addr: String::new(),
            tun_mtu: 1280,
            transport: "auto".into(),
            tcp_sni: String::new(),
            tcp_insecure: false,
            port_hop: "15000-15999".into(),
            port_hop_interval: "120s".into(),
            paths: 4,
            obfs_enabled: true,
            obfs_prefix: "quic".into(),
            fec_enabled: true,
            fec_gen: 16,
            fec_min: 0,
            fec_target: 0.001,
            fec_harq: true,
            reorder: true,
            keepalive: "15s".into(),
            dns: default_dns(),
            look: String::new(),
            look_name: String::new(),
            enable_pq: true,
            fake_tcp_port: 0,
            also: String::new(),
        }
    }

    pub fn obfs_display_name(&self) -> &'static str {
        match self.look.trim().to_ascii_lowercase().as_str() {
            "quic" => return "QUIC 浏览器拟态 (Chrome)",
            "tls" => return "TLS 浏览器拟态 (Chrome)",
            _ => {}
        }
        match self.obfs_prefix.to_ascii_lowercase().as_str() {
            "quic" => "QUIC 伪装",
            "dtls" => "DTLS 伪装",
            "tls" => "TLS 伪装",
            "none" | "plain" => "随机流",
            _ => "QUIC 伪装",
        }
    }

    pub fn share_uri(&self) -> String {
        let mut out = String::from("tsubasa://");
        if !self.password.is_empty() {
            out.push_str(&url_encode_component(&self.password));
            out.push('@');
        }
        out.push_str(&self.server);
        let mut q = Vec::new();
        let look = self.look.trim().to_ascii_lowercase();
        if !look.is_empty() {
            q.push(format!("look={}", url_encode_component(&look)));
        } else if self.obfs_enabled {
            let p = if self.obfs_prefix.is_empty() {
                "quic"
            } else {
                self.obfs_prefix.as_str()
            };
            q.push(format!("obfs={}", p.to_ascii_lowercase()));
        }
        let tr = self.transport.trim().to_ascii_lowercase();
        if matches!(tr.as_str(), "tcp" | "udp" | "faketcp" | "faketcp-auto") {
            q.push(format!("transport={tr}"));
        }
        if self.fake_tcp_port > 0 {
            q.push(format!("faketcp={}", self.fake_tcp_port));
        }
        let hop = self.port_hop.trim();
        if !hop.is_empty() {
            q.push(format!("hop={hop}"));
        }
        let sni = if !look.is_empty() && !self.look_name.trim().is_empty() {
            self.look_name.trim()
        } else {
            self.tcp_sni.trim()
        };
        if !sni.is_empty() {
            q.push(format!("sni={}", url_encode_component(sni)));
        }
        if !self.enable_pq {
            q.push("pq=0".into());
        }
        let also = self.also.trim();
        if !also.is_empty() {
            q.push(format!("also={}", url_encode_component(also)));
        }
        if !q.is_empty() {
            out.push('?');
            out.push_str(&q.join("&"));
        }
        if !self.name.is_empty() {
            out.push('#');
            out.push_str(&url_encode_component(&self.name));
        }
        out
    }

    pub fn parse_import(raw: &str, custom_name: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("请输入 tsubasa:// 节点链接或 主机:端口".into());
        }
        let mut n = Self::empty_template();
        if s.to_ascii_lowercase().starts_with("tsubasa://") {
            let parsed = url::Url::parse(s)
                .map_err(|_| "无效的 tsubasa:// 链接，请检查主机与端口".to_string())?;
            let host = parsed
                .host_str()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| "无效的 tsubasa:// 链接：缺少主机名".to_string())?;
            let port = parsed
                .port()
                .filter(|&p| p > 0)
                .ok_or_else(|| "无效的 tsubasa:// 链接：缺少端口".to_string())?;
            n.server = format!("{host}:{port}");
            let user = url_decode_component(parsed.username());
            if let Some(pw) = parsed.password() {
                n.password = format!("{user}:{}", url_decode_component(pw));
            } else if !user.is_empty() {
                n.password = user;
            }
            let mut explicit_obfs: Option<String> = None;
            let mut explicit_look: Option<String> = None;
            let mut explicit_transport = false;
            for (k, v) in parsed.query_pairs() {
                let val = v.trim();
                match k.to_ascii_lowercase().as_str() {
                    "obfs" if !val.is_empty() => {
                        explicit_obfs = Some(val.to_ascii_lowercase());
                    }
                    "look" if !val.is_empty() => {
                        explicit_look = Some(val.to_ascii_lowercase());
                    }
                    "transport" if !val.is_empty() => {
                        let tr = val.to_ascii_lowercase();
                        if !matches!(tr.as_str(), "auto" | "udp" | "tcp" | "faketcp" | "faketcp-auto") {
                            return Err(format!("不支持的传输通道: {tr}"));
                        }
                        n.transport = tr;
                        explicit_transport = true;
                    }
                    "faketcp" if !val.is_empty() => {
                        let p = val
                            .parse::<u16>()
                            .ok()
                            .filter(|&p| p > 0)
                            .ok_or_else(|| format!("无效的 Fake-TCP 端口: {val}"))?;
                        n.fake_tcp_port = p;
                    }
                    "sni" if !val.is_empty() => {
                        n.tcp_sni = val.to_string();
                        n.tcp_insecure = false;
                    }
                    "hop" => {
                        if val.eq_ignore_ascii_case("off") || val.eq_ignore_ascii_case("none") {
                            n.port_hop.clear();
                        } else {
                            n.port_hop = val.to_string();
                        }
                    }
                    "tun" | "ip" if !val.is_empty() => {
                        n.tun_addr = normalize_imported_tun_addr(val);
                    }
                    "also" if !val.is_empty() => {
                        // Validate syntax immediately; port is optional (defaults to server port).
                        parse_also_endpoints(val, port)?;
                        n.also = val.to_string();
                    }
                    "pq" if !val.is_empty() => {
                        n.enable_pq = !matches!(
                            val.to_ascii_lowercase().as_str(),
                            "0" | "false" | "off" | "no"
                        );
                    }
                    "paths" => {
                        if let Ok(p) = val.parse::<usize>() {
                            n.paths = p.clamp(1, 8);
                        }
                    }
                    "insecure" => n.tcp_insecure = matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
                    _ => {}
                }
            }
            if let Some(look) = explicit_look {
                if look != "quic" && look != "tls" {
                    return Err(format!("不支持的浏览器拟态模式: {look}（仅支持 quic / tls）"));
                }
                if let Some(ref o) = explicit_obfs {
                    if o != "none" && o != "plain" {
                        return Err(format!("look={look} 已替代外层混淆，不能与 obfs={o} 同时使用"));
                    }
                }
                if n.tcp_sni.trim().is_empty() {
                    return Err(format!("look={look} 需要指定伪装域名 sni=（如 sni=www.cloudflare.com）"));
                }
                n.look = look.clone();
                n.look_name = n.tcp_sni.clone();
                n.obfs_enabled = false;
                if look == "tls" && !explicit_transport {
                    n.transport = "tcp".into();
                }
            } else if let Some(o) = explicit_obfs {
                n.obfs_enabled = true;
                n.obfs_prefix = o;
            }
            // Never let `&insecure=1` override strict TLS verification when `sni` is set,
            // regardless of query parameter ordering.
            if !n.tcp_sni.trim().is_empty() {
                n.tcp_insecure = false;
            }
            if !custom_name.trim().is_empty() {
                n.name = custom_name.trim().to_string();
            } else if let Some(frag) = parsed.fragment() {
                let dec = url_decode_component(frag);
                n.name = if dec.is_empty() { host.to_string() } else { dec };
            } else {
                n.name = host.to_string();
            }
            return Ok(n);
        }

        let (label, addr) = if let Some((l, r)) = s.split_once('=') {
            (l.trim(), r.trim())
        } else {
            ("", s)
        };
        let ep = ServerEndpoint::parse(addr)
            .ok_or_else(|| "服务器地址格式应为 主机:端口 或 tsubasa:// 链接".to_string())?;
        n.server = addr.to_string();
        n.name = if !custom_name.trim().is_empty() {
            custom_name.trim().to_string()
        } else if !label.is_empty() {
            label.to_string()
        } else {
            ep.host
        };
        Ok(n)
    }

    pub fn to_tunnel_config(
        &self,
        psk_hex: String,
        device_tun_addr: &str,
        routing_policy: RoutingPolicy,
    ) -> TunnelConfig {
        let addr = resolve_effective_tun_addr(&self.tun_addr, device_tun_addr);
        TunnelConfig {
            name: self.name.clone(),
            server: self.server.clone(),
            psk_hex,
            tun_addr: addr,
            tun_mtu: if self.tun_mtu > 0 { self.tun_mtu } else { 1280 },
            transport: self.transport.clone(),
            tcp_sni: self.tcp_sni.clone(),
            tcp_insecure: self.tcp_insecure,
            port_hop: self.port_hop.clone(),
            port_hop_interval: self.port_hop_interval.clone(),
            paths: self.paths.clamp(1, 8),
            obfs_enabled: self.obfs_enabled,
            obfs_prefix: self.obfs_prefix.clone(),
            fec_enabled: self.fec_enabled,
            fec_gen: self.fec_gen,
            fec_min: self.fec_min,
            fec_max: 4,
            fec_target: self.fec_target,
            fec_harq: self.fec_harq,
            reorder: self.reorder,
            keepalive: self.keepalive.clone(),
            dns: if self.dns.is_empty() {
                default_dns()
            } else {
                self.dns.clone()
            },
            max_wire: 1360,
            routing_policy: routing_policy.as_str().to_string(),
            look: self.look.clone(),
            look_name: self.look_name.clone(),
            enable_pq: self.enable_pq,
            fake_tcp_port: self.fake_tcp_port,
            also: self.also.clone(),
            allow_http3: false,
        }
    }
}

/// Parses comma-separated `also=` extra server endpoints (`IP`, `IP:PORT`, `[IPv6]`, `[IPv6]:PORT`).
/// When a port is omitted, `default_port` (the primary server's port) is used.
pub fn parse_also_endpoints(raw: &str, default_port: u16) -> Result<Vec<std::net::SocketAddr>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(format!("also={raw} 包含空地址项"));
        }
        if let Ok(sa) = item.parse::<std::net::SocketAddr>() {
            if sa.port() == 0 {
                return Err(format!("also= 地址端口无效: {item}"));
            }
            out.push(sa);
            continue;
        }
        let bare = item.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(item);
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            if default_port == 0 {
                return Err(format!("also= 缺少默认端口: {item}"));
            }
            out.push(std::net::SocketAddr::new(ip, default_port));
            continue;
        }
        return Err(format!(
            "also={raw} 格式无效：需使用逗号分隔的 IP 或 IP:端口（错误项: {item}）"
        ));
    }
    Ok(out)
}

fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u8)> {
    let (ip_str, pref_str) = raw.trim().split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.trim().parse().ok()?;
    let pref: u8 = pref_str.trim().parse().ok()?;
    if pref > 32 {
        return None;
    }
    Some((u32::from(ip), pref))
}

fn pick_random_host_in_prefix(net_u32: u32, prefix: u8) -> String {
    let size: u32 = 1u32 << (32 - prefix);
    let from = 64u32.min(size / 2).max(2);
    let span = size.saturating_sub(1).saturating_sub(from).max(1);
    let offset = from + (rand::random::<u32>() % span);
    let picked = std::net::Ipv4Addr::from(net_u32 + offset);
    format!("{picked}/{prefix}")
}

/// Normalizes an imported `ip=`/`tun=` CIDR value:
/// - If host bits are non-zero (specific client IP like `10.9.0.55/24`), keep verbatim.
/// - If it is the default network prefix `10.9.0.0/24` (host bits == 0), return empty so
///   `to_tunnel_config` falls back to the device's stable random `device_tun_addr`.
/// - If it is any other masked IPv4 network prefix (`8 <= prefix <= 29`, host bits == 0),
///   pick a valid random host IP within that prefix (matching upstream `init.go:firstTunAddr`).
fn normalize_imported_tun_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((ip_u32, pref)) = parse_ipv4_cidr(trimmed) {
        if (8..=29).contains(&pref) {
            let mask = !0u32 << (32 - pref);
            if (ip_u32 & !mask) == 0 {
                if ip_u32 == u32::from(std::net::Ipv4Addr::new(10, 9, 0, 0)) && pref == 24 {
                    return String::new();
                }
                return pick_random_host_in_prefix(ip_u32, pref);
            }
        }
    }
    trimmed.to_string()
}

fn resolve_effective_tun_addr(node_tun: &str, device_tun: &str) -> String {
    let n = node_tun.trim();
    let d = device_tun.trim();
    if !n.is_empty() {
        if let Some((ip_u32, pref)) = parse_ipv4_cidr(n) {
            if (8..=29).contains(&pref) {
                let mask = !0u32 << (32 - pref);
                if (ip_u32 & !mask) == 0 {
                    // Saved legacy network address (host bits == 0): reuse device_tun if in same prefix.
                    if let Some((dev_u32, dev_pref)) = parse_ipv4_cidr(d) {
                        if dev_pref == pref && (dev_u32 & mask) == ip_u32 && (dev_u32 & !mask) != 0 {
                            return d.to_string();
                        }
                    }
                    return pick_random_host_in_prefix(ip_u32, pref);
                }
            }
        }
        return n.to_string();
    }
    if !d.is_empty() {
        d.to_string()
    } else {
        "10.9.0.42/24".to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppConfig {
    #[serde(default)]
    pub nodes: Vec<NodeConfig>,
    #[serde(default)]
    pub active_id: String,
    #[serde(default)]
    pub look: LookConfig,
    #[serde(default = "default_device_tun")]
    pub device_tun_addr: String,
    #[serde(default)]
    pub routing_policy: RoutingPolicy,
    #[serde(default)]
    pub allow_http3: bool,
}

fn default_device_tun() -> String {
    let octet = 16 + (rand::random::<u8>() % 220);
    format!("10.9.0.{octet}/24")
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            active_id: String::new(),
            look: LookConfig::default(),
            device_tun_addr: default_device_tun(),
            routing_policy: RoutingPolicy::Rule,
            allow_http3: false,
        }
    }
}

impl AppConfig {
    pub fn active_node(&self) -> Option<&NodeConfig> {
        self.nodes
            .iter()
            .find(|n| n.id == self.active_id)
            .or_else(|| self.nodes.first())
    }
}

// MARK: - 60s Rolling Scorecard (mirrors iOS/macOS/Android)

#[derive(Debug, Clone, Default)]
pub struct Scorecard {
    pub has_samples: bool,
    pub grade: &'static str,
    pub score: i32,
    pub summary: &'static str,
    pub raw_loss_pct: f64,
    pub residual_loss_pct: f64,
    pub fec_recovery_pct: f64,
    pub delta_recovered: u64,
    pub delta_delivered: u64,
    pub p95_jitter_ms: i32,
}

struct SamplePoint {
    delivered: u64,
    recovered: u64,
    loss_pct: f64,
    rtt_ms: f64,
    min_rtt_ms: f64,
}

#[derive(Default)]
pub struct ScorecardEvaluator {
    ring: VecDeque<SamplePoint>,
}

impl ScorecardEvaluator {
    const WINDOW: usize = 60;

    pub fn reset(&mut self) {
        self.ring.clear();
    }

    pub fn push(&mut self, snap: &TelemetrySnapshot) -> Scorecard {
        if !snap.running {
            self.reset();
            return Scorecard::default();
        }
        self.ring.push_back(SamplePoint {
            delivered: snap.stats.delivered,
            recovered: snap.stats.recovered,
            loss_pct: snap.stats.loss_pct,
            rtt_ms: snap.stats.rtt_ms,
            min_rtt_ms: snap.stats.min_rtt_ms,
        });
        while self.ring.len() > Self::WINDOW {
            self.ring.pop_front();
        }
        let first = self.ring.front().unwrap();
        let last = self.ring.back().unwrap();
        let dd = last.delivered.saturating_sub(first.delivered);
        let dr = last.recovered.saturating_sub(first.recovered);

        // Align formula & A..F grade scale with Apple (NodeConfig.swift) & Android (ScorecardSummary).
        let avg_loss_ratio = self
            .ring
            .iter()
            .map(|s| (s.loss_pct / 100.0).clamp(0.0, 1.0))
            .sum::<f64>()
            / (self.ring.len() as f64);

        let masked_ratio = if dd >= 10 {
            ((dr as f64) / (dd as f64)).clamp(0.0, 1.0)
        } else if last.delivered > 0 {
            ((last.recovered as f64) / (last.delivered as f64)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let residual_ratio = (avg_loss_ratio - masked_ratio).max(0.0);

        let mut rtts: Vec<f64> = self
            .ring
            .iter()
            .map(|s| s.rtt_ms)
            .filter(|&r| r > 0.0)
            .collect();
        rtts.sort_by(|a, b| a.total_cmp(b));
        let p95_rtt = if rtts.is_empty() {
            last.rtt_ms
        } else {
            let idx = ((rtts.len() as f64) * 0.95) as usize;
            rtts[idx.min(rtts.len() - 1)]
        };

        let mut win_min = last.min_rtt_ms;
        for s in &self.ring {
            if s.min_rtt_ms > 0.0 && (win_min <= 0.0 || s.min_rtt_ms < win_min) {
                win_min = s.min_rtt_ms;
            }
        }

        let mut score_f = 100.0 - (residual_ratio * 100.0 * 12.0).min(60.0);
        let mut jitter_ms = 0.0;
        if win_min > 0.0 && p95_rtt > win_min {
            jitter_ms = p95_rtt - win_min;
            score_f -= ((jitter_ms / win_min) * 100.0 * 0.5).min(25.0);
        }
        let score = score_f.round().clamp(0.0, 100.0) as i32;
        let (grade, summary) = match score {
            90..=100 => ("A", "链路健康"),
            75..=89 => ("B", "链路良好"),
            60..=74 => ("C", "链路可用"),
            40..=59 => ("D", "链路降级"),
            _ => ("F", "链路较差"),
        };

        Scorecard {
            has_samples: self.ring.len() >= 2,
            grade,
            score,
            summary,
            raw_loss_pct: avg_loss_ratio * 100.0,
            residual_loss_pct: residual_ratio * 100.0,
            fec_recovery_pct: masked_ratio * 100.0,
            delta_recovered: dr,
            delta_delivered: dd,
            p95_jitter_ms: jitter_ms.round() as i32,
        }
    }
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{parse_port_range, TunnelStatsSnapshot};

    #[test]
    fn parse_import_normalizes_hop_tun_and_protects_sni_from_insecure() {
        let n1 = NodeConfig::parse_import(
            "tsubasa://my-top-secret@example.com:15300?obfs=quic&hop=off&tun=10.9.0.77/24&sni=tls.example.com&insecure=1#Tokyo",
            "",
        )
        .expect("parse import");
        assert_eq!(n1.port_hop, "");
        assert_eq!(n1.tun_addr, "10.9.0.77/24");
        assert_eq!(n1.tcp_sni, "tls.example.com");
        assert!(!n1.tcp_insecure, "insecure=1 must not override strict SNI verification");
        assert_eq!(parse_port_range(&n1.port_hop).unwrap(), None);

        let n2 = NodeConfig::parse_import(
            "tsubasa://secret2@example.com:15300?hop=NONE&insecure=1&sni=tls.example.com",
            "",
        )
        .expect("parse import none");
        assert_eq!(n2.port_hop, "");
        assert!(!n2.tcp_insecure);

        // Redacted Debug must never expose passwords or PSKs.
        let dbg_node = format!("{n1:?}");
        assert!(!dbg_node.contains("my-top-secret"));
        assert!(dbg_node.contains("[REDACTED]"));

        let tc = n1.to_tunnel_config("deadbeef".repeat(8), "10.9.0.42/24", RoutingPolicy::Rule);
        let dbg_tc = format!("{tc:?}");
        assert!(!dbg_tc.contains("deadbeef"));
        assert!(dbg_tc.contains("[REDACTED]"));
        assert!(tc.enable_pq);
        assert!(tc.look.is_empty());
    }

    #[test]
    fn parse_import_supports_v320_look_ip_alias_faketcp_and_legacy_obfs() {
        // 1. look=quic + sni + ip= alias + share_uri roundtrip (omits obfs=)
        let n_quic = NodeConfig::parse_import(
            "tsubasa://pw123@edge.example.com:443?look=quic&sni=www.cloudflare.com&hop=15000-15999&ip=10.9.0.55/24#ChromeEdge",
            "",
        )
        .expect("parse look=quic");
        assert_eq!(n_quic.look, "quic");
        assert_eq!(n_quic.look_name, "www.cloudflare.com");
        assert_eq!(n_quic.tcp_sni, "www.cloudflare.com");
        assert!(!n_quic.obfs_enabled);
        assert_eq!(n_quic.tun_addr, "10.9.0.55/24");
        assert!(n_quic.enable_pq);
        assert_eq!(n_quic.obfs_display_name(), "QUIC 浏览器拟态 (Chrome)");
        let uri = n_quic.share_uri();
        assert!(uri.contains("look=quic"));
        assert!(uri.contains("sni=www.cloudflare.com"));
        assert!(!uri.contains("obfs="), "look URI must omit obfs=: {uri}");
        let round = NodeConfig::parse_import(&uri, "").expect("roundtrip look=quic");
        assert_eq!(round.look, "quic");
        assert_eq!(round.look_name, "www.cloudflare.com");

        // 2. look=tls defaults transport to tcp
        let n_tls = NodeConfig::parse_import(
            "tsubasa://pw123@edge.example.com:443?look=tls&sni=www.cloudflare.com",
            "",
        )
        .expect("parse look=tls");
        assert_eq!(n_tls.look, "tls");
        assert_eq!(n_tls.transport, "tcp");
        assert!(!n_tls.obfs_enabled);

        // 3. look=quic without sni -> error; look + obfs -> error; unknown look -> error
        assert!(NodeConfig::parse_import("tsubasa://pw@edge.example.com:443?look=quic", "").is_err());
        assert!(NodeConfig::parse_import(
            "tsubasa://pw@edge.example.com:443?look=quic&obfs=quic&sni=www.cloudflare.com",
            ""
        )
        .is_err());
        assert!(NodeConfig::parse_import(
            "tsubasa://pw@edge.example.com:443?look=http3&sni=www.cloudflare.com",
            ""
        )
        .is_err());

        // 4. faketcp port + transport=faketcp-auto + pq=0
        let n_ftcp = NodeConfig::parse_import(
            "tsubasa://pw@edge.example.com:15300?transport=faketcp-auto&faketcp=25443&obfs=dtls&pq=0",
            "",
        )
        .expect("parse faketcp-auto");
        assert_eq!(n_ftcp.transport, "faketcp-auto");
        assert_eq!(n_ftcp.fake_tcp_port, 25443);
        assert_eq!(n_ftcp.obfs_prefix, "dtls");
        assert!(n_ftcp.obfs_enabled);
        assert!(!n_ftcp.enable_pq);
        let ftcp_uri = n_ftcp.share_uri();
        assert!(ftcp_uri.contains("transport=faketcp-auto"));
        assert!(ftcp_uri.contains("faketcp=25443"));
        assert!(ftcp_uri.contains("pq=0"));
        let tc = n_ftcp.to_tunnel_config("11".repeat(32), "10.9.0.42/24", RoutingPolicy::Rule);
        assert_eq!(tc.fake_tcp_port, 25443);
        assert!(!tc.enable_pq);

        // 5. Legacy obfs=quic|dtls|tls|none 100% backward compatibility
        for obfs in ["quic", "dtls", "tls", "none"] {
            let n = NodeConfig::parse_import(
                &format!("tsubasa://pw@example.com:15300?obfs={obfs}"),
                "",
            )
            .expect("legacy obfs");
            assert!(n.look.is_empty());
            assert!(n.obfs_enabled);
            assert_eq!(n.obfs_prefix, obfs);
            assert_eq!(n.fec_min, 0, "v312.25 default fec_min must be 0");
        }

        // 6. v312.25 ip= masked network prefixes (host bits == 0) + also= multi-endpoint
        let n_net = NodeConfig::parse_import(
            "tsubasa://pw@edge.example.com:443?ip=10.9.0.0/24&also=198.51.100.2,203.0.113.5:15301,[2001:db8::2]",
            "",
        )
        .expect("parse masked default prefix and also=");
        assert!(
            n_net.tun_addr.is_empty(),
            "10.9.0.0/24 must fall back to device_tun_addr"
        );
        let tc_net = n_net.to_tunnel_config("11".repeat(32), "10.9.0.88/24", RoutingPolicy::Rule);
        assert_eq!(tc_net.tun_addr, "10.9.0.88/24");
        assert_eq!(tc_net.fec_min, 0);
        assert!(!tc_net.allow_http3);
        let also_eps = parse_also_endpoints(&n_net.also, 443).expect("parse also endpoints");
        assert_eq!(also_eps.len(), 3);
        assert_eq!(also_eps[0].to_string(), "198.51.100.2:443");
        assert_eq!(also_eps[1].to_string(), "203.0.113.5:15301");
        assert_eq!(also_eps[2].to_string(), "[2001:db8::2]:443");
        let uri_also = n_net.share_uri();
        assert!(uri_also.contains("also="));
        let round_also = NodeConfig::parse_import(&uri_also, "").expect("roundtrip also");
        assert_eq!(round_also.also, n_net.also);

        // Non-default masked prefix picks a valid host IP (never .0 or .255)
        let n_custom_net = NodeConfig::parse_import(
            "tsubasa://pw@edge.example.com:443?ip=10.20.0.0/24",
            "",
        )
        .expect("parse custom masked prefix");
        assert!(n_custom_net.tun_addr.starts_with("10.20.0."));
        assert_ne!(n_custom_net.tun_addr, "10.20.0.0/24");
        assert_ne!(n_custom_net.tun_addr, "10.20.0.255/24");

        // look=tls with explicit transport=faketcp preserves faketcp
        let n_tls_ftcp = NodeConfig::parse_import(
            "tsubasa://pw@edge.example.com:443?look=tls&sni=www.cloudflare.com&transport=faketcp",
            "",
        )
        .expect("parse look=tls + faketcp");
        assert_eq!(n_tls_ftcp.transport, "faketcp");
    }

    #[test]
    fn scorecard_evaluator_matches_swift_kotlin_a_to_f_grades() {
        let mut ev = ScorecardEvaluator::default();
        let make_snap = |loss_pct: f64, rtt_ms: f64, min_rtt_ms: f64, delivered: u64, recovered: u64| {
            TelemetrySnapshot {
                running: true,
                stats: TunnelStatsSnapshot {
                    loss_pct,
                    rtt_ms,
                    min_rtt_ms,
                    delivered,
                    recovered,
                    ..Default::default()
                },
                ..Default::default()
            }
        };

        // Healthy link -> A
        ev.push(&make_snap(0.2, 42.0, 40.0, 100, 0));
        let sc_a = ev.push(&make_snap(0.2, 43.0, 40.0, 200, 1));
        assert!(sc_a.has_samples);
        assert_eq!(sc_a.grade, "A");
        assert!(sc_a.score >= 90);

        // Severely degraded link (10% unrecovered residual loss + high jitter) -> F
        ev.reset();
        ev.push(&make_snap(10.0, 150.0, 50.0, 100, 0));
        let sc_f = ev.push(&make_snap(10.0, 160.0, 50.0, 200, 0));
        assert_eq!(sc_f.grade, "F");
        assert!(sc_f.score < 40);
    }
}
