// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::link::PathStat;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct TunnelConfig {
    #[serde(default)]
    pub name: String,
    pub server: String,
    pub psk_hex: String,
    #[serde(default = "default_tun_addr")]
    pub tun_addr: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: usize,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub tcp_sni: String,
    #[serde(default)]
    pub tcp_insecure: bool,
    #[serde(default)]
    pub port_hop: String,
    #[serde(default = "default_hop_interval")]
    pub port_hop_interval: String,
    #[serde(default = "default_paths")]
    pub paths: usize,
    #[serde(default = "default_true")]
    pub obfs_enabled: bool,
    #[serde(default = "default_obfs_prefix")]
    pub obfs_prefix: String,
    #[serde(default = "default_true")]
    pub fec_enabled: bool,
    #[serde(default = "default_fec_gen")]
    pub fec_gen: usize,
    #[serde(default = "default_fec_min")]
    pub fec_min: usize,
    #[serde(default = "default_fec_max")]
    pub fec_max: usize,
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
    #[serde(default = "default_max_wire")]
    pub max_wire: usize,
    #[serde(default = "default_routing_policy")]
    pub routing_policy: String,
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
    #[serde(default)]
    pub allow_http3: bool,
}

fn default_tun_addr() -> String { "10.9.0.42/24".into() }
fn default_tun_mtu() -> usize { 1280 }
fn default_transport() -> String { "auto".into() }
fn default_hop_interval() -> String { "120s".into() }
fn default_paths() -> usize { 4 }
fn default_true() -> bool { true }
fn default_obfs_prefix() -> String { "quic".into() }
fn default_fec_gen() -> usize { 16 }
fn default_fec_min() -> usize { 0 }
fn default_fec_max() -> usize { 4 }
fn default_fec_target() -> f64 { 0.001 }
fn default_keepalive() -> String { "25s".into() }
fn default_dns() -> Vec<String> { vec!["1.1.1.1".into(), "8.8.8.8".into()] }
fn default_max_wire() -> usize { 1360 }
fn default_routing_policy() -> String { "rule".into() }

impl fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("psk_hex", &"[REDACTED]")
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
            .field("fec_max", &self.fec_max)
            .field("fec_target", &self.fec_target)
            .field("fec_harq", &self.fec_harq)
            .field("reorder", &self.reorder)
            .field("keepalive", &self.keepalive)
            .field("dns", &self.dns)
            .field("max_wire", &self.max_wire)
            .field("routing_policy", &self.routing_policy)
            .field("look", &self.look)
            .field("look_name", &self.look_name)
            .field("enable_pq", &self.enable_pq)
            .field("fake_tcp_port", &self.fake_tcp_port)
            .field("also", &self.also)
            .field("allow_http3", &self.allow_http3)
            .finish()
    }
}

impl TunnelConfig {
    pub fn is_rule_mode(&self) -> bool {
        self.routing_policy.to_ascii_lowercase() != "global"
    }

    pub fn is_look_quic(&self) -> bool {
        self.look.trim().eq_ignore_ascii_case("quic")
    }

    pub fn is_look_tls(&self) -> bool {
        !self.look.trim().is_empty()
    }

    pub fn effective_look_name(&self) -> &str {
        let ln = self.look_name.trim();
        if !ln.is_empty() {
            ln
        } else {
            self.tcp_sni.trim()
        }
    }

    pub fn normalized(&self) -> Self {
        let mut c = self.clone();
        if c.tun_mtu < 576 || c.tun_mtu > 1500 {
            c.tun_mtu = 1280;
        }
        if c.paths < 1 {
            c.paths = 1;
        } else if c.paths > 8 {
            c.paths = 8;
        }
        if c.fec_gen < 1 {
            c.fec_gen = 16;
        }
        if c.fec_max < c.fec_min {
            c.fec_max = c.fec_min.max(4);
        }
        if c.fec_target <= 0.0 || c.fec_target >= 1.0 {
            c.fec_target = 0.001;
        }
        if c.max_wire < 512 || c.max_wire > 65507 {
            c.max_wire = 1360;
        }
        c
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoint {
    pub host: String,
    pub port: u16,
}

impl ServerEndpoint {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port_str = after.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            return Some(Self {
                host: host.to_string(),
                port,
            });
        }
        let (host, port_str) = s.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        Some(Self {
            host: host.to_string(),
            port,
        })
    }
}

pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn encode_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_port_range(raw: &str) -> Result<Option<(u16, u16)>, TsubasaEngineError> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let (a, b) = s
        .split_once('-')
        .ok_or_else(|| TsubasaEngineError::InvalidConfig("端口跳跃范围格式应为 起始端口-结束端口（如 15000-15999）".into()))?;
    let lo: u16 = a
        .trim()
        .parse()
        .map_err(|_| TsubasaEngineError::InvalidConfig("端口跳跃起始端口无效".into()))?;
    let hi: u16 = b
        .trim()
        .parse()
        .map_err(|_| TsubasaEngineError::InvalidConfig("端口跳跃结束端口无效".into()))?;
    if lo == 0 || hi < lo {
        return Err(TsubasaEngineError::InvalidConfig(
            "端口跳跃范围必须满足 0 < 起始 <= 结束".into(),
        ));
    }
    Ok(Some((lo, hi)))
}

pub fn parse_duration_seconds(raw: &str, default_secs: f64) -> f64 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return default_secs;
    }
    if let Some(v) = s.strip_suffix("ms") {
        if let Ok(n) = v.parse::<f64>() {
            return n / 1000.0;
        }
    } else if let Some(v) = s.strip_suffix('s') {
        if let Ok(n) = v.parse::<f64>() {
            return n;
        }
    } else if let Some(v) = s.strip_suffix('m') {
        if let Ok(n) = v.parse::<f64>() {
            return n * 60.0;
        }
    } else if let Some(v) = s.strip_suffix('h') {
        if let Ok(n) = v.parse::<f64>() {
            return n * 3600.0;
        }
    } else if let Ok(n) = s.parse::<f64>() {
        return n;
    }
    default_secs
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TunnelStatsSnapshot {
    pub rtt_ms: f64,
    pub min_rtt_ms: f64,
    pub btlbw_mbps: f64,
    pub loss_pct: f64,
    pub max_wire: usize,
    pub delivered: u64,
    pub recovered: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub harq_nacks: u64,
    pub harq_answered: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TelemetrySnapshot {
    pub running: bool,
    pub active: String,
    pub transport: String,
    pub uptime_s: u64,
    pub version: String,
    #[serde(default)]
    pub pq_secured: bool,
    pub mem_headroom_mb: f64,
    pub stats: TunnelStatsSnapshot,
    pub paths: Vec<PathStat>,
    pub log_seq: u64,
    pub log_count: usize,
    pub log_cap: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LogsSnapshot {
    pub logs: Vec<String>,
    pub log_seq: u64,
    pub log_cap: usize,
}

struct RingState {
    buf: Vec<String>,
    head: usize,
    count: usize,
    seq: u64,
}

pub struct RingLogger {
    capacity: usize,
    state: Mutex<RingState>,
}

impl RingLogger {
    pub const DEFAULT_CAPACITY: usize = 120;
    const MAX_LINE_LEN: usize = 320;

    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            state: Mutex::new(RingState {
                buf: vec![String::new(); cap],
                head: 0,
                count: 0,
                seq: 0,
            }),
        }
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        let trimmed = msg.as_ref().trim();
        if trimmed.is_empty() {
            return;
        }
        let ts = chrono::Local::now().format("%H:%M:%S");
        let mut line = format!("{ts} {trimmed}");
        if line.chars().count() > Self::MAX_LINE_LEN {
            line = line.chars().take(Self::MAX_LINE_LEN).collect::<String>() + "…";
        }
        let mut st = self.state.lock();
        let h = st.head;
        st.buf[h] = line;
        st.head = (st.head + 1) % self.capacity;
        if st.count < self.capacity {
            st.count += 1;
        }
        st.seq = st.seq.wrapping_add(1);
    }

    pub fn meta(&self) -> (usize, u64, usize) {
        let st = self.state.lock();
        (st.count, st.seq, self.capacity)
    }

    pub fn snapshot(&self) -> LogsSnapshot {
        let st = self.state.lock();
        let mut out = Vec::with_capacity(st.count);
        let start = (st.head + self.capacity - st.count) % self.capacity;
        for i in 0..st.count {
            out.push(st.buf[(start + i) % self.capacity].clone());
        }
        LogsSnapshot {
            logs: out,
            log_seq: st.seq,
            log_cap: self.capacity,
        }
    }
}

#[derive(Debug, Error)]
pub enum TsubasaEngineError {
    #[error("{0}")]
    InvalidConfig(String),
    #[error("DNS 解析失败: {0}")]
    DnsFailed(String),
    #[error("套接字初始化失败: {0}")]
    SocketFailed(String),
    #[error("握手超时，服务器无响应")]
    HandshakeTimeout,
    #[error("协议版本不匹配（客户端需 Wire v2，服务端支持 v{peer_min}..=v{peer_max}，请升级服务端至 310.29+）")]
    UnsupportedVersion { peer_min: u8, peer_max: u8 },
    #[error("握手失败: {0}")]
    HandshakeFailed(String),
    #[error("连接已取消")]
    Cancelled,
}
