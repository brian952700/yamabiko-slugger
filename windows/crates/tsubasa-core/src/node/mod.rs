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
}

fn default_mtu() -> usize { 1280 }
fn default_transport() -> String { "auto".into() }
fn default_port_hop() -> String { "15000-15999".into() }
fn default_hop_interval() -> String { "120s".into() }
fn default_paths() -> usize { 4 }
fn default_true() -> bool { true }
fn default_obfs() -> String { "quic".into() }
fn default_fec_gen() -> usize { 16 }
fn default_fec_min() -> usize { 1 }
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
            fec_min: 1,
            fec_target: 0.001,
            fec_harq: true,
            reorder: true,
            keepalive: "15s".into(),
            dns: default_dns(),
        }
    }

    pub fn obfs_display_name(&self) -> &'static str {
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
        if self.obfs_enabled {
            let p = if self.obfs_prefix.is_empty() {
                "quic"
            } else {
                self.obfs_prefix.as_str()
            };
            q.push(format!("obfs={}", p.to_ascii_lowercase()));
        }
        let tr = self.transport.to_ascii_lowercase();
        if tr == "tcp" || tr == "udp" {
            q.push(format!("transport={tr}"));
        }
        let hop = self.port_hop.trim();
        if !hop.is_empty() {
            q.push(format!("hop={hop}"));
        }
        let sni = self.tcp_sni.trim();
        if !sni.is_empty() {
            q.push(format!("sni={}", url_encode_component(sni)));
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
            for (k, v) in parsed.query_pairs() {
                let val = v.trim();
                match k.to_ascii_lowercase().as_str() {
                    "obfs" if !val.is_empty() => {
                        n.obfs_enabled = true;
                        n.obfs_prefix = val.to_ascii_lowercase();
                    }
                    "transport" if !val.is_empty() => n.transport = val.to_ascii_lowercase(),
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
                    "tun" if !val.is_empty() => {
                        n.tun_addr = val.to_string();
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
        let addr = if !self.tun_addr.trim().is_empty() {
            self.tun_addr.trim().to_string()
        } else if !device_tun_addr.trim().is_empty() {
            device_tun_addr.trim().to_string()
        } else {
            "10.9.0.42/24".to_string()
        };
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
        }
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
