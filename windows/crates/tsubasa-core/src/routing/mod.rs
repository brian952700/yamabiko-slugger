pub mod dns_interceptor;
pub mod refuse6;
pub mod split_rule_data;

pub use dns_interceptor::PacketDNSInterceptor;
pub use refuse6::Refuser6;

use base64::Engine as _;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IPv4CIDR {
    pub network: u32,
    pub prefix_len: u8,
    pub mask: u32,
    pub end: u32,
}

impl IPv4CIDR {
    pub fn new(network: u32, prefix_len: u8) -> Self {
        let p = prefix_len.min(32);
        let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
        let net = network & m;
        Self {
            network: net,
            prefix_len: p,
            mask: m,
            end: net | !m,
        }
    }

    pub fn address(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn mask_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.mask)
    }
}

struct TableSnapshot {
    all_cidrs: Vec<IPv4CIDR>,
    starts: Vec<u32>,
    ends: Vec<u32>,
    version: String,
    packed_base64: String,
}

/// Pure Rust rule-mode IPv4 CIDR (Loyalsoldier/geoip IPIP + operator merged)
/// and direct-domain matcher with hot-reload & 7-day CDN refresh.
pub struct SplitRules {
    table: RwLock<TableSnapshot>,
    direct_domains: HashSet<String>,
}

impl SplitRules {
    pub const DOMESTIC_DNS_SERVERS: &'static [&'static str] = &["223.5.5.5", "119.29.29.29"];
    pub const RULE_UPDATE_URLS: &'static [&'static str] = &[
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/cn.txt",
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt",
    ];

    pub fn shared() -> &'static SplitRules {
        static INSTANCE: OnceLock<SplitRules> = OnceLock::new();
        INSTANCE.get_or_init(SplitRules::new_from_embedded)
    }

    fn new_from_embedded() -> Self {
        let cidrs = Self::decode_packed_base64(split_rule_data::PACKED_CIDRS_BASE64);
        let starts = cidrs.iter().map(|c| c.network).collect();
        let ends = cidrs.iter().map(|c| c.end).collect();
        let snap = TableSnapshot {
            all_cidrs: cidrs,
            starts,
            ends,
            version: split_rule_data::RULE_VERSION.to_string(),
            packed_base64: split_rule_data::PACKED_CIDRS_BASE64.to_string(),
        };
        let direct_domains = split_rule_data::DIRECT_DOMAIN_SUFFIXES
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        Self {
            table: RwLock::new(snap),
            direct_domains,
        }
    }

    pub fn rule_version(&self) -> String {
        self.table.read().version.clone()
    }

    pub fn cidr_count(&self) -> usize {
        self.table.read().all_cidrs.len()
    }

    pub fn current_packed_base64(&self) -> String {
        self.table.read().packed_base64.clone()
    }

    pub fn apply_packed_base64(&self, b64: &str, version: &str) -> Option<usize> {
        let mut cidrs = Self::decode_packed_base64(b64);
        if cidrs.len() < 2000 || cidrs.len() > 25000 {
            return None;
        }
        cidrs.sort_by_key(|c| c.network);
        let count = cidrs.len();
        let starts = cidrs.iter().map(|c| c.network).collect();
        let ends = cidrs.iter().map(|c| c.end).collect();
        let ver = if version.trim().is_empty() {
            Self::today_iso()
        } else {
            version.trim().to_string()
        };
        *self.table.write() = TableSnapshot {
            all_cidrs: cidrs,
            starts,
            ends,
            version: ver,
            packed_base64: b64.to_string(),
        };
        Some(count)
    }

    pub fn parse_and_pack_cidr_text(text: &str) -> Option<(String, usize)> {
        let mut cidrs = Vec::with_capacity(4500);
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.contains(':') {
                continue;
            }
            let Some((ip_str, pref_str)) = line.split_once('/') else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(pref) = pref_str.parse::<u8>() else {
                continue;
            };
            if pref == 0 || pref > 32 {
                continue;
            }
            cidrs.push(IPv4CIDR::new(u32::from(ip), pref));
        }
        if cidrs.len() < 2000 || cidrs.len() > 25000 {
            return None;
        }
        cidrs.sort_by_key(|c| c.network);
        let mut bytes = Vec::with_capacity(cidrs.len() * 5);
        for c in &cidrs {
            bytes.extend_from_slice(&c.network.to_be_bytes());
            bytes.push(c.prefix_len);
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Some((b64, cidrs.len()))
    }

    pub async fn refresh_from_remote(&self) -> Result<(String, usize, String), String> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(18))
            .user_agent("Yamabiko/2.1")
            .build()
            .map_err(|e| format!("HTTP 客户端初始化失败: {e}"))?;

        let mut last_err = String::from("规则拉取失败，请检查网络");
        for &url in Self::RULE_UPDATE_URLS {
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(text) = resp.text().await {
                        if let Some((packed, _)) = Self::parse_and_pack_cidr_text(&text) {
                            let ver = Self::today_iso();
                            if let Some(applied) = self.apply_packed_base64(&packed, &ver) {
                                return Ok((ver, applied, packed));
                            }
                        }
                    }
                }
                Ok(resp) => {
                    last_err = format!("HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(last_err)
    }

    /// O(log n) binary search against all merged IPv4 CIDRs (~30 ns).
    /// Rejects private/loopback/unspecified/multicast so Smart-DNS never accepts poisoned answers.
    pub fn is_direct_public_ipv4(&self, host_ip: u32) -> bool {
        if Self::is_local_or_private_ipv4(host_ip) {
            return false;
        }
        let st = self.table.read();
        let n = st.starts.len();
        if n == 0 {
            return false;
        }
        let mut lo = 0usize;
        let mut hi = n - 1;
        while lo <= hi {
            let mid = (lo + hi) >> 1;
            if host_ip < st.starts[mid] {
                if mid == 0 {
                    return false;
                }
                hi = mid - 1;
            } else if host_ip > st.ends[mid] {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        false
    }

    pub fn is_direct_domain(&self, raw_host: &str) -> bool {
        let mut s = raw_host.trim().to_ascii_lowercase();
        while s.ends_with('.') {
            s.pop();
        }
        if s.is_empty() {
            return false;
        }
        if self.direct_domains.contains(&s) {
            return true;
        }
        let mut rest = s.as_str();
        while let Some((_, tail)) = rest.split_once('.') {
            if tail.is_empty() {
                break;
            }
            if self.direct_domains.contains(tail) {
                return true;
            }
            rest = tail;
        }
        false
    }

    pub fn bypass_cidrs(&self, max_prefix_len: u8) -> Vec<IPv4CIDR> {
        let base = self.table.read().all_cidrs.clone();
        let mut out: Vec<IPv4CIDR> = if max_prefix_len >= 32 {
            base
        } else {
            base.into_iter()
                .filter(|c| c.prefix_len <= max_prefix_len)
                .collect()
        };
        for &dns in Self::DOMESTIC_DNS_SERVERS {
            if let Ok(ip) = dns.parse::<Ipv4Addr>() {
                let u = u32::from(ip);
                if !out.iter().any(|c| u >= c.network && u <= c.end) {
                    out.push(IPv4CIDR::new(u, 32));
                }
            }
        }
        out
    }

    pub fn virtual_dns_ip(tun_addr_cidr: &str) -> Ipv4Addr {
        let mut parts = tun_addr_cidr.split('/');
        let local_ip = parts
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(10, 9, 0, 42));
        let prefix = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(24)
            .clamp(8, 30);
        let mask: u32 = !0u32 << (32 - prefix);
        let ip_u = u32::from(local_ip);
        let net = ip_u & mask;
        let bcast = net | !mask;
        let cand = bcast - 1;
        if cand != ip_u && cand != (net | 1) {
            Ipv4Addr::from(cand)
        } else {
            Ipv4Addr::from(bcast - 2)
        }
    }

    pub fn is_local_or_private_ipv4(ip: u32) -> bool {
        let a = (ip >> 24) & 0xFF;
        let b = (ip >> 16) & 0xFF;
        if a == 0 || a == 127 || a == 10 {
            return true;
        }
        if a == 172 && (16..=31).contains(&b) {
            return true;
        }
        if a == 192 && b == 168 {
            return true;
        }
        if a == 169 && b == 254 {
            return true;
        }
        if a == 100 && (64..=127).contains(&b) {
            return true;
        }
        if a == 198 && (b == 18 || b == 19) {
            return true;
        }
        a >= 224
    }

    fn decode_packed_base64(b64: &str) -> Vec<IPv4CIDR> {
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return Vec::new();
        };
        let count = raw.len() / 5;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * 5;
            let ip = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            out.push(IPv4CIDR::new(ip, raw[off + 4]));
        }
        out
    }

    fn today_iso() -> String {
        chrono::Local::now().format("%Y-%m-%d").to_string()
    }
}
