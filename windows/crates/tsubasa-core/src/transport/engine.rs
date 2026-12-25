// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::crypto::{CAP_310, CAP_312, CAP_BACK, CAP_STREAM, PSK_SIZE};
use crate::link::{
    jittered_duration, HARQConfig, LinkEvent, ReorderBuffer, SizeWindowCalibrator, TsubasaLink,
    REPORT_EVERY,
};
use crate::mimic::{MimicDataShaper, WireShaper, DEFAULT_SHAPE, EARLY_OVERHEAD};
use crate::node::parse_also_endpoints;
use crate::obfs::{ObfsMode, Obfuscator};
use crate::routing::SplitRules;
use crate::stream::{
    LocalTCPBridge, PathEstimator, StreamConfig, StreamConn, StreamError, StreamStats,
    TsubasaStream,
};
use crate::transport::tcp_tls::TCPTLSStream;
use crate::transport::udp_multipath::{
    UDPMultiPath, CAP_BACK_FLOW_OVER, CAP_BACK_FLOW_SAYS, LOOK_DEFAULT_HOP_S,
};
use crate::transport::{
    decode_hex, parse_duration_seconds, parse_port_range, LogsSnapshot, RingLogger, ServerEndpoint,
    TelemetrySnapshot, TsubasaEngineError, TunnelConfig, TunnelStatsSnapshot,
};
use crate::wire::{DropWindow, ProbeSpec, SizingPolicy};
use parking_lot::Mutex;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// `rc.3` clean-path FEC rest/widen state (`relay/calm.go`).
#[derive(Default)]
struct CalmFecState {
    got: u64,
    of: u64,
    rebuilt: u64,
    clean: u64,
    wide: u64,
    bare: u64,
    level: u8, // 0 = normal, 1 = wide, 2 = rest
    judging: bool,
    owed: i64,
    due: Option<Instant>,
}

impl CalmFecState {
    const LEVEL_WIDE: u8 = 1;
    const LEVEL_REST: u8 = 2;
    const CALM_MOST: u64 = 64;

    fn look(
        &mut self,
        got: u64,
        of: u64,
        rebuilt: u64,
        now: Instant,
        wait: Duration,
        target: f64,
    ) -> u8 {
        let base = ((3.0 / target.max(1e-6)) as u64).saturating_add(1);
        self.wide = self.wide.max(base);
        self.bare = self.bare.max(base);
        if of < self.of || got < self.got || rebuilt < self.rebuilt {
            self.got = 0;
            self.of = 0;
            self.rebuilt = 0;
            self.judging = false;
        }
        let cur_missing = of.saturating_sub(got) as i64;
        let prev_missing = self.of.saturating_sub(self.got) as i64;
        let gone = cur_missing - prev_missing;
        let back = (rebuilt.saturating_sub(self.rebuilt)) as i64;
        let sent = of.saturating_sub(self.of);
        self.got = got;
        self.of = of;
        self.rebuilt = rebuilt;

        if gone > 0 && self.level > 0 && !self.judging {
            self.bare = (2 * self.bare).min(Self::CALM_MOST * base);
            self.judging = true;
            self.owed = 0;
            self.due = Some(now + wait);
        }
        if self.judging {
            self.owed += gone - back;
            if self.owed <= 0 {
                self.judging = false;
            } else if self.due.is_some_and(|d| now >= d) {
                self.wide = (2 * self.wide).min(Self::CALM_MOST * base);
                self.bare = self.bare.max(self.wide);
                self.judging = false;
            }
        }
        if gone > 0 {
            self.clean = 0;
            self.level = 0;
            return 0;
        }
        self.clean = self.clean.saturating_add(sent);
        if self.clean >= self.bare {
            self.level = Self::LEVEL_REST;
            if self.bare > base && self.clean >= 8 * self.bare {
                self.bare = (self.bare / 2).max(self.wide);
            }
        } else if self.clean >= self.wide {
            self.level = Self::LEVEL_WIDE;
        }
        if self.level > 0 && self.wide > base && self.clean >= 8 * self.wide {
            self.wide /= 2;
        }
        self.level
    }

    fn stirred(&mut self, got: u64, of: u64, rebuilt: u64, now: Instant, wait: Duration, target: f64) -> bool {
        if self.level == 0 && !self.judging {
            return false;
        }
        let was = self.level;
        self.look(got, of, rebuilt, now, wait, target) == 0 && was > 0
    }
}

#[derive(Clone)]
enum ActiveTransport {
    None,
    Udp(Arc<UDPMultiPath>),
    Stream(Arc<TCPTLSStream>),
}

impl ActiveTransport {
    fn name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Udp(_) => "udp",
            Self::Stream(_) => "tcp/tls",
        }
    }
}

struct CoreState {
    running: bool,
    config: Option<TunnelConfig>,
    endpoint: Option<ServerEndpoint>,
    psk: Option<Vec<u8>>,
    shaper: Option<Arc<dyn WireShaper>>,
    hop_range: Option<(u16, u16)>,
    hop_interval_s: f64,
    keepalive_s: f64,

    transport: ActiveTransport,
    link: Option<Arc<TsubasaLink>>,
    calibrator: Option<Arc<SizeWindowCalibrator>>,
    stream_conn: Option<Arc<StreamConn>>,
    stream_token: u32,
    stream_server: String,
    tcp_bridge: Option<Arc<LocalTCPBridge>>,
    have_calib: bool,
    calib_win: DropWindow,
    calib_max_wire: usize,
    started_at: Instant,
    last_rx: Instant,
    last_progress_rx: Instant,
    last_tx: Option<Instant>,
    tx_unanswered_since: Option<Instant>,
    last_hs: Instant,
    all_dead_since: Option<Instant>,
    consecutive_dead_udps: usize,
    reconnecting: bool,
    pending_path_change: bool,
    path_generation: u64,
    announced_harq_link_id: u32,

    bytes_up: u64,
    bytes_down: u64,

    ack_tick_count: usize,
    fec_adapt_rounds: usize,
    fec_last_r: usize,
    fec_log_link_id: u32,
    fec_log_sources: u64,
    fec_log_repairs: u64,
    last_fec_link_id: u32,
    last_fec_symbols: u64,
    calm_fec: CalmFecState,
    last_paths_desc: String,
    stream_late: u64,
    stream_answers: u64,
    stream_began: Option<Instant>,
    timer_stop: Option<Arc<tokio::sync::Notify>>,
}

impl Default for CoreState {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            running: false,
            config: None,
            endpoint: None,
            psk: None,
            shaper: None,
            hop_range: None,
            hop_interval_s: 120.0,
            keepalive_s: 25.0,
            transport: ActiveTransport::None,
            link: None,
            calibrator: None,
            stream_conn: None,
            stream_token: 0,
            stream_server: String::new(),
            tcp_bridge: None,
            have_calib: false,
            calib_win: DropWindow::default(),
            calib_max_wire: 1360,
            started_at: now,
            last_rx: now,
            last_progress_rx: now,
            last_tx: None,
            tx_unanswered_since: None,
            last_hs: now,
            all_dead_since: None,
            consecutive_dead_udps: 0,
            reconnecting: false,
            pending_path_change: false,
            path_generation: 0,
            announced_harq_link_id: 0,
            bytes_up: 0,
            bytes_down: 0,
            ack_tick_count: 0,
            fec_adapt_rounds: 0,
            fec_last_r: 0,
            fec_log_link_id: 0,
            fec_log_sources: 0,
            fec_log_repairs: 0,
            last_fec_link_id: 0,
            last_fec_symbols: 0,
            calm_fec: CalmFecState::default(),
            last_paths_desc: String::new(),
            stream_late: 0,
            stream_answers: 0,
            stream_began: None,
            timer_stop: None,
        }
    }
}

type DeliverFn = Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>;

/// Pure Rust `tsubasa-stealth` VPN Tunnel Engine (Wire v2, 100% compatible with Go `v310.34`).
pub struct TsubasaEngine {
    self_weak: Weak<Self>,
    rt: tokio::runtime::Handle,
    state: Mutex<CoreState>,
    reorder: Mutex<Option<ReorderBuffer>>,
    deliver: Mutex<Option<DeliverFn>>,
    logger: Arc<RingLogger>,
    idle_wake: Arc<tokio::sync::Notify>,
    timers_disarmed: Arc<AtomicBool>,
    idle_timer_turns: Arc<AtomicU64>,
}

impl TsubasaEngine {
    pub const ENGINE_VERSION: &'static str = "3.3.0-rust";

    #[inline]
    fn note_tx_locked(st: &mut CoreState, now: Instant) {
        let was_idle = st
            .last_tx
            .map_or(true, |prev| now.saturating_duration_since(prev) >= Duration::from_secs(5));
        st.last_tx = Some(now);
        if was_idle || st.tx_unanswered_since.is_none() {
            st.tx_unanswered_since = Some(now);
        }
    }

    /// Arms the active-gear timer loop if it has disarmed to 0 Hz idle.
    #[inline]
    fn arm_active_timers(&self) {
        if self.timers_disarmed.load(Ordering::SeqCst) {
            self.timers_disarmed.store(false, Ordering::SeqCst);
            self.idle_wake.notify_one();
        }
    }

    /// Returns whether the background fast/FEC/failover timers are currently disarmed at 0 Hz.
    pub fn is_timers_disarmed(&self) -> bool {
        self.timers_disarmed.load(Ordering::Acquire)
    }

    /// Monotonic counter incremented each time the background timer task wakes to execute a tick.
    pub fn idle_timer_turns(&self) -> u64 {
        self.idle_timer_turns.load(Ordering::Relaxed)
    }

    pub fn new(rt: tokio::runtime::Handle) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            rt,
            state: Mutex::new(CoreState::default()),
            reorder: Mutex::new(None),
            deliver: Mutex::new(None),
            logger: Arc::new(RingLogger::new(RingLogger::DEFAULT_CAPACITY)),
            idle_wake: Arc::new(tokio::sync::Notify::new()),
            timers_disarmed: Arc::new(AtomicBool::new(false)),
            idle_timer_turns: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        self.logger.log(msg);
    }

    /// Synchronizes live Rule <-> Global policy changes into `LocalTCPBridge` (TCP:53 virtual DNS DNAT)
    /// and cached `TunnelConfig` so reconnects preserve the latest policy.
    pub fn set_routing_policy(&self, rule_mode: bool) {
        let mut st = self.state.lock();
        let tun_addr = if let Some(ref mut cfg) = st.config {
            cfg.routing_policy = if rule_mode {
                "rule".to_string()
            } else {
                "global".to_string()
            };
            cfg.tun_addr.clone()
        } else {
            String::new()
        };
        if let Some(ref br) = st.tcp_bridge {
            let vdns = if rule_mode && !tun_addr.is_empty() {
                u32::from(SplitRules::virtual_dns_ip(&tun_addr))
            } else {
                0
            };
            br.set_virtual_dns_ip(vdns);
        }
    }

    pub async fn start(
        self: &Arc<Self>,
        raw_config: TunnelConfig,
        deliver_packets: DeliverFn,
    ) -> Result<(), TsubasaEngineError> {
        self.stop();

        let cfg = raw_config.normalized();
        let endpoint = ServerEndpoint::parse(&cfg.server)
            .ok_or_else(|| TsubasaEngineError::InvalidConfig(format!("服务器地址无效: {}", cfg.server)))?;
        let psk = decode_hex(&cfg.psk_hex)
            .filter(|b| b.len() == PSK_SIZE)
            .ok_or_else(|| TsubasaEngineError::InvalidConfig("psk_hex 必须为 32 字节十六进制字符串".into()))?;
        let hop_range = parse_port_range(&cfg.port_hop)?;
        let default_hop = if cfg.is_look_quic() {
            LOOK_DEFAULT_HOP_S
        } else {
            120.0
        };
        let hop_interval = parse_duration_seconds(&cfg.port_hop_interval, default_hop);
        let keepalive_s = parse_duration_seconds(&cfg.keepalive, 25.0);
        // Handshake-time shaper: legacy long obfs wrapper for standard handshakes (`Cap312`
        // switches to `.short()` after session capabilities are negotiated in `establish_udp`).
        let shaper: Option<Arc<dyn WireShaper>> = if cfg.is_look_quic() {
            if cfg.effective_look_name().is_empty() {
                return Err(TsubasaEngineError::InvalidConfig(
                    "QUIC 浏览器拟态模式需要填写伪装域名 (SNI / look_name)".into(),
                ));
            }
            Some(Arc::new(MimicDataShaper::new(&psk, true)))
        } else if cfg.obfs_enabled && !cfg.is_look_tls() {
            Some(Arc::new(Obfuscator::new(
                &psk,
                ObfsMode::from_wire_name(&cfg.obfs_prefix),
            )))
        } else {
            None
        };

        *self.deliver.lock() = Some(deliver_packets);
        {
            let mut st = self.state.lock();
            let now = Instant::now();
            st.config = Some(cfg.clone());
            st.endpoint = Some(endpoint.clone());
            st.psk = Some(psk.clone());
            st.shaper = shaper.clone();
            st.hop_range = hop_range;
            st.hop_interval_s = hop_interval;
            st.keepalive_s = keepalive_s;
            st.running = true;
            st.bytes_up = 0;
            st.bytes_down = 0;
            st.started_at = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.last_tx = None;
            st.tx_unanswered_since = None;
            st.last_hs = now;
            st.all_dead_since = None;
            st.consecutive_dead_udps = 0;
            st.have_calib = false;
            st.calib_win = DropWindow::default();
            st.calib_max_wire = cfg.max_wire;
            st.reconnecting = false;
            st.pending_path_change = false;
            st.announced_harq_link_id = 0;
            st.last_fec_link_id = 0;
            st.last_fec_symbols = 0;
            st.calm_fec = CalmFecState::default();
            st.stream_late = 0;
            st.stream_answers = 0;
            st.stream_began = None;
        }
        self.timers_disarmed.store(false, Ordering::SeqCst);

        let mode = cfg.transport.to_ascii_lowercase();
        let look_desc = if cfg.look.trim().is_empty() {
            "none".to_string()
        } else {
            format!("{}({})", cfg.look.trim(), cfg.effective_look_name())
        };
        self.logger.log(format!(
            "--- connecting {} (transport={} look={} obfs={} pq={} hop={} paths={} mtu={} engine=rust wire=v2) ---",
            cfg.server,
            mode,
            look_desc,
            cfg.obfs_prefix,
            if cfg.enable_pq { "on" } else { "off" },
            cfg.port_hop,
            cfg.paths,
            cfg.tun_mtu
        ));

        let res = if cfg.look.trim().eq_ignore_ascii_case("tls") {
            self.establish_stream(&endpoint, &psk, &cfg).await
        } else {
            match mode.as_str() {
                "tcp" => self.establish_stream(&endpoint, &psk, &cfg).await,
                "udp" => {
                    self.establish_udp(
                        &endpoint,
                        &psk,
                        &cfg,
                        shaper,
                        hop_range,
                        hop_interval,
                        6.0,
                        None,
                    )
                    .await
                }
                "faketcp" | "faketcp-auto" => {
                    self.logger.log(
                        "faketcp: 当前未启用 WinDivert 驱动句柄（需管理员服务与用户自行安装的 WinDivert.dll/WinDivert64.sys），自动回落至 UDP / TCP-TLS",
                    );
                    match self
                        .establish_udp(
                            &endpoint,
                            &psk,
                            &cfg,
                            shaper,
                            hop_range,
                            hop_interval,
                            6.0,
                            None,
                        )
                        .await
                    {
                        Ok(()) => Ok(()),
                        Err(e @ TsubasaEngineError::UnsupportedVersion { .. }) => Err(e),
                        Err(e) => {
                            if self.is_stopped() {
                                Err(e)
                            } else {
                                self.logger.log(format!(
                                    "faketcp fallback -> UDP failed ({e}), falling back to TCP/TLS"
                                ));
                                self.establish_stream(&endpoint, &psk, &cfg).await
                            }
                        }
                    }
                }
                _ => match self
                    .establish_udp(
                        &endpoint,
                        &psk,
                        &cfg,
                        shaper,
                        hop_range,
                        hop_interval,
                        6.0,
                        None,
                    )
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(e @ TsubasaEngineError::UnsupportedVersion { .. }) => Err(e),
                    Err(e) => {
                        if self.is_stopped() {
                            Err(e)
                        } else {
                            self.logger
                                .log(format!("auto -> UDP failed ({e}), falling back to TCP/TLS"));
                            self.establish_stream(&endpoint, &psk, &cfg).await
                        }
                    }
                },
            }
        };

        match res {
            Ok(()) => {
                self.install_timers();
                Ok(())
            }
            Err(e) => {
                self.stop();
                Err(e)
            }
        }
    }

    pub fn stop(&self) {
        let (old_tr, old_cal, old_timer, old_sc, old_br) = {
            let mut st = self.state.lock();
            st.running = false;
            st.reconnecting = false;
            let tr = std::mem::replace(&mut st.transport, ActiveTransport::None);
            let cal = st.calibrator.take();
            let tm = st.timer_stop.take();
            let sc = st.stream_conn.take();
            st.stream_token = 0;
            let br = st.tcp_bridge.take();
            st.stream_server.clear();
            st.link = None;
            (tr, cal, tm, sc, br)
        };
        if let Some(br) = old_br {
            br.stop();
        }
        if let Some(sc) = old_sc {
            sc.close();
        }
        if let Some(cal) = old_cal {
            cal.stop();
        }
        if let Some(tm) = old_timer {
            tm.notify_waiters();
        }
        self.timers_disarmed.store(false, Ordering::SeqCst);
        self.idle_wake.notify_waiters();
        *self.reorder.lock() = None;
        *self.deliver.lock() = None;
        match old_tr {
            ActiveTransport::Udp(w) => w.close(),
            ActiveTransport::Stream(s) => s.close(),
            ActiveTransport::None => {}
        }
    }

    /// Reports whether the active UDP session negotiated `rc.3` `CAP_STREAM` (`1 << 3`).
    pub fn streams_available(&self) -> bool {
        let st = self.state.lock();
        st.running
            && matches!(st.transport, ActiveTransport::Udp(_))
            && st
                .link
                .as_ref()
                .is_some_and(|l| l.has_capability(CAP_STREAM))
    }

    /// Reports whether a live `StreamConn` has been lazily created for this tunnel session.
    pub fn has_active_stream_conn(&self) -> bool {
        self.state
            .lock()
            .stream_conn
            .as_ref()
            .is_some_and(|sc| !sc.is_closed())
    }

    /// Opens a reliable `rc.3` Stripe-Stream directly to `addr` (`"host:port"`)
    /// over the single per-session `StreamConn` (`relay/streams.go:449`).
    pub fn open_stream(&self, addr: &str) -> Result<TsubasaStream, StreamError> {
        let Some(conn) = self.ensure_stream_conn() else {
            return Err(StreamError::Unavailable);
        };
        conn.open(addr)
    }

    pub fn stream_stats(&self) -> Option<StreamStats> {
        self.state
            .lock()
            .stream_conn
            .as_ref()
            .filter(|sc| !sc.is_closed())
            .map(|sc| sc.stats())
    }

    /// Returns the single `StreamConn` for the current server, starting one lazily
    /// if none exists or the previous one closed / belonged to another server (`relay/streams.go:478`).
    fn ensure_stream_conn(&self) -> Option<Arc<StreamConn>> {
        let (conn, old_to_close) = {
            let mut st = self.state.lock();
            if !st.running {
                return None;
            }
            if !matches!(st.transport, ActiveTransport::Udp(_)) {
                return None;
            }
            let link = Arc::clone(st.link.as_ref()?);
            if !link.has_capability(CAP_STREAM) {
                return None;
            }
            let server = st.config.as_ref()?.server.clone();

            if let Some(ref existing) = st.stream_conn {
                if !existing.is_closed() && st.stream_server == server {
                    return Some(Arc::clone(existing));
                }
            }
            let old = st.stream_conn.take();
            let token: u32 = rand::thread_rng().gen_range(1..=u32::MAX);
            link.want_reports(REPORT_EVERY);
            let hs_rtt_s = link.handshake_rtt().as_secs_f64();
            let min_rtt_s = link.min_rtt_s();
            let init_rtt = if min_rtt_s > 0.0 {
                min_rtt_s
            } else if hs_rtt_s > 0.0 {
                hs_rtt_s.clamp(0.020, 0.300)
            } else {
                0.300
            };
            let init_mss = link.max_stream_payload_for(token);
            let overhead = link.stream_overhead();

            let weak_send = self.self_weak.clone();
            let weak_send_on = self.self_weak.clone();
            let weak_batch = self.self_weak.clone();
            let weak_mp = self.self_weak.clone();
            let weak_path = self.self_weak.clone();
            let weak_paths = self.self_weak.clone();
            let weak_rep = self.self_weak.clone();
            let weak_310 = self.self_weak.clone();
            let weak_312 = self.self_weak.clone();
            let logger_ref = Arc::clone(&self.logger);

            let mut sc_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    weak_send
                        .upgrade()
                        .is_some_and(|eng| eng.send_stream_packet(token, pkt, filler))
                }),
                Arc::new(move || {
                    weak_mp
                        .upgrade()
                        .map_or(0, |eng| eng.max_stream_packet_for(token))
                }),
            );
            sc_cfg.send_on_path = Some(Arc::new(move |path: u8, pkt: &[u8], filler: bool| {
                weak_send_on
                    .upgrade()
                    .is_some_and(|eng| eng.send_stream_packet_on(path, token, pkt, filler))
            }));
            sc_cfg.path = Arc::new(move || {
                weak_path
                    .upgrade()
                    .and_then(|eng| eng.current_steady())
                    .unwrap_or_else(|| Arc::new(PathEstimator::new()))
            });
            sc_cfg.paths = Some(Arc::new(move || {
                weak_paths
                    .upgrade()
                    .map(|eng| eng.current_stream_paths())
                    .unwrap_or_else(|| (Vec::new(), 1))
            }));
            sc_cfg.reads_310 = Some(Arc::new(move || {
                weak_310
                    .upgrade()
                    .is_some_and(|eng| eng.current_link_has(CAP_310 | CAP_312))
            }));
            sc_cfg.reads_312 = Some(Arc::new(move || {
                weak_312
                    .upgrade()
                    .is_some_and(|eng| eng.current_link_has(CAP_312))
            }));
            sc_cfg.overhead = overhead;
            sc_cfg.send_batch = Some(Arc::new(move |pkts: &[Vec<u8>], fillers: &[bool]| {
                weak_batch
                    .upgrade()
                    .is_some_and(|eng| eng.send_stream_batch(token, pkts, fillers))
            }));
            sc_cfg.reporting = Some(Arc::new(move |again: bool| {
                if let Some(eng) = weak_rep.upgrade() {
                    eng.stream_report_now(again);
                }
            }));
            sc_cfg.initial_rtt_s = init_rtt;
            sc_cfg.initial_mss = if init_mss > 0 { init_mss } else { 1200 };
            sc_cfg.tail_repair = true;
            sc_cfg.idle_timeout_s = 110.0;
            sc_cfg.keepalive_s = if link.has_capability(CAP_BACK) {
                0.0
            } else {
                20.0
            };
            sc_cfg.log = Some(Arc::new(move |msg: String| logger_ref.log(msg)));

            let sc = StreamConn::new(sc_cfg, &self.rt);
            let sc_wake = Arc::downgrade(&sc);
            link.on_report(Arc::new(move || {
                if let Some(sc) = sc_wake.upgrade() {
                    sc.wake();
                }
            }));
            st.stream_conn = Some(Arc::clone(&sc));
            st.stream_token = token;
            st.stream_server = server;
            (sc, old)
        };
        if let Some(old) = old_to_close {
            old.close();
        }
        self.arm_active_timers();
        Some(conn)
    }

    fn max_stream_packet_for(&self, token: u32) -> usize {
        let st = self.state.lock();
        if !st.running {
            return 0;
        }
        let ActiveTransport::Udp(ref w) = st.transport else {
            return 0;
        };
        let mut n = st
            .link
            .as_ref()
            .map_or(0, |l| l.max_stream_payload_for(token));
        if w.is_behind_hello() {
            if let Some(ref l) = st.link {
                let extra = l
                    .current_params()
                    .max_wire
                    .saturating_add(EARLY_OVERHEAD)
                    .saturating_sub(DEFAULT_SHAPE.datagram);
                n = n.saturating_sub(extra);
            }
        }
        n
    }

    fn current_link_has(&self, cap: u64) -> bool {
        let st = self.state.lock();
        st.running && st.link.as_ref().is_some_and(|l| l.has_capability(cap))
    }

    fn current_stream_paths(&self) -> (Vec<(u8, Arc<PathEstimator>)>, usize) {
        let st = self.state.lock();
        let Some(ref link) = st.link else {
            return (Vec::new(), 1);
        };
        if !st.running {
            return (Vec::new(), 1);
        }
        let (ids, most) = link.stream_paths();
        let list = ids
            .into_iter()
            .map(|id| (id, link.path_estimator(id)))
            .collect();
        (list, most)
    }

    fn current_steady(&self) -> Option<Arc<PathEstimator>> {
        let st = self.state.lock();
        if !st.running {
            return None;
        }
        st.link.as_ref().map(|l| l.steady())
    }

    fn stream_report_now(&self, again: bool) {
        let link = self.state.lock().link.clone();
        if let Some(l) = link {
            l.report_now(again);
            self.arm_active_timers();
        }
    }

    fn send_stream_packet_on(&self, path: u8, token: u32, pkt: &[u8], filler: bool) -> bool {
        let now = Instant::now();
        let (link, wire) = {
            let mut st = self.state.lock();
            if !st.running {
                return false;
            }
            let ActiveTransport::Udp(ref w) = st.transport else {
                return false;
            };
            let wire = Arc::clone(w);
            let Some(ref l) = st.link else {
                return false;
            };
            let link = Arc::clone(l);
            Self::note_tx_locked(&mut st, now);
            st.bytes_up = st.bytes_up.wrapping_add(pkt.len() as u64);
            (link, wire)
        };
        let Ok(sealed) = link.encode_stream_on(path, token, pkt, filler) else {
            return false;
        };
        let ok = wire.send(&sealed);
        self.arm_active_timers();
        ok
    }

    fn send_stream_packet(&self, token: u32, pkt: &[u8], filler: bool) -> bool {
        let now = Instant::now();
        let (link, wire) = {
            let mut st = self.state.lock();
            if !st.running {
                return false;
            }
            let ActiveTransport::Udp(ref w) = st.transport else {
                return false;
            };
            let wire = Arc::clone(w);
            let Some(ref l) = st.link else {
                return false;
            };
            let link = Arc::clone(l);
            Self::note_tx_locked(&mut st, now);
            st.bytes_up = st.bytes_up.wrapping_add(pkt.len() as u64);
            (link, wire)
        };
        let Ok(sealed) = link.encode_stream(token, pkt, filler) else {
            return false;
        };
        let ok = wire.send(&sealed);
        self.arm_active_timers();
        ok
    }

    fn send_stream_batch(&self, token: u32, pkts: &[Vec<u8>], fillers: &[bool]) -> bool {
        if pkts.is_empty() {
            return true;
        }
        let now = Instant::now();
        let total_bytes: u64 = pkts.iter().map(|p| p.len() as u64).sum();
        let (link, wire) = {
            let mut st = self.state.lock();
            if !st.running {
                return false;
            }
            let ActiveTransport::Udp(ref w) = st.transport else {
                return false;
            };
            let wire = Arc::clone(w);
            let Some(ref l) = st.link else {
                return false;
            };
            let link = Arc::clone(l);
            Self::note_tx_locked(&mut st, now);
            st.bytes_up = st.bytes_up.wrapping_add(total_bytes);
            (link, wire)
        };
        let mut all_ok = true;
        for (i, pkt) in pkts.iter().enumerate() {
            let filler = fillers.get(i).copied().unwrap_or(false);
            match link.encode_stream(token, pkt, filler) {
                Ok(sealed) => {
                    if !wire.send(&sealed) {
                        all_ok = false;
                    }
                }
                Err(_) => {
                    all_ok = false;
                }
            }
        }
        self.arm_active_timers();
        all_ok
    }

    pub fn push_packets(&self, packets: &[Vec<u8>]) {
        if packets.is_empty() {
            return;
        }
        let (bridge, streams_avail) = {
            let st = self.state.lock();
            if !st.running {
                return;
            }
            let avail = matches!(st.transport, ActiveTransport::Udp(_))
                && st
                    .link
                    .as_ref()
                    .is_some_and(|l| l.has_capability(CAP_STREAM));
            (st.tcp_bridge.clone(), avail)
        };

        let owned_forward: Vec<Vec<u8>>;
        let forward: &[Vec<u8>] = if let Some(ref br) = bridge {
            owned_forward = br.intercept_outbound(packets, streams_avail);
            if owned_forward.is_empty() {
                return;
            }
            &owned_forward
        } else {
            packets
        };

        let (link, transport) = {
            let mut st = self.state.lock();
            if !st.running {
                return;
            }
            Self::note_tx_locked(&mut st, Instant::now());
            (st.link.clone(), st.transport.clone())
        };
        let Some(link) = link else { return };

        let mut total_bytes = 0u64;
        for pkt in forward {
            if pkt.is_empty() || pkt.len() > 4096 || (pkt[0] >> 4) != 4 {
                continue;
            }
            total_bytes = total_bytes.wrapping_add(pkt.len() as u64);
            if let Ok(wires) = link.encode(pkt) {
                for w in wires {
                    Self::send_wire(&w, &transport);
                }
            }
        }
        if total_bytes > 0 {
            {
                let mut st = self.state.lock();
                st.bytes_up = st.bytes_up.wrapping_add(total_bytes);
            }
            if matches!(transport, ActiveTransport::Udp(_)) {
                self.arm_active_timers();
            }
        }
    }

    pub fn handle_network_path_change(self: &Arc<Self>) {
        let should_start = {
            let mut st = self.state.lock();
            if !st.running {
                return;
            }
            st.path_generation = st.path_generation.wrapping_add(1);
            if st.reconnecting {
                st.pending_path_change = true;
                false
            } else {
                true
            }
        };
        if !should_start {
            self.logger
                .log("network path changed during reconnect -> interrupting stale attempt");
            return;
        }
        self.logger
            .log("network path changed -> make-before-break reconnect");
        self.trigger_reconnect("network path transition".into(), false, 250);
    }

    pub fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        let (log_count, log_seq, log_cap) = self.logger.meta();
        let (running, active, transport, uptime_s, link, bytes_up, bytes_down, s_stats) = {
            let st = self.state.lock();
            let up = if st.running {
                st.started_at.elapsed().as_secs()
            } else {
                0
            };
            let tr_name = if matches!(st.transport, ActiveTransport::Udp(_))
                && st
                    .link
                    .as_ref()
                    .is_some_and(|l| l.has_capability(CAP_STREAM))
            {
                "udp+bbr".to_string()
            } else {
                st.transport.name().to_string()
            };
            (
                st.running,
                st.config.as_ref().map(|c| c.name.clone()).unwrap_or_default(),
                tr_name,
                up,
                st.link.clone(),
                st.bytes_up,
                st.bytes_down,
                st.stream_conn
                    .as_ref()
                    .filter(|sc| !sc.is_closed())
                    .map(|sc| sc.stats()),
            )
        };
        let Some(link) = link.filter(|_| running) else {
            return TelemetrySnapshot {
                running: false,
                active: String::new(),
                transport: String::new(),
                uptime_s: 0,
                version: Self::ENGINE_VERSION.to_string(),
                pq_secured: false,
                mem_headroom_mb: 0.0,
                stats: TunnelStatsSnapshot::default(),
                paths: Vec::new(),
                log_seq,
                log_count,
                log_cap,
            };
        };

        let (delivered, recovered) = link.delivery_stats();
        let (_, _, _, _, answered) = link.repair_stats();
        let link_rtt_ms = link.last_rtt_s() * 1000.0;
        let link_min_rtt_ms = link.min_rtt_s() * 1000.0;
        let link_bw_mbps = link.btl_bw_bps() * 8.0 / 1_000_000.0;
        let stream_bw_mbps = s_stats.map_or(0.0, |s| s.bandwidth_bps * 8.0 / 1_000_000.0);
        let rtt_ms = if link_rtt_ms > 0.0 {
            link_rtt_ms
        } else {
            s_stats.map_or(0.0, |s| s.srtt_ms)
        };
        let min_rtt_ms = if link_min_rtt_ms > 0.0 {
            link_min_rtt_ms
        } else {
            s_stats.map_or(0.0, |s| s.min_rtt_ms)
        };
        let btlbw_mbps = link_bw_mbps.max(stream_bw_mbps);
        let link_loss_pct = link.inbound_loss() * 100.0;
        let stream_loss_pct = s_stats
            .filter(|s| s.loss_rate >= 0.0)
            .map_or(0.0, |s| s.loss_rate * 100.0);
        let loss_pct = if link_loss_pct > 0.0 {
            link_loss_pct
        } else {
            stream_loss_pct
        };
        let tail_rebuilt = s_stats.map_or(0, |s| s.tail_rebuilt);

        TelemetrySnapshot {
            running: true,
            active,
            transport,
            uptime_s,
            version: Self::ENGINE_VERSION.to_string(),
            pq_secured: link.secured(),
            mem_headroom_mb: 0.0,
            stats: TunnelStatsSnapshot {
                rtt_ms,
                min_rtt_ms,
                btlbw_mbps,
                loss_pct,
                max_wire: link.current_params().max_wire,
                delivered,
                recovered: recovered.wrapping_add(tail_rebuilt),
                bytes_up,
                bytes_down,
                harq_nacks: link.nack_count(),
                harq_answered: answered,
            },
            paths: link.paths_snapshot(),
            log_seq,
            log_count,
            log_cap,
        }
    }

    pub fn logs_snapshot(&self) -> LogsSnapshot {
        self.logger.snapshot()
    }

    fn is_stopped(&self) -> bool {
        !self.state.lock().running
    }

    /// Reports whether the active session has completed ML-KEM-768 post-quantum key upgrade.
    pub fn pq_secured(&self) -> bool {
        self.state
            .lock()
            .link
            .as_ref()
            .is_some_and(|l| l.secured())
    }

    fn parse_tun_addrs(tun_addr: &str) -> Vec<(IpAddr, u8)> {
        let mut out = Vec::new();
        for part in tun_addr.split(',') {
            let s = part.trim();
            let Some((ip_s, bits_s)) = s.split_once('/') else {
                continue;
            };
            if let (Ok(ip), Ok(bits)) = (ip_s.trim().parse::<IpAddr>(), bits_s.trim().parse::<u8>())
            {
                out.push((ip, bits));
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn establish_udp(
        self: &Arc<Self>,
        endpoint: &ServerEndpoint,
        psk: &[u8],
        cfg: &TunnelConfig,
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        hop_interval: f64,
        timeout_s: f64,
        cancel_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<(), TsubasaEngineError> {
        let me_cancel = Arc::clone(self);
        let eff_cancel = cancel_check.unwrap_or_else(|| Arc::new(move || me_cancel.is_stopped()));
        let me_rx = Arc::clone(self);
        let on_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync> = Arc::new(move |batch| {
            me_rx.handle_inbound_batch(batch, false);
        });
        let look_quic = cfg.is_look_quic();
        let look_name = cfg.effective_look_name().to_string();
        // CRITICAL: Only negotiate CAP_312 when look is set OR obfs is disabled OR obfs is none/tls.
        // Legacy obfs=quic/dtls MUST withhold CAP_312 to avoid framing mismatch!
        let allow_cap312 = look_quic
            || !cfg.obfs_enabled
            || ObfsMode::from_wire_name(&cfg.obfs_prefix).supports_cap312();
        let allow_cap_back = look_quic;

        let (session, p0) = UDPMultiPath::dial_path0(
            endpoint,
            psk,
            shaper.clone(),
            hop_range,
            cfg.enable_pq,
            allow_cap312,
            allow_cap_back,
            look_quic,
            &look_name,
            timeout_s,
            Arc::clone(&eff_cancel),
        )
        .await?;
        let hs_rtt = p0.hs_rtt;
        let rtt_ms = hs_rtt.as_millis() as u64;
        let seeded_rtt = hs_rtt.clamp(Duration::from_millis(20), Duration::from_millis(300));
        let is_312 = session.has_capability(CAP_312);
        let is_back = look_quic && session.has_capability(CAP_BACK);

        // Select active post-handshake shaper (switches to `.short()` when CAP_312 is negotiated).
        let active_shaper: Option<Arc<dyn WireShaper>> = if look_quic {
            let base = MimicDataShaper::new(psk, true);
            if is_312 {
                Some(Arc::new(base.short()))
            } else {
                Some(Arc::new(base))
            }
        } else if cfg.obfs_enabled && !cfg.is_look_tls() {
            let mode = ObfsMode::from_wire_name(&cfg.obfs_prefix);
            let base = Obfuscator::new(psk, mode);
            if is_312 && mode.supports_cap312() {
                Some(Arc::new(base.short()))
            } else {
                Some(Arc::new(base))
            }
        } else {
            None
        };

        // Resolve optional `also=` extra server addresses for multi-path UDP.
        let mut also_addrs = parse_also_endpoints(&cfg.also, endpoint.port).unwrap_or_default();
        if also_addrs.is_empty() && !cfg.also.trim().is_empty() {
            for part in cfg.also.split(',') {
                let item = part.trim();
                if item.is_empty() {
                    continue;
                }
                let ep_str = if item.contains(':') {
                    item.to_string()
                } else {
                    format!("{item}:{}", endpoint.port)
                };
                if let Some(ep_extra) = ServerEndpoint::parse(&ep_str) {
                    if let Ok(addr) = UDPMultiPath::resolve_endpoint(&ep_extra).await {
                        also_addrs.push(addr);
                    }
                }
            }
        }
        let has_also = !also_addrs.is_empty();

        let (saved_win, saved_max_wire) = {
            let st = self.state.lock();
            if st.have_calib {
                (st.calib_win, st.calib_max_wire)
            } else {
                (DropWindow::default(), cfg.max_wire)
            }
        };

        let link = Arc::new(
            TsubasaLink::new(session, saved_win, saved_max_wire, SizingPolicy::Auto)
                .map_err(|e| TsubasaEngineError::InvalidConfig(e.to_string()))?,
        );
        link.set_handshake_rtt(seeded_rtt);
        if cfg.fec_enabled {
            link.enable_fec(cfg.fec_gen, cfg.fec_min);
            if cfg.fec_harq {
                link.enable_harq(HARQConfig::default());
            }
        }
        if let Some(ref sh) = active_shaper {
            link.enable_obfs(sh.overhead());
        }

        // Synchronous path-0 two-step CapPQ upgrade BEFORE opening paths 1..N or spawning readers.
        if link.pq_pending() {
            UDPMultiPath::upgrade_link_udp(
                &p0.sock,
                &link,
                active_shaper.as_deref(),
                seeded_rtt,
                &eff_cancel,
            )
            .await?;
        }

        let me_gone = Arc::downgrade(self);
        let on_session_gone: Option<Arc<dyn Fn() + Send + Sync>> = if is_back {
            Some(Arc::new(move || {
                if let Some(eng) = me_gone.upgrade() {
                    eng.logger.log("CapBack: server reported session gone (fieldHere=0) -> reconnecting");
                    eng.trigger_reconnect("CapBack session evicted by server".into(), false, 0);
                }
            }))
        } else {
            None
        };

        let wire = UDPMultiPath::start_multipath(
            p0,
            link.id(),
            cfg.paths,
            also_addrs,
            active_shaper.clone(),
            hop_range,
            hop_interval,
            look_quic,
            look_name,
            is_312,
            is_back,
            psk.to_vec(),
            eff_cancel,
            &self.rt,
            Arc::clone(&self.logger),
            on_batch,
            on_session_gone,
        )
        .await;

        link.want_reports(REPORT_EVERY);
        if wire.path_count() > 1 {
            link.open_paths(wire.path_count());
            if has_also {
                link.say_carry_flags(cfg.paths.min(0x3F), false, true);
            }
        }
        let addrs = Self::parse_tun_addrs(&cfg.tun_addr);
        if !addrs.is_empty() {
            link.say_addrs(&addrs);
        }

        let rb = if cfg.reorder || wire.path_count() > 1 {
            let mut b = ReorderBuffer::new(0, 256, Duration::from_millis(40));
            b.accept_late(Duration::from_secs(1));
            Some(b)
        } else {
            None
        };

        let calibrator = Arc::new(SizeWindowCalibrator::new(cfg.max_wire));
        let has_streams = link.has_capability(CAP_STREAM);
        let vdns_ip = if cfg.is_rule_mode() {
            u32::from(SplitRules::virtual_dns_ip(&cfg.tun_addr))
        } else {
            0
        };
        let remote_dns_ip = cfg
            .dns
            .first()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .map(u32::from)
            .unwrap_or(0x0101_0101);

        let (old_tr, old_link, old_cal, stream_to_ping, stream_to_close) = {
            let mut st = self.state.lock();
            let now = Instant::now();
            let old_t = std::mem::replace(&mut st.transport, ActiveTransport::Udp(Arc::clone(&wire)));
            let prev_c = st.calibrator.replace(Arc::clone(&calibrator));
            let prev_l = st.link.replace(Arc::clone(&link));
            st.last_hs = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.tx_unanswered_since = None;
            st.all_dead_since = None;
            st.announced_harq_link_id = 0;
            st.last_fec_link_id = link.id();
            st.last_fec_symbols = 0;
            st.calm_fec = CalmFecState::default();

            if has_streams {
                if let Some(ref br) = st.tcp_bridge {
                    br.set_virtual_dns_ip(vdns_ip);
                } else {
                    let weak_open = self.self_weak.clone();
                    let weak_del = self.self_weak.clone();
                    st.tcp_bridge = Some(LocalTCPBridge::new(
                        cfg.tun_mtu,
                        vdns_ip,
                        remote_dns_ip,
                        Arc::new(move |addr: &str| {
                            weak_open
                                .upgrade()
                                .ok_or(StreamError::Closed)?
                                .open_stream(addr)
                        }),
                        Arc::new(move |pkts: Vec<Vec<u8>>| {
                            if let Some(eng) = weak_del.upgrade() {
                                eng.deliver_from_bridge(pkts);
                            }
                        }),
                        None,
                        &self.rt,
                    ));
                }
            }

            let (to_ping, to_close) = if has_streams && st.stream_server == cfg.server {
                if st.stream_conn.as_ref().is_some_and(|sc| !sc.is_closed()) {
                    (st.stream_conn.clone(), None)
                } else {
                    st.stream_conn = None;
                    st.stream_token = 0;
                    (None, None)
                }
            } else {
                let old_sc = st.stream_conn.take();
                st.stream_token = 0;
                st.stream_server.clear();
                (None, old_sc)
            };
            (old_t, prev_l, prev_c, to_ping, to_close)
        };
        if let Some(ref old_l) = old_link {
            link.inherit_rate(old_l);
            if !old_l.pq_pending() {
                link.say_in_place_of(old_l);
            }
        }
        if let Some(c) = old_cal {
            c.stop();
        }
        if let Some(sc) = stream_to_close {
            sc.close();
        }
        *self.reorder.lock() = rb;
        self.retire_old_transport(old_tr);

        self.logger.log(format!(
            "UDP connected session={} rtt={}ms paths={} look={} obfs={} cap312={} back={} pq={} maxWire={} streams={}",
            link.id(),
            rtt_ms,
            wire.path_count(),
            if look_quic { "quic" } else { "none" },
            if look_quic { "mimic-9b" } else { &cfg.obfs_prefix },
            if is_312 { "on" } else { "off" },
            if is_back { "on" } else { "off" },
            if link.secured() { "ml-kem-768" } else { "off" },
            saved_max_wire,
            if has_streams { "on" } else { "off" }
        ));
        if !has_streams {
            self.logger.log(
                "peer did not announce Wire v2 CAP_STREAM; falling back to direct IP-over-UDP packet mode",
            );
        }

        // Push SHAPECFG / FEC declarations immediately on RTT #1 (also piggybacks FIELD_EVERY).
        if let Some(pkt) = link.encode_shape_cfg(saved_win, saved_max_wire) {
            wire.send(&pkt);
        }

        if cfg.fec_enabled && cfg.fec_harq {
            if let Some(pkt) = link.encode_fec_keep(cfg.fec_min, false) {
                wire.send(&pkt);
            }
            self.state.lock().announced_harq_link_id = link.id();
        }
        for pkt in link.tell() {
            wire.send(&pkt);
        }

        // Rebind surviving StreamConn token & report wake callback to the new UDP session (`relay/streams.go:641`).
        if let Some(sc) = stream_to_ping {
            let sc_wake = Arc::downgrade(&sc);
            link.on_report(Arc::new(move || {
                if let Some(sc) = sc_wake.upgrade() {
                    sc.wake();
                }
            }));
            sc.ping();
        }
        self.arm_active_timers();

        let me_req = Arc::clone(self);
        let me_res = Arc::clone(self);
        let log_ref = Arc::clone(&self.logger);
        calibrator.spawn(
            &self.rt,
            Arc::new(move |gen, specs: Vec<ProbeSpec>| {
                let (link, tr, running) = {
                    let st = me_req.state.lock();
                    (st.link.clone(), st.transport.clone(), st.running)
                };
                if !running {
                    return false;
                }
                if let (Some(l), ActiveTransport::Udp(w)) = (link, tr) {
                    if let Ok(pkt) = l.encode_probe_req(gen, &specs) {
                        me_req.arm_active_timers();
                        return w.send(&pkt);
                    }
                }
                false
            }),
            Arc::new(move |win, max_w| {
                let (link, tr) = {
                    let mut st = me_res.state.lock();
                    st.have_calib = true;
                    st.calib_win = win;
                    st.calib_max_wire = max_w;
                    (st.link.clone(), st.transport.clone())
                };
                if let Some(l) = link {
                    let _ = l.set_window(win, max_w);
                    if let ActiveTransport::Udp(w) = tr {
                        if let Some(pkt) = l.encode_shape_cfg(win, max_w) {
                            w.send(&pkt);
                            me_res.arm_active_timers();
                        }
                    }
                }
                me_res
                    .logger
                    .log(format!("calibrated: shaping wire [{},{}] maxWire={}", win.lo, win.hi, max_w));
            }),
            Arc::new(move |m| log_ref.log(m)),
        );

        Ok(())
    }

    async fn establish_stream(
        self: &Arc<Self>,
        endpoint: &ServerEndpoint,
        psk: &[u8],
        cfg: &TunnelConfig,
    ) -> Result<(), TsubasaEngineError> {
        let me_rx = Arc::clone(self);
        let me_disc = Arc::clone(self);
        let (link, stream, hs_rtt) = TCPTLSStream::dial_and_handshake(
            endpoint,
            psk,
            &cfg.tcp_sni,
            cfg.tcp_insecure,
            cfg.enable_pq,
            &cfg.look,
            cfg.effective_look_name(),
            &self.rt,
            Arc::new(move |msg| me_rx.handle_inbound_batch(vec![msg], true)),
            Arc::new(move |reason| {
                me_disc.on_stream_disconnected(reason);
            }),
        )
        .await?;

        link.set_handshake_rtt(hs_rtt.clamp(Duration::from_millis(20), Duration::from_millis(300)));
        link.want_reports(REPORT_EVERY);
        let addrs = Self::parse_tun_addrs(&cfg.tun_addr);
        if !addrs.is_empty() {
            link.say_addrs(&addrs);
        }

        let (old_tr, old_link, old_cal, old_sc, old_br) = {
            let mut st = self.state.lock();
            if let (ActiveTransport::Stream(_), Some(ref prev_l)) = (&st.transport, &st.link) {
                let (late, answers) = prev_l.lateness();
                st.stream_late = late;
                st.stream_answers = answers;
            }
            link.seed_lateness(st.stream_late, st.stream_answers);
            let now = Instant::now();
            let old_t =
                std::mem::replace(&mut st.transport, ActiveTransport::Stream(Arc::clone(&stream)));
            let prev_c = st.calibrator.take();
            let prev_sc = st.stream_conn.take();
            st.stream_token = 0;
            let prev_br = st.tcp_bridge.take();
            st.stream_server.clear();
            let prev_l = st.link.replace(Arc::clone(&link));
            st.last_hs = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.tx_unanswered_since = None;
            st.all_dead_since = None;
            st.consecutive_dead_udps = 0;
            st.stream_began = Some(now);
            (old_t, prev_l, prev_c, prev_sc, prev_br)
        };
        if let Some(ref old_l) = old_link {
            if !old_l.pq_pending() {
                link.say_in_place_of(old_l);
            }
        }
        if let Some(br) = old_br {
            br.stop();
        }
        if let Some(sc) = old_sc {
            sc.close();
        }
        if let Some(c) = old_cal {
            c.stop();
        }
        *self.reorder.lock() = None;
        self.retire_old_transport(old_tr);

        let me_disc2 = Arc::clone(self);
        stream.start_pulse(
            &self.rt,
            Arc::clone(&link),
            Arc::new(move |reason| {
                me_disc2.on_stream_disconnected(reason);
            }),
        );
        // Push initial FIELD_EVERY / FIELD_ADDRS4 / FIELD_PLACE declarations asynchronously.
        stream.notify_say();

        self.logger.log(format!(
            "TCP/TLS connected session={} rtt={}ms look={} pq={} sni={}",
            link.id(),
            hs_rtt.as_millis(),
            if cfg.is_look_tls() { "tls" } else { "none" },
            if link.secured() { "ml-kem-768" } else { "off" },
            if cfg.effective_look_name().is_empty() {
                "none"
            } else {
                cfg.effective_look_name()
            }
        ));
        Ok(())
    }

    fn on_stream_disconnected(self: &Arc<Self>, reason: String) {
        let initial_wait_ms = {
            let mut st = self.state.lock();
            if let (ActiveTransport::Stream(_), Some(ref l)) = (&st.transport, &st.link) {
                let (late, answers) = l.lateness();
                st.stream_late = late;
                st.stream_answers = answers;
            }
            // Immediate reconnect (0ms) for sessions that carried traffic >= 200ms (`relay/stream.go:785`).
            let age = st.stream_began.map_or(Duration::ZERO, |t| t.elapsed());
            if age >= Duration::from_millis(200) {
                0
            } else {
                200
            }
        };
        self.logger.log(format!("TCP/TLS disconnected ({reason})"));
        self.trigger_reconnect(reason, false, initial_wait_ms);
    }

    fn retire_old_transport(&self, old: ActiveTransport) {
        match old {
            ActiveTransport::None => {}
            ActiveTransport::Udp(w) => {
                self.rt.spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    w.close();
                });
            }
            ActiveTransport::Stream(s) => s.close(),
        }
    }

    fn handle_inbound_batch(&self, batch: Vec<Vec<u8>>, is_stream: bool) {
        let (link, transport, running, calibrator, stream_conn, stream_token) = {
            let st = self.state.lock();
            (
                st.link.clone(),
                st.transport.clone(),
                st.running,
                st.calibrator.clone(),
                st.stream_conn.clone(),
                st.stream_token,
            )
        };
        if !running || batch.is_empty() {
            return;
        }
        let Some(link) = link else { return };

        let now = Instant::now();
        let mut any_decoded = false;
        let mut saw_progress = false;
        let mut saw_data = false;
        let mut saw_stream_answer = false;
        let mut stream_bytes_down = 0u64;
        let mut stream_packets: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut to_deliver = Vec::with_capacity(batch.len());
        let mut ordered = Vec::new();

        for wire in &batch {
            let Ok(events) = link.decode(wire) else {
                continue;
            };
            any_decoded = true;
            for ev in events {
                match ev {
                    LinkEvent::Data {
                        payload,
                        seq,
                        ordered: ord,
                    } => {
                        saw_progress = true;
                        saw_data = true;
                        if !is_stream && ord {
                            ordered.push((seq, payload));
                        } else {
                            to_deliver.push(payload);
                        }
                    }
                    LinkEvent::Stream { token, data, path } => {
                        saw_progress = true;
                        saw_data = true;
                        if stream_conn.is_some() && token == stream_token {
                            stream_bytes_down = stream_bytes_down.wrapping_add(data.len() as u64);
                            stream_packets.push((path, data));
                        }
                    }
                    LinkEvent::FecCfg {
                        redundancy,
                        loss_ppm,
                    } => {
                        link.set_redundancy(redundancy);
                        link.set_egress_loss(loss_ppm);
                    }
                    LinkEvent::Nack { entries } => {
                        saw_progress = true;
                        for w in link.answer_nack(&entries) {
                            Self::send_wire(&w, &transport);
                        }
                    }
                    LinkEvent::ProbeReq { gen, specs } => {
                        saw_progress = true;
                        for sp in specs {
                            for _ in 0..sp.count {
                                if let Some(w) = link.encode_probe(gen, sp.size as usize) {
                                    Self::send_wire(&w, &transport);
                                }
                            }
                        }
                    }
                    LinkEvent::ShapeCfg { win, max_wire } => {
                        saw_progress = true;
                        let _ = link.set_window(win, max_wire);
                    }
                    LinkEvent::Answer { path } => {
                        saw_progress = true;
                        if is_stream {
                            // Never write synchronously inside the TCP read loop (`relay/stream.go:185`).
                            saw_stream_answer = true;
                        } else if let Some(w) = link.tell_on(path) {
                            Self::send_wire(&w, &transport);
                        }
                    }
                    LinkEvent::Keepalive { .. } => {}
                    LinkEvent::Probe { gen, size } => {
                        saw_progress = true;
                        if let Some(ref cal) = calibrator {
                            if gen == 0 {
                                // Cap312 passive length-drop recalibration signal (`Lengths`).
                                self.logger.log(format!(
                                    "calibrate: peer signaled length-drop near {size}B (round 0) -> recalibrating"
                                ));
                                cal.recalibrate_now();
                            } else {
                                cal.on_probe(gen, size);
                            }
                        }
                    }
                    LinkEvent::Reply { datagrams } => {
                        saw_progress = true;
                        for w in datagrams {
                            Self::send_wire(&w, &transport);
                        }
                    }
                    LinkEvent::Carry { .. }
                    | LinkEvent::Ports { .. }
                    | LinkEvent::Hops { .. }
                    | LinkEvent::Place { .. }
                    | LinkEvent::Addrs { .. } => {
                        saw_progress = true;
                    }
                }
            }
        }

        if !any_decoded {
            return;
        }
        {
            let mut st = self.state.lock();
            st.last_rx = now;
            if stream_bytes_down > 0 {
                st.bytes_down = st.bytes_down.wrapping_add(stream_bytes_down);
            }
            if saw_progress {
                st.last_progress_rx = now;
                st.tx_unanswered_since = None;
                st.all_dead_since = None;
            }
            if saw_data {
                st.consecutive_dead_udps = 0;
            }
        }
        if !stream_packets.is_empty() {
            if let Some(sc) = stream_conn {
                sc.receive_batch_on(stream_packets);
            }
        }
        if is_stream {
            if let ActiveTransport::Stream(ref s) = transport {
                if saw_stream_answer || link.is_due() {
                    s.notify_say();
                }
            }
        }
        if !ordered.is_empty() {
            let mut rb_guard = self.reorder.lock();
            if let Some(rb) = rb_guard.as_mut() {
                for (seq, payload) in ordered {
                    to_deliver.extend(rb.push(seq, payload, now));
                }
                to_deliver.extend(rb.release(now));
            } else {
                for (_, payload) in ordered {
                    to_deliver.push(payload);
                }
            }
        }
        if !to_deliver.is_empty() {
            self.deliver_down(to_deliver);
        }
        if !is_stream && self.next_active_sleep(now).is_some() {
            self.arm_active_timers();
        }
    }

    fn deliver_down(&self, packets: Vec<Vec<u8>>) {
        let mut valid = Vec::with_capacity(packets.len());
        let mut bytes = 0u64;
        for p in packets {
            if p.is_empty() || p.len() > 4096 || (p[0] >> 4) != 4 {
                continue;
            }
            bytes = bytes.wrapping_add(p.len() as u64);
            valid.push(p);
        }
        if valid.is_empty() {
            return;
        }
        {
            let mut st = self.state.lock();
            st.bytes_down = st.bytes_down.wrapping_add(bytes);
        }
        let cb = self.deliver.lock().clone();
        if let Some(cb) = cb {
            cb(valid);
        }
    }

    /// Delivers synthetic TCP segments from `LocalTCPBridge` to TUN without double-counting `bytes_down`
    /// (stream payload bytes are already tallied on inbound `LinkEvent::Stream` frames).
    fn deliver_from_bridge(&self, packets: Vec<Vec<u8>>) {
        if packets.is_empty() {
            return;
        }
        let cb = self.deliver.lock().clone();
        if let Some(cb) = cb {
            cb(packets);
        }
    }

    fn send_wire(wire: &[u8], tr: &ActiveTransport) {
        match tr {
            ActiveTransport::Udp(w) => {
                w.send(wire);
            }
            ActiveTransport::Stream(s) => s.send(wire.to_vec()),
            ActiveTransport::None => {}
        }
    }

    /// Computes the next sleep duration for the 2-gear UDP active loop, or `None` when completely
    /// idle so the timer task parks at 0 Hz until woken by TX, RX, or coarse keepalive.
    fn next_active_sleep(&self, now: Instant) -> Option<Duration> {
        let link = {
            let st = self.state.lock();
            if !st.running || !matches!(st.transport, ActiveTransport::Udp(_)) {
                return None;
            }
            st.link.clone()?
        };
        let reorder_wait = self
            .reorder
            .lock()
            .as_ref()
            .and_then(|rb| rb.deadline())
            .map(|dl| dl.saturating_duration_since(now));

        let asking_or_due = link.is_asking() || link.is_due();
        let pending_fec = link.has_pending_fec() || link.has_pending_harq();
        let multipath_busy = link.is_multipath() && link.is_busy();

        let base = if asking_or_due {
            Some(Duration::from_millis(10))
        } else if pending_fec || multipath_busy {
            Some(Duration::from_millis(25))
        } else {
            None
        };

        match (base, reorder_wait) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn install_timers(self: &Arc<Self>) {
        let stop_sig = Arc::new(tokio::sync::Notify::new());
        let (cfg, ka_s) = {
            let mut st = self.state.lock();
            if !st.running {
                return;
            }
            if let Some(old) = st.timer_stop.replace(Arc::clone(&stop_sig)) {
                old.notify_waiters();
            }
            (st.config.clone(), st.keepalive_s)
        };
        let Some(cfg) = cfg else { return };
        self.timers_disarmed.store(false, Ordering::SeqCst);

        // 2-gear 0 Hz idle-disarming UDP timer loop:
        // - Active gear: runs FEC flush, HARQ NACK scan, exact ReorderBuffer release, path_probes,
        //   tell(), jittered ~2s FEC adaptation, and silent()/unanswered failover checks.
        // - Idle gear: when `!has_pending_fast_work()`, sets `timers_disarmed = true` and parks
        //   completely on `idle_wake` / `stop` at 0 Hz (zero CPU/timer wakeups).
        {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            let fec_enabled = cfg.fec_enabled;
            self.rt.spawn(async move {
                let mut next_fec_adapt = Instant::now() + jittered_duration(Duration::from_secs(2));
                let mut last_failover = Instant::now();
                loop {
                    if me.is_stopped() {
                        break;
                    }
                    me.idle_timer_turns.fetch_add(1, Ordering::Relaxed);
                    me.on_fast_and_probe_tick();
                    let now = Instant::now();
                    if fec_enabled && now >= next_fec_adapt {
                        me.on_fec_adapt_tick();
                        next_fec_adapt = now + jittered_duration(Duration::from_secs(2));
                    }
                    if now.saturating_duration_since(last_failover) >= Duration::from_millis(500) {
                        me.on_failover_tick();
                        last_failover = now;
                    }

                    if let Some(wait) = me.next_active_sleep(Instant::now()) {
                        let wait = wait.max(Duration::from_millis(1));
                        tokio::select! {
                            biased;
                            _ = stop.notified() => break,
                            _ = tokio::time::sleep(wait) => {}
                            _ = me.idle_wake.notified() => {}
                        }
                    } else {
                        // Dekker check-after-store to eliminate any check-then-sleep lost wakeup.
                        me.timers_disarmed.store(true, Ordering::SeqCst);
                        if me.next_active_sleep(Instant::now()).is_some() {
                            me.timers_disarmed.store(false, Ordering::SeqCst);
                            continue;
                        }
                        tokio::select! {
                            biased;
                            _ = stop.notified() => break,
                            _ = me.idle_wake.notified() => {
                                me.timers_disarmed.store(false, Ordering::SeqCst);
                            }
                        }
                    }
                }
                me.timers_disarmed.store(false, Ordering::SeqCst);
            });
        }

        // ±30% jittered coarse idle-since-last-TX keepalive tick (UDP only; TCP/TLS uses streamPulse).
        // Under CapBack (QUIC browser-lifecycle): 27s keepalive while streams are open; when idle
        // with zero open streams, let UDP flows retire cleanly at 29s instead of sending keepalives!
        if ka_s > 0.0 {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            let base_period = Duration::from_secs_f64(ka_s.max(1.0));
            self.rt.spawn(async move {
                let mut cur_period = jittered_duration(base_period);
                loop {
                    let (rem, cap_back) = {
                        let st = me.state.lock();
                        let back = matches!(&st.transport, ActiveTransport::Udp(w) if w.cap_back_active());
                        let eff_period = if back { CAP_BACK_FLOW_SAYS } else { cur_period };
                        let anchor = st.last_tx.unwrap_or(st.started_at);
                        let elapsed = Instant::now().saturating_duration_since(anchor);
                        (eff_period.saturating_sub(elapsed), back)
                    };
                    if !rem.is_zero() {
                        tokio::select! {
                            biased;
                            _ = stop.notified() => break,
                            _ = tokio::time::sleep(rem) => {}
                        }
                    }
                    if me.is_stopped() {
                        break;
                    }
                    let action = {
                        let mut st = me.state.lock();
                        if !st.running {
                            break;
                        }
                        let anchor = st.last_tx.unwrap_or(st.started_at);
                        let now = Instant::now();
                        let back = matches!(&st.transport, ActiveTransport::Udp(w) if w.cap_back_active());
                        let eff_period = if back { CAP_BACK_FLOW_SAYS } else { cur_period };
                        let open_streams = st
                            .stream_conn
                            .as_ref()
                            .filter(|sc| !sc.is_closed())
                            .map_or(0, |sc| sc.open_stream_count());
                        if now.saturating_duration_since(anchor) >= eff_period {
                            if back && open_streams == 0 {
                                // Browser idle lifecycle: do NOT keepalive an empty QUIC flow!
                                // Let it retire at 29s while keeping session alive up to 24h.
                                if now.saturating_duration_since(anchor) >= CAP_BACK_FLOW_OVER {
                                    if let ActiveTransport::Udp(ref w) = st.transport {
                                        w.retire_idle_flows();
                                    }
                                }
                                None
                            } else {
                                Self::note_tx_locked(&mut st, now);
                                Some((st.link.clone(), st.transport.clone()))
                            }
                        } else {
                            None
                        }
                    };
                    if let Some((Some(l), ActiveTransport::Udp(w))) = action {
                        w.send(&l.keepalive());
                        me.arm_active_timers();
                        cur_period = if cap_back {
                            CAP_BACK_FLOW_SAYS
                        } else {
                            jittered_duration(base_period)
                        };
                    } else if cap_back {
                        tokio::select! {
                            biased;
                            _ = stop.notified() => break,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        }
                    } else {
                        cur_period = jittered_duration(base_period);
                    }
                }
            });
        }
    }

    fn on_fast_and_probe_tick(self: &Arc<Self>) {
        let (link, tr, cfg, announced_id, tick) = {
            let mut st = self.state.lock();
            st.ack_tick_count = st.ack_tick_count.wrapping_add(1);
            (
                st.link.clone(),
                st.transport.clone(),
                st.config.clone(),
                st.announced_harq_link_id,
                st.ack_tick_count,
            )
        };
        let (Some(link), Some(cfg), ActiveTransport::Udp(wire)) = (link, cfg, tr) else {
            return;
        };

        if cfg.fec_enabled {
            for w in link.flush() {
                wire.send(&w);
            }
            if cfg.fec_harq && announced_id != link.id() {
                if let Some(pkt) = link.encode_fec_keep(cfg.fec_min, false) {
                    wire.send(&pkt);
                }
                self.state.lock().announced_harq_link_id = link.id();
            }
            for w in link.nack_scan() {
                wire.send(&w);
            }
        }

        let flushed = {
            let mut rb = self.reorder.lock();
            rb.as_mut()
                .map(|b| b.release(Instant::now()))
                .unwrap_or_default()
        };
        if !flushed.is_empty() {
            self.deliver_down(flushed);
        }

        for w in link.path_probes() {
            wire.send(&w);
        }
        for w in link.tell() {
            wire.send(&w);
        }
        let vanished = link.take_vanished();
        if vanished > 0 {
            if let Some(pkt) = link.encode_probe_recalibrate(vanished) {
                wire.send(&pkt);
            }
            if let Some(cal) = self.state.lock().calibrator.clone() {
                cal.recalibrate_now();
            }
        }
        if !wire.is_resting() && link.silent() {
            self.on_udp_silent("UDP statistical silence (all paths unanswered)");
            return;
        }
        if link.is_multipath() && tick.is_multiple_of(400) {
            let desc = link
                .paths_snapshot()
                .iter()
                .map(|p| {
                    let star = if p.active { "*" } else { "" };
                    if p.dead {
                        format!("{}{} dead", p.id, star)
                    } else if let Some(loss) = p.loss {
                        format!("{}{} {:.1}% {}ms", p.id, star, loss * 100.0, p.rtt_ms)
                    } else {
                        format!("{}{} measuring", p.id, star)
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ");
            let changed = {
                let mut st = self.state.lock();
                if st.last_paths_desc == desc {
                    false
                } else {
                    st.last_paths_desc = desc.clone();
                    true
                }
            };
            if changed {
                self.logger.log(format!("paths: {desc}"));
            }
        }
    }

    fn on_udp_silent(self: &Arc<Self>, reason: &str) {
        let now = Instant::now();
        let escalate = {
            let mut st = self.state.lock();
            if !st.running || st.reconnecting || !matches!(st.transport, ActiveTransport::Udp(_)) {
                return;
            }
            let Some(cfg) = st.config.clone() else {
                return;
            };
            if now.saturating_duration_since(st.last_hs).as_secs_f64() > 30.0 {
                st.consecutive_dead_udps = 1;
            } else {
                st.consecutive_dead_udps += 1;
            }
            st.all_dead_since = None;
            cfg.transport.eq_ignore_ascii_case("auto") && st.consecutive_dead_udps >= 2
        };
        if escalate {
            self.logger
                .log(format!("{reason} (repeat in auto mode) -> escalating to TCP/TLS"));
            self.trigger_reconnect(reason.to_string(), true, 0);
        } else {
            self.logger
                .log(format!("{reason} -> make-before-break UDP reconnect"));
            self.trigger_reconnect(reason.to_string(), false, 0);
        }
    }

    fn on_fec_adapt_tick(&self) {
        let (link, tr, cfg) = {
            let st = self.state.lock();
            (st.link.clone(), st.transport.clone(), st.config.clone())
        };
        let (Some(link), Some(cfg), ActiveTransport::Udp(wire)) = (link, cfg, tr) else {
            return;
        };

        let now = Instant::now();
        let cur_syms = link.symbols_arrived();
        let (got, of) = link.arrived();
        let rebuilt = link.rebuilt_count();
        let calm_wait = Duration::from_millis(60);

        let (should_report, level) = {
            let mut st = self.state.lock();
            if st.last_fec_link_id != link.id() {
                st.last_fec_link_id = link.id();
                st.last_fec_symbols = 0;
                st.calm_fec = CalmFecState::default();
            }
            if cur_syms == st.last_fec_symbols {
                if st.calm_fec.stirred(got, of, rebuilt, now, calm_wait, cfg.fec_target) {
                    (true, 0)
                } else {
                    (false, st.calm_fec.level)
                }
            } else {
                st.last_fec_symbols = cur_syms;
                let mut lv = st.calm_fec.look(got, of, rebuilt, now, calm_wait, cfg.fec_target);
                if cfg.fec_min > 0 {
                    lv = 0;
                }
                (true, lv)
            }
        };
        if !should_report {
            return;
        }

        let (r, loss, symbols, k) =
            link.adapt_redundancy(cfg.fec_gen, cfg.fec_min, cfg.fec_max, cfg.fec_target);
        let loss_ppm = (loss * 1_000_000.0) as usize;
        let maybe_pkt = if level == CalmFecState::LEVEL_REST {
            link.encode_fec_rest(cfg.fec_min)
        } else if symbols == 0 {
            link.encode_fec_keep(cfg.fec_min, level == CalmFecState::LEVEL_WIDE)
        } else if level == CalmFecState::LEVEL_WIDE {
            link.encode_fec_wide(r, loss_ppm)
        } else {
            link.encode_fec_cfg(r, loss_ppm)
        };
        if let Some(pkt) = maybe_pkt {
            wire.send(&pkt);
        }

        let log_line = {
            let mut st = self.state.lock();
            Self::note_tx_locked(&mut st, now);
            st.fec_adapt_rounds += 1;
            if r == st.fec_last_r && st.fec_adapt_rounds < 10 {
                None
            } else {
                st.fec_last_r = r;
                st.fec_adapt_rounds = 0;
                if st.fec_log_link_id != link.id() {
                    st.fec_log_link_id = link.id();
                    st.fec_log_sources = 0;
                    st.fec_log_repairs = 0;
                }
                let (_, sources, repairs, peer_red, answered) = link.repair_stats();
                let ds = sources.wrapping_sub(st.fec_log_sources);
                let dr = repairs.wrapping_sub(st.fec_log_repairs);
                st.fec_log_sources = sources;
                st.fec_log_repairs = repairs;
                let ovh = if ds > 0 { 100.0 * (dr as f64) / (ds as f64) } else { 0.0 };
                Some(format!(
                    "fec: inbound {:.2}% ({symbols} syms, ~{k}/gen) -> ask {r}/gen | egress overhead {ovh:.1}% (peer asks {peer_red}) | harq: {} nacks, {answered} ans",
                    loss * 100.0,
                    link.nack_count()
                ))
            }
        };
        if let Some(line) = log_line {
            self.logger.log(line);
        }
    }

    fn on_failover_tick(self: &Arc<Self>) {
        let now = Instant::now();
        let action = {
            let mut st = self.state.lock();
            if !st.running || st.reconnecting {
                return;
            }
            let ActiveTransport::Udp(ref wire) = st.transport else {
                return;
            };
            if wire.is_resting() {
                st.all_dead_since = None;
                return;
            }
            let (Some(link), Some(cfg), Some(tx), Some(unanswered_since)) = (
                st.link.clone(),
                st.config.clone(),
                st.last_tx,
                st.tx_unanswered_since,
            ) else {
                return;
            };
            if now.saturating_duration_since(tx).as_secs_f64() >= 5.0 {
                st.all_dead_since = None;
                return;
            }
            let unanswered_for = now.saturating_duration_since(unanswered_since).as_secs_f64();
            let progress_silent = now.saturating_duration_since(st.last_progress_rx).as_secs_f64();
            let mut reason = if unanswered_for > 8.0 && progress_silent > 8.0 {
                Some(format!(
                    "UDP uplink unanswered {unanswered_for:.1}s (progress silent {progress_silent:.1}s)"
                ))
            } else {
                None
            };
            if link.is_multipath() && link.all_paths_dead() {
                let since = *st.all_dead_since.get_or_insert(now);
                if now.saturating_duration_since(since).as_secs_f64() >= 4.0 && reason.is_none() {
                    reason = Some("all UDP tracks dead >= 4s".into());
                }
            } else {
                st.all_dead_since = None;
            }
            let reason = match reason {
                Some(r) => r,
                None => return,
            };
            if now.saturating_duration_since(st.last_hs).as_secs_f64() > 30.0 {
                st.consecutive_dead_udps = 1;
            } else {
                st.consecutive_dead_udps += 1;
            }
            st.all_dead_since = None;
            let escalate = cfg.transport.eq_ignore_ascii_case("auto") && st.consecutive_dead_udps >= 2;
            Some((reason, escalate))
        };

        if let Some((reason, escalate)) = action {
            if escalate {
                self.logger
                    .log(format!("{reason} (repeat in auto mode) -> escalating to TCP/TLS"));
                self.trigger_reconnect(reason, true, 0);
            } else {
                self.logger
                    .log(format!("{reason} -> make-before-break UDP reconnect"));
                self.trigger_reconnect(reason, false, 0);
            }
        }
    }

    fn trigger_reconnect(self: &Arc<Self>, _reason: String, prefer_stream: bool, settle_ms: u64) {
        let snap = {
            let mut st = self.state.lock();
            if !st.running || st.reconnecting {
                return;
            }
            let (Some(cfg), Some(ep), Some(psk)) =
                (st.config.clone(), st.endpoint.clone(), st.psk.clone())
            else {
                return;
            };
            st.reconnecting = true;
            st.pending_path_change = false;
            (
                cfg,
                ep,
                psk,
                st.shaper.clone(),
                st.hop_range,
                st.hop_interval_s,
                st.path_generation,
            )
        };
        let (cfg, ep, psk, shaper, hop_range, hop_interval, initial_gen) = snap;
        let me = Arc::clone(self);

        self.rt.spawn(async move {
            struct Guard(Arc<TsubasaEngine>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    let mut st = self.0.state.lock();
                    st.reconnecting = false;
                    st.pending_path_change = false;
                }
            }
            let _guard = Guard(Arc::clone(&me));

            if settle_ms > 0 {
                tokio::time::sleep(Duration::from_millis(settle_ms)).await;
            }
            let mut cur_gen = initial_gen;
            let mut backoff_ms = 200u64;
            let mode = cfg.transport.to_ascii_lowercase();
            let mut try_stream_first = prefer_stream && mode == "auto";
            let mut udp_fails = 0usize;

            while !me.is_stopped() {
                let latest_gen = {
                    let mut st = me.state.lock();
                    st.pending_path_change = false;
                    st.path_generation
                };
                if latest_gen != cur_gen {
                    cur_gen = latest_gen;
                    backoff_ms = 200;
                    udp_fails = 0;
                    try_stream_first = false;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }

                let attempt_gen = cur_gen;
                let me_c = Arc::clone(&me);
                let cancel_fn: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
                    let st = me_c.state.lock();
                    !st.running || st.path_generation != attempt_gen
                });

                let res = if cfg.look.trim().eq_ignore_ascii_case("tls") {
                    me.establish_stream(&ep, &psk, &cfg).await
                } else {
                    match mode.as_str() {
                        "tcp" => me.establish_stream(&ep, &psk, &cfg).await,
                        "udp" => {
                            me.establish_udp(
                                &ep,
                                &psk,
                                &cfg,
                                shaper.clone(),
                                hop_range,
                                hop_interval,
                                3.5,
                                Some(cancel_fn),
                            )
                            .await
                        }
                        _ => {
                            if try_stream_first {
                                match me.establish_stream(&ep, &psk, &cfg).await {
                                    Ok(()) => Ok(()),
                                    Err(e @ TsubasaEngineError::UnsupportedVersion { .. }) => Err(e),
                                    Err(e) => {
                                        if me.is_stopped() {
                                            return;
                                        }
                                        me.logger.log(format!(
                                            "reconnect: TCP/TLS failed ({e}), retrying UDP"
                                        ));
                                        try_stream_first = false;
                                        me.establish_udp(
                                            &ep,
                                            &psk,
                                            &cfg,
                                            shaper.clone(),
                                            hop_range,
                                            hop_interval,
                                            3.5,
                                            Some(cancel_fn),
                                        )
                                        .await
                                    }
                                }
                            } else {
                                match me
                                    .establish_udp(
                                        &ep,
                                        &psk,
                                        &cfg,
                                        shaper.clone(),
                                        hop_range,
                                        hop_interval,
                                        3.5,
                                        Some(cancel_fn),
                                    )
                                    .await
                                {
                                    Ok(()) => Ok(()),
                                    Err(e @ TsubasaEngineError::UnsupportedVersion { .. }) => Err(e),
                                    Err(e) => {
                                        if me.is_stopped() {
                                            return;
                                        }
                                        if me.state.lock().path_generation != attempt_gen {
                                            continue;
                                        }
                                        udp_fails += 1;
                                        if udp_fails < 2 {
                                            Err(e)
                                        } else {
                                            me.logger.log(format!(
                                                "reconnect: UDP failed twice ({e}), trying TCP/TLS"
                                            ));
                                            me.establish_stream(&ep, &psk, &cfg).await
                                        }
                                    }
                                }
                            }
                        }
                    }
                };

                match res {
                    Ok(()) => {
                        me.install_timers();
                        return;
                    }
                    Err(TsubasaEngineError::UnsupportedVersion { peer_min, peer_max }) => {
                        me.logger.log(format!(
                            "reconnect aborted: Wire v2 version mismatch (server supports v{peer_min}..=v{peer_max})"
                        ));
                        return;
                    }
                    Err(e) => {
                        if me.is_stopped() {
                            return;
                        }
                        if me.state.lock().path_generation != attempt_gen {
                            continue;
                        }
                        me.logger.log(format!("reconnect failed ({e}), retrying in {backoff_ms}ms"));
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(6000);
                    }
                }
            }
        });
    }
}
