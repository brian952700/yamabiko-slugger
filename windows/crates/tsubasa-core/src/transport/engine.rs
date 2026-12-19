use crate::crypto::{CAP_OLD_STREAM, CAP_STREAM, PSK_SIZE};
use crate::link::{
    jittered_duration, HARQConfig, LinkEvent, ReorderBuffer, SizeWindowCalibrator, TsubasaLink,
};
use crate::obfs::{ObfsMode, Obfuscator, OVERHEAD as OBFS_OVERHEAD};
use crate::routing::SplitRules;
use crate::stream::{
    LocalTCPBridge, StreamConfig, StreamConn, StreamError, StreamStats, TsubasaStream,
};
use crate::transport::tcp_tls::TCPTLSStream;
use crate::transport::udp_multipath::UDPMultiPath;
use crate::transport::{
    decode_hex, parse_duration_seconds, parse_port_range, LogsSnapshot, RingLogger, ServerEndpoint,
    TelemetrySnapshot, TsubasaEngineError, TunnelConfig, TunnelStatsSnapshot,
};
use crate::wire::{DropWindow, ProbeSpec, SizingParams, SizingPolicy};
use parking_lot::Mutex;
use rand::Rng;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct StreamShard {
    path: u8,
    conn: Arc<StreamConn>,
}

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
    obfuscator: Option<Arc<Obfuscator>>,
    hop_range: Option<(u16, u16)>,
    hop_interval_s: f64,
    keepalive_s: f64,

    transport: ActiveTransport,
    link: Option<Arc<TsubasaLink>>,
    calibrator: Option<Arc<SizeWindowCalibrator>>,
    stream_shards: HashMap<u8, StreamShard>,
    stream_by_token: HashMap<u32, Arc<StreamConn>>,
    stream_rr: usize,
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
            obfuscator: None,
            hop_range: None,
            hop_interval_s: 120.0,
            keepalive_s: 25.0,
            transport: ActiveTransport::None,
            link: None,
            calibrator: None,
            stream_shards: HashMap::new(),
            stream_by_token: HashMap::new(),
            stream_rr: 0,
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
            timer_stop: None,
        }
    }
}

type DeliverFn = Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>;

/// Pure Rust `tsubasa-stealth` VPN Tunnel Engine (100% wire-compatible with Go/Swift/Kotlin).
pub struct TsubasaEngine {
    self_weak: Weak<Self>,
    rt: tokio::runtime::Handle,
    state: Mutex<CoreState>,
    reorder: Mutex<Option<ReorderBuffer>>,
    deliver: Mutex<Option<DeliverFn>>,
    logger: Arc<RingLogger>,
}

impl TsubasaEngine {
    pub const ENGINE_VERSION: &'static str = "3.0.0-rust";
    const MAX_STREAM_SHARDS: usize = 4;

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

    pub fn new(rt: tokio::runtime::Handle) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            rt,
            state: Mutex::new(CoreState::default()),
            reorder: Mutex::new(None),
            deliver: Mutex::new(None),
            logger: Arc::new(RingLogger::new(RingLogger::DEFAULT_CAPACITY)),
        })
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        self.logger.log(msg);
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
        let hop_interval = parse_duration_seconds(&cfg.port_hop_interval, 120.0);
        let keepalive_s = parse_duration_seconds(&cfg.keepalive, 25.0);
        let obf = if cfg.obfs_enabled {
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
            st.obfuscator = obf.clone();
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
        }

        let mode = cfg.transport.to_ascii_lowercase();
        self.logger.log(format!(
            "--- connecting {} (transport={} obfs={} hop={} paths={} mtu={} engine=rust) ---",
            cfg.server, mode, cfg.obfs_prefix, cfg.port_hop, cfg.paths, cfg.tun_mtu
        ));

        let res = match mode.as_str() {
            "tcp" => self.establish_stream(&endpoint, &psk, &cfg).await,
            "udp" => {
                self.establish_udp(&endpoint, &psk, &cfg, obf, hop_range, hop_interval, 6.0, None)
                    .await
            }
            _ => match self
                .establish_udp(&endpoint, &psk, &cfg, obf, hop_range, hop_interval, 6.0, None)
                .await
            {
                Ok(()) => Ok(()),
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
        let (old_tr, old_cal, old_timer, old_shards, old_br) = {
            let mut st = self.state.lock();
            st.running = false;
            st.reconnecting = false;
            let tr = std::mem::replace(&mut st.transport, ActiveTransport::None);
            let cal = st.calibrator.take();
            let tm = st.timer_stop.take();
            let shards: Vec<Arc<StreamConn>> =
                st.stream_shards.drain().map(|(_, sh)| sh.conn).collect();
            st.stream_by_token.clear();
            st.stream_rr = 0;
            let br = st.tcp_bridge.take();
            st.stream_server.clear();
            st.link = None;
            (tr, cal, tm, shards, br)
        };
        if let Some(br) = old_br {
            br.stop();
        }
        for sc in old_shards {
            sc.close();
        }
        if let Some(cal) = old_cal {
            cal.stop();
        }
        if let Some(tm) = old_timer {
            tm.notify_waiters();
        }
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

    /// Number of lazily instantiated `StreamConn` shards currently alive (`0..=4`).
    pub fn active_stream_shard_count(&self) -> usize {
        self.state
            .lock()
            .stream_shards
            .values()
            .filter(|sh| !sh.conn.is_closed())
            .count()
    }

    /// Opens a reliable `rc.3` Stripe-Stream directly to `addr` (`"host:port"`).
    /// - 0 open streams -> uses/creates shard 0 only (single-flow zero-reordering fast path).
    /// - Concurrent open streams -> round-robins across alive UDP paths `0..min(4, path_count)`.
    pub fn open_stream(&self, addr: &str) -> Result<TsubasaStream, StreamError> {
        let Some(conn) = self.ensure_stream_conn_for_new_flow() else {
            return Err(StreamError::Unavailable);
        };
        conn.open(addr)
    }

    fn aggregate_shard_stats_locked(st: &CoreState) -> Option<StreamStats> {
        let mut iter = st
            .stream_shards
            .values()
            .filter(|sh| !sh.conn.is_closed())
            .map(|sh| sh.conn.stats());
        let first = iter.next()?;
        let mut acc = first;
        let mut srtt_sum = if first.srtt_ms > 0.0 { first.srtt_ms } else { 0.0 };
        let mut srtt_n = usize::from(first.srtt_ms > 0.0);
        let mut loss_sum = if first.loss_rate >= 0.0 { first.loss_rate } else { 0.0 };
        let mut loss_n = usize::from(first.loss_rate >= 0.0);
        let mut count = 1usize;

        for s in iter {
            count += 1;
            if s.srtt_ms > 0.0 {
                srtt_sum += s.srtt_ms;
                srtt_n += 1;
            }
            if s.min_rtt_ms > 0.0 && (acc.min_rtt_ms <= 0.0 || s.min_rtt_ms < acc.min_rtt_ms) {
                acc.min_rtt_ms = s.min_rtt_ms;
            }
            acc.bandwidth_bps += s.bandwidth_bps;
            acc.cwnd = acc.cwnd.saturating_add(s.cwnd);
            acc.inflight = acc.inflight.saturating_add(s.inflight);
            acc.streams = acc.streams.saturating_add(s.streams);
            acc.tail_repairs = acc.tail_repairs.wrapping_add(s.tail_repairs);
            acc.tail_rebuilt = acc.tail_rebuilt.wrapping_add(s.tail_rebuilt);
            acc.repairs = acc.repairs.wrapping_add(s.repairs);
            acc.repaired = acc.repaired.wrapping_add(s.repaired);
            acc.rebuilt = acc.rebuilt.wrapping_add(s.rebuilt);
            acc.stripes = acc.stripes.wrapping_add(s.stripes);
            acc.stripe_packets = acc.stripe_packets.wrapping_add(s.stripe_packets);
            acc.repairs_in = acc.repairs_in.wrapping_add(s.repairs_in);
            acc.repairs_late = acc.repairs_late.wrapping_add(s.repairs_late);
            acc.repairs_over = acc.repairs_over.wrapping_add(s.repairs_over);
            acc.lost = acc.lost.wrapping_add(s.lost);
            acc.ptos = acc.ptos.wrapping_add(s.ptos);
            acc.spurious = acc.spurious.wrapping_add(s.spurious);
            if s.loss_rate >= 0.0 {
                loss_sum += s.loss_rate;
                loss_n += 1;
            }
            acc.packet_loss += s.packet_loss;
            acc.pacing_rate_bps += s.pacing_rate_bps;
            acc.loss_factor = acc.loss_factor.max(s.loss_factor);
            acc.knee_bps += s.knee_bps;
            acc.overdriven = acc.overdriven || s.overdriven;
            acc.filled = acc.filled || s.filled;
            acc.flushes = acc.flushes.wrapping_add(s.flushes);
            acc.sent_bytes = acc.sent_bytes.wrapping_add(s.sent_bytes);
            acc.sent_packets = acc.sent_packets.wrapping_add(s.sent_packets);
            acc.lost_bytes = acc.lost_bytes.wrapping_add(s.lost_bytes);
            acc.delivered_bytes = acc.delivered_bytes.wrapping_add(s.delivered_bytes);
            acc.datagrams_sent = acc.datagrams_sent.wrapping_add(s.datagrams_sent);
            acc.datagrams_dropped = acc.datagrams_dropped.wrapping_add(s.datagrams_dropped);
            acc.datagrams_recv = acc.datagrams_recv.wrapping_add(s.datagrams_recv);
            acc.datagrams_overrun = acc.datagrams_overrun.wrapping_add(s.datagrams_overrun);
        }

        acc.srtt_ms = if srtt_n > 0 {
            srtt_sum / (srtt_n as f64)
        } else {
            0.0
        };
        acc.loss_rate = if loss_n > 0 {
            loss_sum / (loss_n as f64)
        } else {
            -1.0
        };
        acc.packet_loss /= count as f64;
        Some(acc)
    }

    pub fn stream_stats(&self) -> Option<StreamStats> {
        let st = self.state.lock();
        Self::aggregate_shard_stats_locked(&st)
    }

    fn ensure_stream_conn_for_new_flow(&self) -> Option<Arc<StreamConn>> {
        let (conn, old_to_close) = {
            let mut st = self.state.lock();
            if !st.running {
                return None;
            }
            let ActiveTransport::Udp(ref wire) = st.transport else {
                return None;
            };
            let shard_cap = wire.path_count().clamp(1, Self::MAX_STREAM_SHARDS);
            let link = Arc::clone(st.link.as_ref()?);
            if !link.has_capability(CAP_STREAM) {
                return None;
            }
            let server = st.config.as_ref()?.server.clone();

            let mut old_closed = Vec::new();
            if st.stream_server != server {
                old_closed.extend(st.stream_shards.drain().map(|(_, sh)| sh.conn));
                st.stream_by_token.clear();
                st.stream_rr = 0;
                st.stream_server = server;
            } else {
                st.stream_shards.retain(|_, sh| !sh.conn.is_closed());
                st.stream_by_token.retain(|_, sc| !sc.is_closed());
            }

            let active_streams: usize = st
                .stream_shards
                .values()
                .map(|sh| sh.conn.open_stream_count())
                .sum();

            // Lone flow uses shard 0 (if alive); concurrent flows round-robin across alive paths.
            let target_path: u8 = if active_streams == 0 || shard_cap == 1 {
                let mut picked = 0u8;
                for p in 0..(shard_cap as u8) {
                    if link.is_path_usable(p) {
                        picked = p;
                        break;
                    }
                }
                st.stream_rr = (picked as usize + 1) % shard_cap;
                picked
            } else {
                let start_rr = st.stream_rr % shard_cap;
                let mut picked = start_rr as u8;
                for off in 0..shard_cap {
                    let cand = ((start_rr + off) % shard_cap) as u8;
                    if link.is_path_usable(cand) {
                        picked = cand;
                        break;
                    }
                }
                st.stream_rr = (picked as usize + 1) % shard_cap;
                picked
            };

            if let Some(existing) = st.stream_shards.get(&target_path) {
                if !existing.conn.is_closed() {
                    return Some(Arc::clone(&existing.conn));
                }
            }

            let mut token: u32 = rand::thread_rng().gen_range(1..=u32::MAX);
            while token == 0 || st.stream_by_token.contains_key(&token) {
                token = token.wrapping_add(1).max(1);
            }
            let init_rtt = link.min_rtt_s();
            let init_mss = link.max_stream_payload();

            let weak_send = self.self_weak.clone();
            let weak_batch = self.self_weak.clone();
            let weak_mp = self.self_weak.clone();
            let weak_arr = self.self_weak.clone();
            let logger_ref = Arc::clone(&self.logger);

            let mut sc_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8]| {
                    weak_send
                        .upgrade()
                        .is_some_and(|eng| eng.send_stream_packet_on(target_path, token, pkt))
                }),
                Arc::new(move || {
                    weak_mp
                        .upgrade()
                        .map_or(0, |eng| eng.max_stream_packet())
                }),
            );
            sc_cfg.send_batch = Some(Arc::new(move |pkts: &[Vec<u8>]| {
                weak_batch
                    .upgrade()
                    .is_some_and(|eng| eng.send_stream_batch_on(target_path, token, pkts))
            }));
            sc_cfg.arrived = Some(Arc::new(move || {
                weak_arr
                    .upgrade()
                    .map_or((0, 0), |eng| eng.link_arrived())
            }));
            sc_cfg.initial_rtt_s = if init_rtt > 0.0 { init_rtt } else { 0.300 };
            sc_cfg.initial_mss = if init_mss > 0 { init_mss } else { 1200 };
            sc_cfg.tail_repair = true;
            sc_cfg.idle_timeout_s = 110.0;
            sc_cfg.keepalive_s = 20.0;
            sc_cfg.log = Some(Arc::new(move |msg: String| logger_ref.log(msg)));

            let sc = StreamConn::new(sc_cfg, &self.rt);
            st.stream_shards.insert(
                target_path,
                StreamShard {
                    path: target_path,
                    conn: Arc::clone(&sc),
                },
            );
            st.stream_by_token.insert(token, Arc::clone(&sc));
            (sc, old_closed)
        };
        for old in old_to_close {
            old.close();
        }
        Some(conn)
    }

    fn max_stream_packet(&self) -> usize {
        let st = self.state.lock();
        if !st.running || !matches!(st.transport, ActiveTransport::Udp(_)) {
            return 0;
        }
        st.link.as_ref().map_or(0, |l| l.max_stream_payload())
    }

    fn link_arrived(&self) -> (u64, u64) {
        let link = self.state.lock().link.clone();
        link.map_or((0, 0), |l| l.arrived())
    }

    fn send_stream_packet_on(&self, path: u8, token: u32, pkt: &[u8]) -> bool {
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
        let Ok(sealed) = link.encode_stream_on(path, token, pkt) else {
            return false;
        };
        wire.send(&sealed)
    }

    fn send_stream_batch_on(&self, path: u8, token: u32, pkts: &[Vec<u8>]) -> bool {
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
        for pkt in pkts {
            match link.encode_stream_on(path, token, pkt) {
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
            let mut st = self.state.lock();
            st.bytes_up = st.bytes_up.wrapping_add(total_bytes);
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
                Self::aggregate_shard_stats_locked(&st),
            )
        };
        let Some(link) = link.filter(|_| running) else {
            return TelemetrySnapshot {
                running: false,
                active: String::new(),
                transport: String::new(),
                uptime_s: 0,
                version: Self::ENGINE_VERSION.to_string(),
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

    #[allow(clippy::too_many_arguments)]
    async fn establish_udp(
        self: &Arc<Self>,
        endpoint: &ServerEndpoint,
        psk: &[u8],
        cfg: &TunnelConfig,
        obf: Option<Arc<Obfuscator>>,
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

        let (session, wire, rtt_ms) = UDPMultiPath::dial_and_handshake(
            endpoint,
            psk,
            cfg.paths,
            obf.clone(),
            hop_range,
            hop_interval,
            timeout_s,
            eff_cancel,
            &self.rt,
            Arc::clone(&self.logger),
            on_batch,
        )
        .await?;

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
        if cfg.fec_enabled {
            link.enable_fec(cfg.fec_gen, cfg.fec_min);
            if cfg.fec_harq {
                link.enable_harq(HARQConfig::default());
            }
        }
        if obf.is_some() {
            link.enable_obfs(OBFS_OVERHEAD);
        }
        if wire.path_count() > 1 {
            link.open_paths(wire.path_count());
        }
        link.enable_acks();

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

        let (old_tr, old_cal, streams_to_ping, streams_to_close) = {
            let mut st = self.state.lock();
            let now = Instant::now();
            let old_t = std::mem::replace(&mut st.transport, ActiveTransport::Udp(Arc::clone(&wire)));
            let prev_c = st.calibrator.replace(Arc::clone(&calibrator));
            st.link = Some(Arc::clone(&link));
            st.last_hs = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.tx_unanswered_since = None;
            st.all_dead_since = None;
            st.announced_harq_link_id = 0;
            st.last_fec_link_id = link.id();
            st.last_fec_symbols = 0;
            st.calm_fec = CalmFecState::default();

            if has_streams && st.tcp_bridge.is_none() {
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

            let mut to_ping = Vec::new();
            let mut to_close = Vec::new();
            if has_streams && st.stream_server == cfg.server {
                st.stream_shards.retain(|_, sh| !sh.conn.is_closed());
                st.stream_by_token.retain(|_, sc| !sc.is_closed());
                for sh in st.stream_shards.values() {
                    let _ = sh.path;
                    to_ping.push(Arc::clone(&sh.conn));
                }
            } else {
                to_close.extend(st.stream_shards.drain().map(|(_, sh)| sh.conn));
                st.stream_by_token.clear();
                st.stream_rr = 0;
                st.stream_server.clear();
            }
            (old_t, prev_c, to_ping, to_close)
        };
        if let Some(c) = old_cal {
            c.stop();
        }
        for sc in streams_to_close {
            sc.close();
        }
        *self.reorder.lock() = rb;
        self.retire_old_transport(old_tr);

        self.logger.log(format!(
            "UDP connected session={} rtt={}ms paths={} obfs={} maxWire={} streams={}",
            link.id(),
            rtt_ms,
            wire.path_count(),
            cfg.obfs_prefix,
            saved_max_wire,
            if has_streams { "on" } else { "off" }
        ));
        if !has_streams {
            if link.peer_announced(CAP_OLD_STREAM) {
                self.logger.log(
                    "peer only announced legacy rc.2 streams (CAP_OLD_STREAM); falling back to direct IP-over-UDP packet mode",
                );
            } else {
                self.logger.log(
                    "peer did not announce rc.3 CAP_STREAM; falling back to direct IP-over-UDP packet mode",
                );
            }
        }

        // Push SHAPECFG immediately on RTT #1 to cap server egress MTU cleanly.
        wire.send(&link.encode_shape_cfg(saved_win, saved_max_wire));

        if cfg.fec_enabled && cfg.fec_harq {
            wire.send(&link.encode_fec_keep(cfg.fec_min, false));
            self.state.lock().announced_harq_link_id = link.id();
        }

        // Rebind all surviving StreamConn shard tokens to the new UDP session immediately!
        for sc in streams_to_ping {
            sc.ping();
        }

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
                        w.send(&l.encode_shape_cfg(win, max_w));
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
        let (session, stream) = TCPTLSStream::dial_and_handshake(
            endpoint,
            psk,
            &cfg.tcp_sni,
            cfg.tcp_insecure,
            &self.rt,
            Arc::new(move |msg| me_rx.handle_inbound_batch(vec![msg], true)),
            Arc::new(move |reason| {
                me_disc.logger.log(format!("TCP/TLS disconnected ({reason})"));
                me_disc.trigger_reconnect(reason, false, 0);
            }),
        )
        .await?;

        let link = Arc::new(
            TsubasaLink::new(
                session,
                DropWindow::default(),
                SizingParams::MAX_UDP_PAYLOAD,
                SizingPolicy::Auto,
            )
            .map_err(|e| TsubasaEngineError::InvalidConfig(e.to_string()))?,
        );

        let (old_tr, old_cal, old_shards, old_br) = {
            let mut st = self.state.lock();
            let now = Instant::now();
            let old_t = std::mem::replace(&mut st.transport, ActiveTransport::Stream(Arc::clone(&stream)));
            let prev_c = st.calibrator.take();
            let prev_shards: Vec<Arc<StreamConn>> =
                st.stream_shards.drain().map(|(_, sh)| sh.conn).collect();
            st.stream_by_token.clear();
            st.stream_rr = 0;
            let prev_br = st.tcp_bridge.take();
            st.stream_server.clear();
            st.link = Some(Arc::clone(&link));
            st.last_hs = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.tx_unanswered_since = None;
            st.all_dead_since = None;
            st.consecutive_dead_udps = 0;
            (old_t, prev_c, prev_shards, prev_br)
        };
        if let Some(br) = old_br {
            br.stop();
        }
        for sc in old_shards {
            sc.close();
        }
        if let Some(c) = old_cal {
            c.stop();
        }
        *self.reorder.lock() = None;
        self.retire_old_transport(old_tr);

        let link_weak = Arc::downgrade(&link);
        let me_disc2 = Arc::clone(self);
        stream.start_pulse(
            &self.rt,
            Arc::new(move || link_weak.upgrade().map(|l| l.keepalive()).unwrap_or_default()),
            Arc::new(move |reason| {
                me_disc2.logger.log(format!("TCP/TLS disconnected ({reason})"));
                me_disc2.trigger_reconnect(reason, false, 0);
            }),
        );

        self.logger.log(format!(
            "TCP/TLS connected session={} sni={}",
            link.id(),
            if cfg.tcp_sni.is_empty() { "none" } else { &cfg.tcp_sni }
        ));
        Ok(())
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
        let (link, transport, running, calibrator, token_map) = {
            let st = self.state.lock();
            (
                st.link.clone(),
                st.transport.clone(),
                st.running,
                st.calibrator.clone(),
                st.stream_by_token.clone(),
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
        let mut saw_stream_ka = false;
        let mut stream_bytes_down = 0u64;
        let mut stream_packets_by_tok: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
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
                    LinkEvent::Stream { token, data } => {
                        saw_progress = true;
                        saw_data = true;
                        if token_map.contains_key(&token) {
                            stream_bytes_down = stream_bytes_down.wrapping_add(data.len() as u64);
                            stream_packets_by_tok.entry(token).or_default().push(data);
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
                    LinkEvent::Ack { .. } => {
                        saw_progress = true;
                    }
                    LinkEvent::Keepalive => {
                        if is_stream {
                            saw_stream_ka = true;
                        }
                    }
                    LinkEvent::Probe { gen, size } => {
                        saw_progress = true;
                        if let Some(ref cal) = calibrator {
                            cal.on_probe(gen, size);
                        }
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
        for (tok, pkts) in stream_packets_by_tok {
            if let Some(sc) = token_map.get(&tok) {
                sc.receive_batch(pkts);
            }
        }
        if is_stream {
            if let ActiveTransport::Stream(ref s) = transport {
                s.note_authenticated(saw_stream_ka);
            }
        }
        if !ordered.is_empty() {
            let mut rb_guard = self.reorder.lock();
            if let Some(rb) = rb_guard.as_mut() {
                for (seq, payload) in ordered {
                    to_deliver.extend(rb.push(seq, payload, now));
                }
                to_deliver.extend(rb.flush(now));
            } else {
                for (_, payload) in ordered {
                    to_deliver.push(payload);
                }
            }
        }
        if !to_deliver.is_empty() {
            self.deliver_down(to_deliver);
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

        // 25ms fast tick: FEC flush + HARQ NACK scan + Reorder flush + path probes + ACKs (250ms)
        {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            self.rt.spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_millis(25));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = iv.tick() => {
                            if me.is_stopped() { break; }
                            me.on_fast_and_probe_tick();
                        }
                        _ = stop.notified() => break,
                    }
                }
            });
        }

        // ±30% jittered FEC adaptation tick (`rc.3` `fecbeat_test.go`: silent when idle)
        if cfg.fec_enabled {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            self.rt.spawn(async move {
                loop {
                    let wait = jittered_duration(Duration::from_secs(2));
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {
                            if me.is_stopped() { break; }
                            me.on_fec_adapt_tick();
                        }
                        _ = stop.notified() => break,
                    }
                }
            });
        }

        // ±30% jittered idle-since-last-TX keepalive tick
        if ka_s > 0.0 {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            let base_period = Duration::from_secs_f64(ka_s.max(1.0));
            self.rt.spawn(async move {
                let mut cur_period = jittered_duration(base_period);
                loop {
                    let rem = {
                        let st = me.state.lock();
                        let anchor = st.last_tx.unwrap_or(st.started_at);
                        let elapsed = Instant::now().saturating_duration_since(anchor);
                        cur_period.saturating_sub(elapsed)
                    };
                    if !rem.is_zero() {
                        tokio::select! {
                            _ = tokio::time::sleep(rem) => {}
                            _ = stop.notified() => break,
                        }
                    }
                    if me.is_stopped() {
                        break;
                    }
                    let send_ka = {
                        let mut st = me.state.lock();
                        if !st.running {
                            break;
                        }
                        let anchor = st.last_tx.unwrap_or(st.started_at);
                        let now = Instant::now();
                        if now.saturating_duration_since(anchor) >= cur_period {
                            Self::note_tx_locked(&mut st, now);
                            Some((st.link.clone(), st.transport.clone()))
                        } else {
                            None
                        }
                    };
                    if let Some((Some(l), ActiveTransport::Udp(w))) = send_ka {
                        w.send(&l.keepalive());
                        cur_period = jittered_duration(base_period);
                    }
                }
            });
        }

        // 1s failover watchdog
        {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            self.rt.spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_secs(1));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                iv.tick().await;
                loop {
                    tokio::select! {
                        _ = iv.tick() => {
                            if me.is_stopped() { break; }
                            me.on_failover_tick();
                        }
                        _ = stop.notified() => break,
                    }
                }
            });
        }
    }

    fn on_fast_and_probe_tick(&self) {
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
                wire.send(&link.encode_fec_keep(cfg.fec_min, false));
                self.state.lock().announced_harq_link_id = link.id();
            }
            for w in link.nack_scan() {
                wire.send(&w);
            }
        }

        let flushed = {
            let mut rb = self.reorder.lock();
            rb.as_mut()
                .map(|b| b.flush(Instant::now()))
                .unwrap_or_default()
        };
        if !flushed.is_empty() {
            self.deliver_down(flushed);
        }

        for w in link.path_probes() {
            wire.send(&w);
        }
        if tick.is_multiple_of(10) && link.has_received() {
            for w in link.encode_acks() {
                wire.send(&w);
            }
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
        let pkt = if level == CalmFecState::LEVEL_REST {
            link.encode_fec_rest(cfg.fec_min)
        } else if symbols == 0 {
            link.encode_fec_keep(cfg.fec_min, level == CalmFecState::LEVEL_WIDE)
        } else if level == CalmFecState::LEVEL_WIDE {
            link.encode_fec_wide(r, loss_ppm)
        } else {
            link.encode_fec_cfg(r, loss_ppm)
        };
        wire.send(&pkt);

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
            if !matches!(st.transport, ActiveTransport::Udp(_)) {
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
                st.obfuscator.clone(),
                st.hop_range,
                st.hop_interval_s,
                st.path_generation,
            )
        };
        let (cfg, ep, psk, obf, hop_range, hop_interval, initial_gen) = snap;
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

                let res = match mode.as_str() {
                    "tcp" => me.establish_stream(&ep, &psk, &cfg).await,
                    "udp" => {
                        me.establish_udp(&ep, &psk, &cfg, obf.clone(), hop_range, hop_interval, 3.5, Some(cancel_fn))
                            .await
                    }
                    _ => {
                        if try_stream_first {
                            match me.establish_stream(&ep, &psk, &cfg).await {
                                Ok(()) => Ok(()),
                                Err(e) => {
                                    if me.is_stopped() {
                                        return;
                                    }
                                    me.logger.log(format!("reconnect: TCP/TLS failed ({e}), retrying UDP"));
                                    try_stream_first = false;
                                    me.establish_udp(&ep, &psk, &cfg, obf.clone(), hop_range, hop_interval, 3.5, Some(cancel_fn))
                                        .await
                                }
                            }
                        } else {
                            match me
                                .establish_udp(&ep, &psk, &cfg, obf.clone(), hop_range, hop_interval, 3.5, Some(cancel_fn))
                                .await
                            {
                                Ok(()) => Ok(()),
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
                                        me.logger.log(format!("reconnect: UDP failed twice ({e}), trying TCP/TLS"));
                                        me.establish_stream(&ep, &psk, &cfg).await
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
