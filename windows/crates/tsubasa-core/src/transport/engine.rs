use crate::crypto::PSK_SIZE;
use crate::link::{HARQConfig, LinkEvent, ReorderBuffer, SizeWindowCalibrator, TsubasaLink};
use crate::obfs::{ObfsMode, Obfuscator, OVERHEAD as OBFS_OVERHEAD};
use crate::transport::tcp_tls::TCPTLSStream;
use crate::transport::udp_multipath::UDPMultiPath;
use crate::transport::{
    decode_hex, parse_duration_seconds, parse_port_range, LogsSnapshot, RingLogger, ServerEndpoint,
    TelemetrySnapshot, TsubasaEngineError, TunnelConfig, TunnelStatsSnapshot,
};
use crate::wire::{DropWindow, ProbeSpec, SizingParams, SizingPolicy};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    have_calib: bool,
    calib_win: DropWindow,
    calib_max_wire: usize,
    started_at: Instant,
    last_rx: Instant,
    last_progress_rx: Instant,
    last_tx: Option<Instant>,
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
            keepalive_s: 15.0,
            transport: ActiveTransport::None,
            link: None,
            calibrator: None,
            have_calib: false,
            calib_win: DropWindow::default(),
            calib_max_wire: 1360,
            started_at: now,
            last_rx: now,
            last_progress_rx: now,
            last_tx: None,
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
            last_paths_desc: String::new(),
            timer_stop: None,
        }
    }
}

type DeliverFn = Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>;

/// Pure Rust `tsubasa-stealth` VPN Tunnel Engine (100% wire-compatible with Go/Swift/Kotlin).
pub struct TsubasaEngine {
    rt: tokio::runtime::Handle,
    state: Mutex<CoreState>,
    reorder: Mutex<Option<ReorderBuffer>>,
    deliver: Mutex<Option<DeliverFn>>,
    logger: Arc<RingLogger>,
}

impl TsubasaEngine {
    pub const ENGINE_VERSION: &'static str = "2.1.1-rust";

    pub fn new(rt: tokio::runtime::Handle) -> Arc<Self> {
        Arc::new(Self {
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
        let keepalive_s = parse_duration_seconds(&cfg.keepalive, 15.0);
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
            st.last_hs = now;
            st.all_dead_since = None;
            st.consecutive_dead_udps = 0;
            st.have_calib = false;
            st.calib_win = DropWindow::default();
            st.calib_max_wire = cfg.max_wire;
            st.reconnecting = false;
            st.pending_path_change = false;
            st.announced_harq_link_id = 0;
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
        let (old_tr, old_cal, old_timer) = {
            let mut st = self.state.lock();
            st.running = false;
            st.reconnecting = false;
            let tr = std::mem::replace(&mut st.transport, ActiveTransport::None);
            let cal = st.calibrator.take();
            let tm = st.timer_stop.take();
            st.link = None;
            (tr, cal, tm)
        };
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

    pub fn push_packets(&self, packets: &[Vec<u8>]) {
        if packets.is_empty() {
            return;
        }
        let (link, transport) = {
            let mut st = self.state.lock();
            if !st.running {
                return;
            }
            st.last_tx = Some(Instant::now());
            (st.link.clone(), st.transport.clone())
        };
        let Some(link) = link else { return };

        let mut total_bytes = 0u64;
        for pkt in packets {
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
        let (running, active, transport, uptime_s, link, bytes_up, bytes_down) = {
            let st = self.state.lock();
            let up = if st.running {
                st.started_at.elapsed().as_secs()
            } else {
                0
            };
            (
                st.running,
                st.config.as_ref().map(|c| c.name.clone()).unwrap_or_default(),
                st.transport.name().to_string(),
                up,
                st.link.clone(),
                st.bytes_up,
                st.bytes_down,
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
        TelemetrySnapshot {
            running: true,
            active,
            transport,
            uptime_s,
            version: Self::ENGINE_VERSION.to_string(),
            mem_headroom_mb: 0.0,
            stats: TunnelStatsSnapshot {
                rtt_ms: link.last_rtt_s() * 1000.0,
                min_rtt_ms: link.min_rtt_s() * 1000.0,
                btlbw_mbps: link.btl_bw_bps() * 8.0 / 1_000_000.0,
                loss_pct: link.inbound_loss() * 100.0,
                max_wire: link.current_params().max_wire,
                delivered,
                recovered,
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

        let (old_tr, old_cal) = {
            let mut st = self.state.lock();
            let now = Instant::now();
            let old_t = std::mem::replace(&mut st.transport, ActiveTransport::Udp(Arc::clone(&wire)));
            let prev_c = st.calibrator.replace(Arc::clone(&calibrator));
            st.link = Some(Arc::clone(&link));
            st.last_hs = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.all_dead_since = None;
            st.announced_harq_link_id = 0;
            (old_t, prev_c)
        };
        if let Some(c) = old_cal {
            c.stop();
        }
        *self.reorder.lock() = rb;
        self.retire_old_transport(old_tr);

        self.logger.log(format!(
            "UDP connected session={} rtt={}ms paths={} obfs={} maxWire={}",
            link.id(),
            rtt_ms,
            wire.path_count(),
            cfg.obfs_prefix,
            saved_max_wire
        ));

        // Push SHAPECFG immediately on RTT #1 to cap server egress MTU cleanly.
        wire.send(&link.encode_shape_cfg(saved_win, saved_max_wire));

        if cfg.fec_enabled && cfg.fec_harq {
            wire.send(&link.encode_fec_cfg(cfg.fec_min, 0));
            self.state.lock().announced_harq_link_id = link.id();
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

        let (old_tr, old_cal) = {
            let mut st = self.state.lock();
            let now = Instant::now();
            let old_t = std::mem::replace(&mut st.transport, ActiveTransport::Stream(Arc::clone(&stream)));
            let prev_c = st.calibrator.take();
            st.link = Some(Arc::clone(&link));
            st.last_hs = now;
            st.last_rx = now;
            st.last_progress_rx = now;
            st.all_dead_since = None;
            st.consecutive_dead_udps = 0;
            (old_t, prev_c)
        };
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
        let (link, transport, running, calibrator) = {
            let st = self.state.lock();
            (
                st.link.clone(),
                st.transport.clone(),
                st.running,
                st.calibrator.clone(),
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
            if saw_progress {
                st.last_progress_rx = now;
                st.all_dead_since = None;
            }
            if saw_data {
                st.consecutive_dead_udps = 0;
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

        // 2s FEC adaptation tick
        if cfg.fec_enabled {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            self.rt.spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_secs(2));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                iv.tick().await;
                loop {
                    tokio::select! {
                        _ = iv.tick() => {
                            if me.is_stopped() { break; }
                            me.on_fec_adapt_tick();
                        }
                        _ = stop.notified() => break,
                    }
                }
            });
        }

        // Keepalive tick
        if ka_s > 0.0 {
            let me = Arc::clone(self);
            let stop = Arc::clone(&stop_sig);
            let period = Duration::from_secs_f64(ka_s.max(1.0));
            self.rt.spawn(async move {
                let mut iv = tokio::time::interval(period);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                iv.tick().await;
                loop {
                    tokio::select! {
                        _ = iv.tick() => {
                            if me.is_stopped() { break; }
                            let (link, tr) = {
                                let st = me.state.lock();
                                (st.link.clone(), st.transport.clone())
                            };
                            if let (Some(l), ActiveTransport::Udp(w)) = (link, tr) {
                                w.send(&l.keepalive());
                            }
                        }
                        _ = stop.notified() => break,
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
                wire.send(&link.encode_fec_cfg(cfg.fec_min, 0));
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
        let (r, loss, symbols, k) =
            link.adapt_redundancy(cfg.fec_gen, cfg.fec_min, cfg.fec_max, cfg.fec_target);
        wire.send(&link.encode_fec_cfg(r, (loss * 1_000_000.0) as usize));

        let log_line = {
            let mut st = self.state.lock();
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
            let (Some(link), Some(cfg), Some(tx)) = (st.link.clone(), st.config.clone(), st.last_tx) else {
                return;
            };
            if now.saturating_duration_since(tx).as_secs_f64() >= 5.0 {
                st.all_dead_since = None;
                return;
            }
            let progress_silent = now.saturating_duration_since(st.last_progress_rx).as_secs_f64();
            let mut reason = if progress_silent > 8.0 {
                Some(format!("UDP uplink silent {progress_silent:.1}s (ignoring keepalives)"))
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
