// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::crypto::{
    packet_path, PathJoin, TsubasaCryptoError, TsubasaInitiator, TsubasaSession, CAP_310, CAP_312,
    CAP_BACK, CAP_DATAGRAM, CAP_HOPS, CAP_PQ, CAP_STREAM,
};
use crate::link::{pq_wait, LinkEvent, TsubasaLink, PQ_TIMEOUT};
use crate::mimic::{
    MimicClientHandshake, MimicDataShaper, MimicError, WireShaper, DATA_OVERHEAD_CLIENT,
    DEFAULT_SHAPE, EARLY_OVERHEAD,
};
use crate::transport::{RingLogger, ServerEndpoint, TsubasaEngineError};
use parking_lot::Mutex;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

/// `CapBack` QUIC browser-lifecycle timing constants (`relay/rest.go`).
pub const CAP_BACK_FLOW_SAYS: Duration = Duration::from_secs(27);
pub const CAP_BACK_FLOW_OVER: Duration = Duration::from_secs(29);
pub const CAP_BACK_KEPT_FOR: Duration = Duration::from_secs(24 * 3600);
pub const LOOK_DEFAULT_HOP_S: f64 = 15.0 * 60.0;

#[inline]
fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| (d.as_nanos() as u64).max(1))
}

struct PendingBackHello {
    hs: MimicClientHandshake,
    data_shaper: MimicDataShaper,
    held: Vec<Vec<u8>>,
    tries: usize,
}

struct Slot {
    sock: Mutex<Option<Arc<UdpSocket>>>,
    remote_ip: IpAddr,
    port: u16,
    shaper: Mutex<Option<Arc<dyn WireShaper>>>,
    last_activity_ns: AtomicU64,
    waiting: AtomicBool,
    pending: Mutex<Option<PendingBackHello>>,
    closed: Arc<AtomicBool>,
    stop: Mutex<Arc<tokio::sync::Notify>>,
}

impl Slot {
    fn new(
        sock: Arc<UdpSocket>,
        remote_ip: IpAddr,
        port: u16,
        shaper: Option<Arc<dyn WireShaper>>,
    ) -> Self {
        Self {
            sock: Mutex::new(Some(sock)),
            remote_ip,
            port,
            shaper: Mutex::new(shaper),
            last_activity_ns: AtomicU64::new(unix_now_ns()),
            waiting: AtomicBool::new(false),
            pending: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
            stop: Mutex::new(Arc::new(tokio::sync::Notify::new())),
        }
    }

    #[inline]
    fn touch_now(&self) {
        self.last_activity_ns.store(unix_now_ns(), Ordering::Release);
    }

    fn left(&self) -> Duration {
        let last = self.last_activity_ns.load(Ordering::Acquire);
        if last == 0 {
            return Duration::ZERO;
        }
        let now = unix_now_ns();
        if now < last {
            return Duration::ZERO;
        }
        let silent = Duration::from_nanos(now - last);
        CAP_BACK_FLOW_OVER.saturating_sub(silent)
    }

    #[inline]
    fn is_over(&self) -> bool {
        self.left().is_zero() || self.sock.lock().is_none()
    }

    fn current_sock(&self) -> Option<Arc<UdpSocket>> {
        self.sock.lock().clone()
    }

    fn current_shaper(&self) -> Option<Arc<dyn WireShaper>> {
        self.shaper.lock().clone()
    }

    fn retire_socket(&self) {
        self.last_activity_ns.store(0, Ordering::Release);
        self.waiting.store(false, Ordering::Release);
        *self.pending.lock() = None;
        *self.sock.lock() = None;
        self.stop.lock().notify_waiters();
    }
}

struct MultiPathState {
    slots: Vec<Arc<Slot>>,
    draining: Vec<Arc<Slot>>,
    closed: bool,
}

/// Socket & endpoint metadata from path-0 handshake, passed to `start_multipath`
/// after the session is moved into `TsubasaLink` and upgraded.
pub struct Path0Socket {
    pub sock: Arc<UdpSocket>,
    pub first_port: u16,
    pub base_ip: IpAddr,
    pub base_port: u16,
    pub hs_rtt: Duration,
}

/// Multi-path async UDP wire with zero-drop make-before-break background port hopping,
/// polymorphic `WireShaper` (`Obfuscator` / `ShortObfuscator` / `MimicDataShaper` / `.short()`),
/// `also=` extra remote addresses, `CapBack` 29s idle flow retirement + 0-RTT `0xd0` early-data
/// resume, synchronous path-0 `CapPQ` upgrade, and `-look quic` Chrome 158 1-RTT hybrid handshakes.
pub struct UDPMultiPath {
    base_ip: IpAddr,
    base_port: u16,
    hop_range: Option<(u16, u16)>,
    shaper: Option<Arc<dyn WireShaper>>,
    look_quic: bool,
    look_name: String,
    cap_312: bool,
    cap_back: bool,
    psk: Vec<u8>,
    session_id: u32,
    hs_rtt: Duration,
    rt: tokio::runtime::Handle,
    on_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    on_session_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    state: Arc<Mutex<MultiPathState>>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl UDPMultiPath {
    const LOOK_RESEND: Duration = Duration::from_millis(300);

    pub async fn resolve_endpoint(ep: &ServerEndpoint) -> Result<SocketAddr, TsubasaEngineError> {
        let mut addrs = tokio::net::lookup_host((ep.host.as_str(), ep.port))
            .await
            .map_err(|e| TsubasaEngineError::DnsFailed(format!("{}:{}: {e}", ep.host, ep.port)))?;
        let mut fallback = None;
        for a in &mut addrs {
            if a.is_ipv4() {
                return Ok(a);
            }
            if fallback.is_none() {
                fallback = Some(a);
            }
        }
        fallback.ok_or_else(|| {
            TsubasaEngineError::DnsFailed(format!("{}:{} 无解析结果", ep.host, ep.port))
        })
    }

    async fn bind_connected(remote: SocketAddr) -> Result<Arc<UdpSocket>, TsubasaEngineError> {
        let bind_addr = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| TsubasaEngineError::SocketFailed(format!("UDP bind: {e}")))?;
        sock.connect(remote)
            .await
            .map_err(|e| TsubasaEngineError::SocketFailed(format!("UDP connect: {e}")))?;
        Ok(Arc::new(sock))
    }

    /// Resolves `endpoint`, opens path-0 UDP socket, and completes either the `-look quic`
    /// Chrome 158 1-RTT hybrid handshake or the standard X25519+PSK handshake.
    #[allow(clippy::too_many_arguments)]
    pub async fn dial_path0(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        enable_pq: bool,
        allow_cap312: bool,
        allow_cap_back: bool,
        look_quic: bool,
        look_name: &str,
        timeout_s: f64,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Path0Socket), TsubasaEngineError> {
        let resolved = Self::resolve_endpoint(endpoint).await?;
        let base_ip = resolved.ip();
        let base_port = resolved.port();

        let first_port = Self::pick_initial_port(base_port, hop_range);
        let first_sock = Self::bind_connected(SocketAddr::new(base_ip, first_port)).await?;
        let within = Duration::from_secs_f64(timeout_s.max(1.0));

        let (session, hs_rtt) = if look_quic {
            Self::perform_look_quic_handshake(
                &first_sock,
                psk,
                look_name,
                None,
                allow_cap312,
                allow_cap_back,
                within,
                &cancel_check,
            )
            .await?
        } else {
            Self::perform_plain_handshake(
                &first_sock,
                psk,
                shaper.as_deref(),
                enable_pq,
                allow_cap312,
                within,
                &cancel_check,
            )
            .await?
        };

        Ok((
            session,
            Path0Socket {
                sock: first_sock,
                first_port,
                base_ip,
                base_port,
                hs_rtt,
            },
        ))
    }

    async fn perform_plain_handshake(
        sock: &UdpSocket,
        psk: &[u8],
        shaper: Option<&dyn WireShaper>,
        enable_pq: bool,
        allow_cap312: bool,
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Duration), TsubasaEngineError> {
        let caps = (if enable_pq { CAP_PQ } else { 0 })
            | CAP_STREAM
            | CAP_DATAGRAM
            | CAP_HOPS
            | CAP_310
            | (if allow_cap312 { CAP_312 } else { 0 });
        let deadline = Instant::now() + within;
        let mut buf = vec![0u8; 4096];
        let mut attempts: Vec<(TsubasaInitiator, Instant)> = Vec::new();
        let mut completed: Option<(TsubasaSession, Duration)> = None;

        while Instant::now() < deadline {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            let initiator = TsubasaInitiator::new(psk, caps)
                .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
            let hello = initiator
                .make_hello()
                .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
            let wire = match shaper {
                Some(s) => s.wrap(&hello),
                None => hello,
            };
            let attempt_start = Instant::now();
            attempts.push((initiator, attempt_start));
            let _ = sock.send(&wire).await;

            let attempt_end = (attempt_start + Duration::from_millis(500)).min(deadline);
            while Instant::now() < attempt_end {
                let wait = attempt_end.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    break;
                }
                match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        let inner = match shaper {
                            Some(s) => match s.unwrap(&buf[..n]) {
                                Ok(u) => u,
                                Err(_) => continue,
                            },
                            None => buf[..n].to_vec(),
                        };
                        let recv_now = Instant::now();
                        for (init, sent_at) in attempts.iter().rev() {
                            match init.finish(&inner) {
                                Ok(sess) => {
                                    completed = Some((
                                        sess,
                                        recv_now.saturating_duration_since(*sent_at),
                                    ));
                                    break;
                                }
                                Err(TsubasaCryptoError::UnsupportedVersion {
                                    peer_min,
                                    peer_max,
                                }) => {
                                    return Err(TsubasaEngineError::UnsupportedVersion {
                                        peer_min,
                                        peer_max,
                                    });
                                }
                                Err(_) => {}
                            }
                        }
                        if completed.is_some() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if completed.is_some() {
                break;
            }
        }

        completed.ok_or(TsubasaEngineError::HandshakeTimeout)
    }

    /// Chrome 158 QUIC Initial 1-RTT hybrid handshake with `300/600/1200/2400ms` resend backoff
    /// and cosmetic `SecondFlight` (`relay/look.go:lookHandshake`).
    #[allow(clippy::too_many_arguments)]
    async fn perform_look_quic_handshake(
        sock: &UdpSocket,
        psk: &[u8],
        look_name: &str,
        path: Option<PathJoin>,
        allow_cap312: bool,
        allow_cap_back: bool,
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Duration), TsubasaEngineError> {
        let name = look_name.trim();
        if name.is_empty() {
            return Err(TsubasaEngineError::InvalidConfig(
                "QUIC 拟态模式需要配置伪装域名 (sni / look_name)".into(),
            ));
        }
        let caps = CAP_PQ
            | CAP_STREAM
            | CAP_DATAGRAM
            | CAP_HOPS
            | CAP_310
            | (if allow_cap312 { CAP_312 } else { 0 })
            | (if allow_cap_back { CAP_BACK } else { 0 });
        let (mut hs, flight) = match path {
            Some(pj) => MimicClientHandshake::start_path(psk, name, caps, DEFAULT_SHAPE, pj),
            None => MimicClientHandshake::start(psk, name, caps, DEFAULT_SHAPE),
        }
        .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;

        let start = Instant::now();
        let mut last_send = start;
        let end = start + within;
        for d in &flight {
            let _ = sock.send(d).await;
        }

        let mut wait = Self::LOOK_RESEND;
        let mut next = start + wait;
        let mut buf = vec![0u8; 4096];

        loop {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            let now = Instant::now();
            if now >= end {
                return Err(TsubasaEngineError::HandshakeTimeout);
            }
            let until = next.min(end);
            let rem = until.saturating_duration_since(now);
            match tokio::time::timeout(rem, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => match hs.receive(&buf[..n]) {
                    Ok(Some(sess)) => {
                        let took = last_send.elapsed();
                        if let Ok(second) = hs.second_flight() {
                            for d in &second {
                                let _ = sock.send(d).await;
                            }
                        }
                        return Ok((sess, took));
                    }
                    Ok(None) => {}
                    Err(MimicError::Crypto(TsubasaCryptoError::UnsupportedVersion {
                        peer_min,
                        peer_max,
                    })) => {
                        return Err(TsubasaEngineError::UnsupportedVersion {
                            peer_min,
                            peer_max,
                        });
                    }
                    Err(e) => {
                        return Err(TsubasaEngineError::HandshakeFailed(e.to_string()));
                    }
                },
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    return Err(TsubasaEngineError::SocketFailed(format!("UDP recv: {e}")));
                }
                Err(_) => {
                    if Instant::now() >= end {
                        return Err(TsubasaEngineError::HandshakeTimeout);
                    }
                    let resend_flight = hs
                        .resend()
                        .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
                    last_send = Instant::now();
                    for d in &resend_flight {
                        let _ = sock.send(d).await;
                    }
                    wait = (wait * 2).min(Duration::from_secs(4));
                    next = last_send + wait;
                }
            }
        }
    }

    /// Runs the synchronous path-0 two-step `CapPQ` ML-KEM-768 upgrade BEFORE extra paths open
    /// and BEFORE async reader loops spawn (`relay/pq.go:upgradeLink`).
    pub async fn upgrade_link_udp(
        sock: &UdpSocket,
        link: &TsubasaLink,
        shaper: Option<&dyn WireShaper>,
        hs_rtt: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(), TsubasaEngineError> {
        let first = link
            .pq_initiate()
            .map_err(TsubasaEngineError::HandshakeFailed)?;
        if !link.pq_pending() {
            return Ok(());
        }
        let send_all = |wires: Vec<Vec<u8>>| async move {
            for w in wires {
                let pkt = match shaper {
                    Some(s) => s.wrap(&w),
                    None => w,
                };
                let _ = sock.send(&pkt).await;
            }
        };
        send_all(first).await;

        let wait = pq_wait(hs_rtt);
        let end = Instant::now() + PQ_TIMEOUT;
        let mut next = Instant::now() + wait;
        let mut buf = vec![0u8; 4096];

        while link.pq_pending() {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            if let Some(err) = link.pq_err() {
                return Err(TsubasaEngineError::HandshakeFailed(format!(
                    "post-quantum exchange: {err}"
                )));
            }
            let now = Instant::now();
            if now >= end {
                return Err(TsubasaEngineError::HandshakeFailed(
                    "post-quantum exchange: no answer in time".into(),
                ));
            }
            if now >= next {
                send_all(link.pq_tick()).await;
                next = now + wait;
            }
            let until = next.min(end);
            let rem = until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    let inner = match shaper {
                        Some(s) => match s.unwrap(&buf[..n]) {
                            Ok(u) => u,
                            Err(_) => continue,
                        },
                        None => buf[..n].to_vec(),
                    };
                    if let Ok(evs) = link.decode(&inner) {
                        for ev in evs {
                            if let LinkEvent::Reply { datagrams } = ev {
                                send_all(datagrams).await;
                            }
                        }
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    return Err(TsubasaEngineError::SocketFailed(format!(
                        "post-quantum recv: {e}"
                    )));
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// Opens extra paths `1..N-1` (distributing across `also_addrs` when configured and running
    /// parallel `PathJoin` handshakes when `look_quic`), spawns async readers for all paths, and
    /// starts the background port-hopping loop.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_multipath(
        hs: Path0Socket,
        session_id: u32,
        paths: usize,
        also_addrs: Vec<SocketAddr>,
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        hop_interval_s: f64,
        look_quic: bool,
        look_name: String,
        cap_312: bool,
        cap_back: bool,
        psk: Vec<u8>,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
        rt: &tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_datagram_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
        on_session_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let min_paths = if also_addrs.is_empty() {
            paths
        } else {
            paths.max(1 + also_addrs.len())
        };
        let n_paths = min_paths.clamp(1, 8);
        let mut slots = Vec::with_capacity(n_paths);
        slots.push(Arc::new(Slot::new(
            hs.sock,
            hs.base_ip,
            hs.first_port,
            shaper.clone(),
        )));

        let mut extra_socks: Vec<(usize, Arc<UdpSocket>, IpAddr, u16)> = Vec::new();
        for idx in 1..n_paths {
            let (remote_ip, p) = if !also_addrs.is_empty() {
                let extra = also_addrs[(idx - 1) % also_addrs.len()];
                (extra.ip(), extra.port())
            } else {
                (hs.base_ip, Self::pick_port(hs.base_port, hop_range, None))
            };
            if let Ok(sock) = Self::bind_connected(SocketAddr::new(remote_ip, p)).await {
                extra_socks.push((idx, sock, remote_ip, p));
            }
        }

        if look_quic && !extra_socks.is_empty() {
            let pj_timeout = (hs.hs_rtt * 2 + Duration::from_millis(300))
                .clamp(Duration::from_millis(300), Duration::from_millis(2500));
            let mut handles = Vec::with_capacity(extra_socks.len());
            for (idx, sock, remote_ip, port) in extra_socks {
                let psk_c = psk.clone();
                let name_c = look_name.clone();
                let cancel_c = Arc::clone(&cancel_check);
                handles.push(rt.spawn(async move {
                    let _ = Self::perform_look_quic_handshake(
                        &sock,
                        &psk_c,
                        &name_c,
                        Some(PathJoin {
                            sid: session_id,
                            path: idx as u8,
                            back: false,
                        }),
                        cap_312,
                        cap_back,
                        pj_timeout,
                        &cancel_c,
                    )
                    .await;
                    (sock, remote_ip, port)
                }));
            }
            for h in handles {
                if let Ok((sock, remote_ip, port)) = h.await {
                    slots.push(Arc::new(Slot::new(sock, remote_ip, port, shaper.clone())));
                }
            }
        } else {
            for (_, sock, remote_ip, port) in extra_socks {
                slots.push(Arc::new(Slot::new(sock, remote_ip, port, shaper.clone())));
            }
        }

        let state = Arc::new(Mutex::new(MultiPathState {
            slots: slots.clone(),
            draining: Vec::new(),
            closed: false,
        }));
        let stop_notify = Arc::new(tokio::sync::Notify::new());

        let mp = Arc::new(Self {
            base_ip: hs.base_ip,
            base_port: hs.base_port,
            hop_range,
            shaper,
            look_quic,
            look_name,
            cap_312,
            cap_back,
            psk,
            session_id,
            hs_rtt: hs.hs_rtt,
            rt: rt.clone(),
            on_batch: Arc::clone(&on_datagram_batch),
            on_session_gone: on_session_gone.clone(),
            state,
            stop_notify,
        });

        for slot in &slots {
            Self::spawn_reader(
                rt,
                Arc::clone(slot),
                Arc::clone(&on_datagram_batch),
                on_session_gone.clone(),
            );
        }

        if hop_range.is_some() && hop_interval_s >= 5.0 {
            let mp_bg = Arc::clone(&mp);
            let on_rx = Arc::clone(&on_datagram_batch);
            let rt_handle = rt.clone();
            rt.spawn(async move {
                mp_bg.hop_loop(hop_interval_s, rt_handle, logger, on_rx).await;
            });
        }

        mp
    }

    pub fn path_count(&self) -> usize {
        self.state.lock().slots.len()
    }

    #[inline]
    pub fn cap_back_active(&self) -> bool {
        self.cap_back
    }

    /// Reports whether every slot has retired/timed out under `CapBack` (no live browser flow).
    pub fn is_resting(&self) -> bool {
        if !self.cap_back {
            return false;
        }
        let st = self.state.lock();
        !st.slots.is_empty() && st.slots.iter().all(|s| s.is_over())
    }

    /// Reports whether outbound packets will go behind a returning `CapBack` hello (less MTU room).
    pub fn is_behind_hello(&self) -> bool {
        if !self.cap_back {
            return false;
        }
        let st = self.state.lock();
        if st.slots.is_empty() {
            return false;
        }
        let mut over = 0usize;
        for s in &st.slots {
            if s.waiting.load(Ordering::Acquire) {
                return true;
            }
            if s.is_over() {
                over += 1;
            }
        }
        over == st.slots.len()
    }

    /// Closes any UDP flow idle for >= `CAP_BACK_FLOW_OVER` (29s) while preserving the session
    /// for 0-RTT resume (`CapBack`, up to 24h). Returns `true` if at least one flow retired.
    pub fn retire_idle_flows(&self) -> bool {
        if !self.cap_back {
            return false;
        }
        let slots: Vec<Arc<Slot>> = self.state.lock().slots.clone();
        let mut retired = false;
        for s in slots {
            if s.left().is_zero() && s.sock.lock().is_some() {
                s.retire_socket();
                retired = true;
            }
        }
        retired
    }

    fn bind_connected_std(remote: SocketAddr) -> Option<std::net::UdpSocket> {
        let bind_addr = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
        sock.connect(remote).ok()?;
        sock.set_nonblocking(true).ok()?;
        Some(sock)
    }

    /// Opens a fresh returning QUIC flow with fake PSK/early_data hello and per-flow CID (`CapBack`).
    fn come_back(&self, slot: &Arc<Slot>, path: u8) -> bool {
        if !self.cap_back || !self.look_quic || slot.closed.load(Ordering::Acquire) {
            return false;
        }
        let remote = SocketAddr::new(slot.remote_ip, slot.port);
        let Some(std_sock) = Self::bind_connected_std(remote) else {
            return false;
        };
        let new_sock = {
            let _guard = self.rt.enter();
            match UdpSocket::from_std(std_sock) {
                Ok(s) => Arc::new(s),
                Err(_) => return false,
            }
        };
        let caps = CAP_PQ
            | CAP_STREAM
            | CAP_DATAGRAM
            | CAP_HOPS
            | CAP_310
            | (if self.cap_312 { CAP_312 } else { 0 })
            | CAP_BACK;
        let Ok((hs, flight)) = MimicClientHandshake::start_back(
            &self.psk,
            &self.look_name,
            caps,
            DEFAULT_SHAPE,
            self.session_id,
            path,
        ) else {
            return false;
        };
        let mut ds = hs.shaper();
        if self.cap_312 {
            ds = ds.short();
        }
        for d in &flight {
            let _ = new_sock.try_send(d);
        }
        {
            let mut stop_g = slot.stop.lock();
            stop_g.notify_waiters();
            *stop_g = Arc::new(tokio::sync::Notify::new());
        }
        *slot.sock.lock() = Some(Arc::clone(&new_sock));
        *slot.shaper.lock() = Some(Arc::new(ds.clone()));
        *slot.pending.lock() = Some(PendingBackHello {
            hs,
            data_shaper: ds,
            held: Vec::new(),
            tries: 0,
        });
        slot.waiting.store(true, Ordering::Release);
        slot.touch_now();

        Self::spawn_reader(
            &self.rt,
            Arc::clone(slot),
            Arc::clone(&self.on_batch),
            self.on_session_gone.clone(),
        );
        Self::spawn_back_resend(&self.rt, Arc::clone(slot), Arc::clone(&new_sock));
        true
    }

    fn spawn_back_resend(
        rt: &tokio::runtime::Handle,
        slot: Arc<Slot>,
        expected_sock: Arc<UdpSocket>,
    ) {
        rt.spawn(async move {
            let mut wait = Self::LOOK_RESEND;
            for _ in 0..4 {
                tokio::time::sleep(wait).await;
                if slot.closed.load(Ordering::Acquire) || !slot.waiting.load(Ordering::Acquire) {
                    return;
                }
                let still_same = slot
                    .current_sock()
                    .is_some_and(|cur| Arc::ptr_eq(&cur, &expected_sock));
                if !still_same {
                    return;
                }
                let action = {
                    let mut pg = slot.pending.lock();
                    let Some(ref mut p) = *pg else {
                        return;
                    };
                    p.tries += 1;
                    if p.tries > 3 {
                        let held = std::mem::take(&mut p.held);
                        *pg = None;
                        slot.waiting.store(false, Ordering::Release);
                        (None, Some(held))
                    } else {
                        (p.hs.resend().ok(), None)
                    }
                };
                if let Some(flight) = action.0 {
                    for d in &flight {
                        let _ = expected_sock.try_send(d);
                    }
                }
                if let Some(held) = action.1 {
                    let shaper = slot.current_shaper();
                    for pkt in held {
                        let wire = match &shaper {
                            Some(s) => s.wrap(&pkt),
                            None => pkt,
                        };
                        let _ = expected_sock.try_send(&wire);
                    }
                    return;
                }
                wait = (wait * 2).min(Duration::from_secs(4));
            }
        });
    }

    pub fn send(&self, sealed: &[u8]) -> bool {
        let (slot, idx) = {
            let st = self.state.lock();
            if st.closed || st.slots.is_empty() {
                return false;
            }
            let path = if sealed.len() >= 8 {
                packet_path(sealed) as usize
            } else {
                0
            };
            let idx = if path < st.slots.len() { path } else { 0 };
            (Arc::clone(&st.slots[idx]), idx)
        };

        if slot.closed.load(Ordering::Relaxed) {
            return false;
        }
        if self.cap_back && slot.is_over() && !self.come_back(&slot, idx as u8) {
            return false;
        }
        let Some(sock) = slot.current_sock() else {
            return false;
        };

        if slot.waiting.load(Ordering::Acquire) {
            let early_wire = {
                let mut pg = slot.pending.lock();
                if let Some(ref mut p) = *pg {
                    if sealed.len() + DATA_OVERHEAD_CLIENT + EARLY_OVERHEAD
                        <= DEFAULT_SHAPE.datagram
                    {
                        Some(p.hs.early(&p.data_shaper, sealed))
                    } else {
                        if p.held.len() < 64 {
                            p.held.push(sealed.to_vec());
                        }
                        return true;
                    }
                } else {
                    None
                }
            };
            if let Some(wire) = early_wire {
                slot.touch_now();
                return match sock.try_send(&wire) {
                    Ok(_) => true,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
                    Err(_) => false,
                };
            }
        }

        slot.touch_now();
        let shaper = slot.current_shaper();
        let wire = match &shaper {
            Some(s) => s.wrap(sealed),
            None => sealed.to_vec(),
        };
        match sock.try_send(&wire) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
            Err(_) => false,
        }
    }

    pub fn close(&self) {
        let mut st = self.state.lock();
        if st.closed {
            return;
        }
        st.closed = true;
        for s in st.slots.drain(..) {
            s.closed.store(true, Ordering::Release);
            s.retire_socket();
        }
        for s in st.draining.drain(..) {
            s.closed.store(true, Ordering::Release);
            s.retire_socket();
        }
        self.stop_notify.notify_waiters();
    }

    fn handle_back_hello_reply(
        slot: &Arc<Slot>,
        sock: &Arc<UdpSocket>,
        raw: &[u8],
        on_gone: &Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        let (second, held, gone) = {
            let mut pg = slot.pending.lock();
            let Some(ref mut p) = *pg else {
                return;
            };
            let res = p.hs.receive(raw);
            match res {
                Ok(None) => return,
                Ok(Some(_)) => {
                    let second = p.hs.second_flight().ok();
                    let gone = p.hs.gone();
                    let held = std::mem::take(&mut p.held);
                    *pg = None;
                    slot.waiting.store(false, Ordering::Release);
                    (second, held, gone)
                }
                Err(_) => {
                    let held = std::mem::take(&mut p.held);
                    *pg = None;
                    slot.waiting.store(false, Ordering::Release);
                    (None, held, true)
                }
            }
        };
        if let Some(flight) = second {
            for d in &flight {
                let _ = sock.try_send(d);
            }
        }
        if !held.is_empty() {
            let shaper = slot.current_shaper();
            for pkt in held {
                let wire = match &shaper {
                    Some(s) => s.wrap(&pkt),
                    None => pkt,
                };
                let _ = sock.try_send(&wire);
            }
        }
        if gone {
            if let Some(ref cb) = on_gone {
                cb();
            }
        }
    }

    fn spawn_reader(
        rt: &tokio::runtime::Handle,
        slot: Arc<Slot>,
        on_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
        on_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        let Some(sock) = slot.current_sock() else {
            return;
        };
        let stop = Arc::clone(&slot.stop.lock());
        rt.spawn(async move {
            let mut buf = vec![0u8; 4096];
            while !slot.closed.load(Ordering::Acquire) {
                let n = tokio::select! {
                    biased;
                    _ = stop.notified() => break,
                    res = sock.recv(&mut buf) => match res {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(_) => {
                            if slot.closed.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::select! {
                                _ = stop.notified() => break,
                                _ = tokio::time::sleep(Duration::from_millis(5)) => continue,
                            }
                        }
                    }
                };
                slot.touch_now();
                let mut batch = Vec::with_capacity(16);
                let shaper = slot.current_shaper();
                if (buf[0] & 0x80) != 0 && slot.waiting.load(Ordering::Acquire) {
                    Self::handle_back_hello_reply(&slot, &sock, &buf[..n], &on_gone);
                } else if let Some(pkt) = Self::unwrap_pkt(&buf[..n], shaper.as_deref()) {
                    batch.push(pkt);
                }
                for _ in 0..63 {
                    match sock.try_recv(&mut buf) {
                        Ok(m) if m > 0 => {
                            if (buf[0] & 0x80) != 0 && slot.waiting.load(Ordering::Acquire) {
                                Self::handle_back_hello_reply(&slot, &sock, &buf[..m], &on_gone);
                            } else if let Some(pkt) = Self::unwrap_pkt(&buf[..m], shaper.as_deref())
                            {
                                batch.push(pkt);
                            }
                        }
                        _ => break,
                    }
                }
                if !batch.is_empty() {
                    on_batch(batch);
                }
            }
        });
    }

    fn unwrap_pkt(raw: &[u8], shaper: Option<&dyn WireShaper>) -> Option<Vec<u8>> {
        match shaper {
            Some(s) => s.unwrap(raw).ok(),
            None => Some(raw.to_vec()),
        }
    }

    async fn hop_loop(
        self: Arc<Self>,
        interval_s: f64,
        rt: tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_rx: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    ) {
        let period = Duration::from_secs_f64(interval_s.max(5.0));
        let mut cursor = 0usize;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(period) => {},
                _ = self.stop_notify.notified() => return,
            }
            let (old_slot, count) = {
                let st = self.state.lock();
                if st.closed || st.slots.is_empty() {
                    return;
                }
                let idx = cursor % st.slots.len();
                (Arc::clone(&st.slots[idx]), st.slots.len())
            };
            let idx = cursor % count;
            cursor = cursor.wrapping_add(1);

            let next_port = if old_slot.remote_ip == self.base_ip {
                Self::pick_port(self.base_port, self.hop_range, Some(old_slot.port))
            } else {
                old_slot.port
            };
            let Ok(new_sock) =
                Self::bind_connected(SocketAddr::new(old_slot.remote_ip, next_port)).await
            else {
                continue;
            };

            if self.look_quic {
                let pj_timeout = (self.hs_rtt * 2 + Duration::from_millis(300))
                    .clamp(Duration::from_millis(300), Duration::from_millis(2500));
                let state_c = Arc::clone(&self.state);
                let cancel_fn: Arc<dyn Fn() -> bool + Send + Sync> =
                    Arc::new(move || state_c.lock().closed);
                let _ = Self::perform_look_quic_handshake(
                    &new_sock,
                    &self.psk,
                    &self.look_name,
                    Some(PathJoin {
                        sid: self.session_id,
                        path: idx as u8,
                        back: false,
                    }),
                    self.cap_312,
                    self.cap_back,
                    pj_timeout,
                    &cancel_fn,
                )
                .await;
            }

            let new_slot = Arc::new(Slot::new(
                new_sock,
                old_slot.remote_ip,
                next_port,
                self.shaper.clone(),
            ));
            Self::spawn_reader(
                &rt,
                Arc::clone(&new_slot),
                Arc::clone(&on_rx),
                self.on_session_gone.clone(),
            );

            let swapped_old = {
                let mut st = self.state.lock();
                if st.closed || idx >= st.slots.len() {
                    new_slot.closed.store(true, Ordering::Release);
                    new_slot.retire_socket();
                    return;
                }
                let prev = std::mem::replace(&mut st.slots[idx], new_slot);
                st.draining.push(Arc::clone(&prev));
                prev
            };
            logger.log(format!(
                "port-hop: path #{idx} {} -> {next_port}",
                swapped_old.port
            ));

            let state_ref = Arc::clone(&self.state);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                swapped_old.closed.store(true, Ordering::Release);
                swapped_old.retire_socket();
                state_ref
                    .lock()
                    .draining
                    .retain(|s| !Arc::ptr_eq(s, &swapped_old));
            });
        }
    }

    fn pick_initial_port(base_port: u16, range: Option<(u16, u16)>) -> u16 {
        match range {
            Some((lo, hi)) if hi > lo => rand::thread_rng().gen_range(lo..=hi),
            Some((lo, _)) => lo,
            None => base_port,
        }
    }

    fn pick_port(base_port: u16, range: Option<(u16, u16)>, avoid: Option<u16>) -> u16 {
        let Some((lo, hi)) = range else {
            return base_port;
        };
        if hi <= lo {
            return lo;
        }
        let mut rng = rand::thread_rng();
        for _ in 0..8 {
            let cand = rng.gen_range(lo..=hi);
            if Some(cand) != avoid {
                return cand;
            }
        }
        lo
    }
}
