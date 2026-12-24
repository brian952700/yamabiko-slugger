// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::crypto::{
    PathJoin, TsubasaCryptoError, TsubasaInitiator, TsubasaPacketHeader, TsubasaSession,
    CAP_DATAGRAM, CAP_PQ, CAP_STREAM,
};
use crate::link::{pq_wait, LinkEvent, TsubasaLink, PQ_TIMEOUT};
use crate::mimic::{MimicClientHandshake, MimicError, WireShaper, DEFAULT_SHAPE};
use crate::transport::{RingLogger, ServerEndpoint, TsubasaEngineError};
use parking_lot::Mutex;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

struct Slot {
    sock: Arc<UdpSocket>,
    port: u16,
    closed: Arc<AtomicBool>,
    stop: Arc<tokio::sync::Notify>,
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
/// polymorphic `WireShaper` (`Obfuscator` 17B / `MimicDataShaper` 9B), synchronous path-0
/// `CapPQ` upgrade, and `-look quic` Chrome 158 1-RTT hybrid handshakes (+ `PathJoin` on
/// extra paths and port-hopped sockets).
pub struct UDPMultiPath {
    base_ip: IpAddr,
    base_port: u16,
    hop_range: Option<(u16, u16)>,
    shaper: Option<Arc<dyn WireShaper>>,
    look_quic: bool,
    look_name: String,
    psk: Vec<u8>,
    session_id: u32,
    hs_rtt: Duration,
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
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Duration), TsubasaEngineError> {
        let caps = (if enable_pq { CAP_PQ } else { 0 }) | CAP_STREAM | CAP_DATAGRAM;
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
    async fn perform_look_quic_handshake(
        sock: &UdpSocket,
        psk: &[u8],
        look_name: &str,
        path: Option<PathJoin>,
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Duration), TsubasaEngineError> {
        let name = look_name.trim();
        if name.is_empty() {
            return Err(TsubasaEngineError::InvalidConfig(
                "QUIC 拟态模式需要配置伪装域名 (sni / look_name)".into(),
            ));
        }
        let caps = CAP_PQ | CAP_STREAM | CAP_DATAGRAM;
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

    /// Opens extra paths `1..N-1` (running parallel `PathJoin` handshakes when `look_quic`),
    /// spawns async readers for all paths, and starts the background port-hopping loop.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_multipath(
        hs: Path0Socket,
        session_id: u32,
        paths: usize,
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        hop_interval_s: f64,
        look_quic: bool,
        look_name: String,
        psk: Vec<u8>,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
        rt: &tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_datagram_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    ) -> Arc<Self> {
        let n_paths = paths.clamp(1, 8);
        let mut slots = Vec::with_capacity(n_paths);
        slots.push(Arc::new(Slot {
            sock: hs.sock,
            port: hs.first_port,
            closed: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(tokio::sync::Notify::new()),
        }));

        let mut extra_socks: Vec<(usize, Arc<UdpSocket>, u16)> = Vec::new();
        for idx in 1..n_paths {
            let p = Self::pick_port(hs.base_port, hop_range, None);
            if let Ok(sock) = Self::bind_connected(SocketAddr::new(hs.base_ip, p)).await {
                extra_socks.push((idx, sock, p));
            }
        }

        if look_quic && !extra_socks.is_empty() {
            let pj_timeout = (hs.hs_rtt * 2 + Duration::from_millis(300))
                .clamp(Duration::from_millis(300), Duration::from_millis(2500));
            let mut handles = Vec::with_capacity(extra_socks.len());
            for (idx, sock, port) in extra_socks {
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
                        }),
                        pj_timeout,
                        &cancel_c,
                    )
                    .await;
                    (sock, port)
                }));
            }
            for h in handles {
                if let Ok((sock, port)) = h.await {
                    slots.push(Arc::new(Slot {
                        sock,
                        port,
                        closed: Arc::new(AtomicBool::new(false)),
                        stop: Arc::new(tokio::sync::Notify::new()),
                    }));
                }
            }
        } else {
            for (_, sock, port) in extra_socks {
                slots.push(Arc::new(Slot {
                    sock,
                    port,
                    closed: Arc::new(AtomicBool::new(false)),
                    stop: Arc::new(tokio::sync::Notify::new()),
                }));
            }
        }

        let state = Arc::new(Mutex::new(MultiPathState {
            slots: slots.clone(),
            draining: Vec::new(),
            closed: false,
        }));
        let stop_notify = Arc::new(tokio::sync::Notify::new());

        for slot in &slots {
            Self::spawn_reader(
                rt,
                Arc::clone(slot),
                shaper.clone(),
                Arc::clone(&on_datagram_batch),
            );
        }

        let mp = Arc::new(Self {
            base_ip: hs.base_ip,
            base_port: hs.base_port,
            hop_range,
            shaper,
            look_quic,
            look_name,
            psk,
            session_id,
            hs_rtt: hs.hs_rtt,
            state,
            stop_notify,
        });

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

    pub fn send(&self, sealed: &[u8]) -> bool {
        let slot = {
            let st = self.state.lock();
            if st.closed || st.slots.is_empty() {
                return false;
            }
            let path = if sealed.len() >= 12 {
                let ctr = u64::from_be_bytes([
                    sealed[4], sealed[5], sealed[6], sealed[7], sealed[8], sealed[9], sealed[10],
                    sealed[11],
                ]);
                TsubasaPacketHeader::parse(ctr).path as usize
            } else {
                0
            };
            let idx = if path < st.slots.len() { path } else { 0 };
            Arc::clone(&st.slots[idx])
        };

        if slot.closed.load(Ordering::Relaxed) {
            return false;
        }
        let wire = match &self.shaper {
            Some(s) => s.wrap(sealed),
            None => sealed.to_vec(),
        };
        match slot.sock.try_send(&wire) {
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
            s.stop.notify_waiters();
        }
        for s in st.draining.drain(..) {
            s.closed.store(true, Ordering::Release);
            s.stop.notify_waiters();
        }
        self.stop_notify.notify_waiters();
    }

    fn spawn_reader(
        rt: &tokio::runtime::Handle,
        slot: Arc<Slot>,
        shaper: Option<Arc<dyn WireShaper>>,
        on_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    ) {
        rt.spawn(async move {
            let mut buf = vec![0u8; 4096];
            while !slot.closed.load(Ordering::Acquire) {
                let n = tokio::select! {
                    biased;
                    _ = slot.stop.notified() => break,
                    res = slot.sock.recv(&mut buf) => match res {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(_) => {
                            if slot.closed.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::select! {
                                _ = slot.stop.notified() => break,
                                _ = tokio::time::sleep(Duration::from_millis(5)) => continue,
                            }
                        }
                    }
                };
                let mut batch = Vec::with_capacity(16);
                if let Some(pkt) = Self::unwrap_pkt(&buf[..n], shaper.as_deref()) {
                    batch.push(pkt);
                }
                for _ in 0..63 {
                    match slot.sock.try_recv(&mut buf) {
                        Ok(m) if m > 0 => {
                            if let Some(pkt) = Self::unwrap_pkt(&buf[..m], shaper.as_deref()) {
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

            let next_port = Self::pick_port(self.base_port, self.hop_range, Some(old_slot.port));
            let Ok(new_sock) = Self::bind_connected(SocketAddr::new(self.base_ip, next_port)).await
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
                    }),
                    pj_timeout,
                    &cancel_fn,
                )
                .await;
            }

            let new_slot = Arc::new(Slot {
                sock: new_sock,
                port: next_port,
                closed: Arc::new(AtomicBool::new(false)),
                stop: Arc::new(tokio::sync::Notify::new()),
            });
            Self::spawn_reader(
                &rt,
                Arc::clone(&new_slot),
                self.shaper.clone(),
                Arc::clone(&on_rx),
            );

            let swapped_old = {
                let mut st = self.state.lock();
                if st.closed || idx >= st.slots.len() {
                    new_slot.closed.store(true, Ordering::Release);
                    new_slot.stop.notify_waiters();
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
                swapped_old.stop.notify_waiters();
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
