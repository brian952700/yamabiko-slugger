// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::crypto::{
    TsubasaCryptoError, TsubasaInitiator, TsubasaPacketHeader, TsubasaSession, CAP_DATAGRAM,
    CAP_STREAM,
};
use crate::obfs::Obfuscator;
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

/// Multi-path async UDP wire with zero-drop make-before-break background port hopping,
/// matching `tsubasa/relay/multiwire.go` and Swift `UDPMultiPath.swift`.
pub struct UDPMultiPath {
    base_ip: IpAddr,
    base_port: u16,
    hop_range: Option<(u16, u16)>,
    obfuscator: Option<Arc<Obfuscator>>,
    state: Arc<Mutex<MultiPathState>>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl UDPMultiPath {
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
        fallback.ok_or_else(|| TsubasaEngineError::DnsFailed(format!("{}:{} 无解析结果", ep.host, ep.port)))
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

    #[allow(clippy::too_many_arguments)]
    pub async fn dial_and_handshake(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        paths: usize,
        obfuscator: Option<Arc<Obfuscator>>,
        hop_range: Option<(u16, u16)>,
        hop_interval_s: f64,
        timeout_s: f64,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
        rt: &tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_datagram_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    ) -> Result<(TsubasaSession, Arc<Self>, Duration), TsubasaEngineError> {
        let resolved = Self::resolve_endpoint(endpoint).await?;
        let base_ip = resolved.ip();
        let base_port = resolved.port();

        let first_port = Self::pick_initial_port(base_port, hop_range);
        let first_sock = Self::bind_connected(SocketAddr::new(base_ip, first_port)).await?;

        let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(1.0));
        let mut buf = vec![0u8; 4096];
        let mut attempts: Vec<(TsubasaInitiator, Instant)> = Vec::new();
        let mut completed: Option<(TsubasaSession, Duration)> = None;

        while Instant::now() < deadline {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            let initiator = TsubasaInitiator::new(psk, CAP_STREAM | CAP_DATAGRAM)
                .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
            let hello = initiator
                .make_hello()
                .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
            let wire = match &obfuscator {
                Some(obf) => obf.wrap(&hello),
                None => hello,
            };
            // Measure RTT from THIS attempt's transmit time so retries never inflate RTT by +500ms.
            let attempt_start = Instant::now();
            attempts.push((initiator, attempt_start));
            let _ = first_sock.send(&wire).await;

            let attempt_end =
                (attempt_start + Duration::from_millis(500)).min(deadline);
            while Instant::now() < attempt_end {
                let wait = attempt_end.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    break;
                }
                match tokio::time::timeout(wait, first_sock.recv(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        let inner = match &obfuscator {
                            Some(obf) => match obf.unwrap(&buf[..n]) {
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

        let Some((sess, hs_rtt)) = completed else {
            return Err(TsubasaEngineError::HandshakeTimeout);
        };

        let n_paths = paths.clamp(1, 8);
        let mut slots = Vec::with_capacity(n_paths);
        slots.push(Arc::new(Slot {
            sock: first_sock,
            port: first_port,
            closed: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(tokio::sync::Notify::new()),
        }));
        for _ in 1..n_paths {
            let p = Self::pick_port(base_port, hop_range, None);
            if let Ok(sock) = Self::bind_connected(SocketAddr::new(base_ip, p)).await {
                slots.push(Arc::new(Slot {
                    sock,
                    port: p,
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
                obfuscator.clone(),
                Arc::clone(&on_datagram_batch),
            );
        }

        let mp = Arc::new(Self {
            base_ip,
            base_port,
            hop_range,
            obfuscator: obfuscator.clone(),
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

        Ok((sess, mp, hs_rtt))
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
        let wire = match &self.obfuscator {
            Some(obf) => obf.wrap(sealed),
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
        obfuscator: Option<Arc<Obfuscator>>,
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
                if let Some(pkt) = Self::unwrap_pkt(&buf[..n], obfuscator.as_deref()) {
                    batch.push(pkt);
                }
                // Drain up to 63 more already-queued datagrams without yielding.
                for _ in 0..63 {
                    match slot.sock.try_recv(&mut buf) {
                        Ok(m) if m > 0 => {
                            if let Some(pkt) = Self::unwrap_pkt(&buf[..m], obfuscator.as_deref()) {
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

    fn unwrap_pkt(raw: &[u8], obf: Option<&Obfuscator>) -> Option<Vec<u8>> {
        match obf {
            Some(o) => o.unwrap(raw).ok(),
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
            let Ok(new_sock) = Self::bind_connected(SocketAddr::new(self.base_ip, next_port)).await else {
                continue;
            };
            let new_slot = Arc::new(Slot {
                sock: new_sock,
                port: next_port,
                closed: Arc::new(AtomicBool::new(false)),
                stop: Arc::new(tokio::sync::Notify::new()),
            });
            Self::spawn_reader(&rt, Arc::clone(&new_slot), self.obfuscator.clone(), Arc::clone(&on_rx));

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
            logger.log(format!("port-hop: path #{idx} {} -> {next_port}", swapped_old.port));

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
