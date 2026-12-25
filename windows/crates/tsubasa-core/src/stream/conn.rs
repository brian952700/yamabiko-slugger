// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::fec::{fec_rebuild, BlockRepair, FECBlock};
use crate::stream::bbr::{PathEstimator, PathView, StreamResume, FIRST_WINDOW};
use crate::stream::stripe::{
    covered_cut, covered_spells, AckableFrame, Haste, LossShare, RecvRepair, RecvSet, RecvStore,
    Spells, Stripe, StripeMember, BRIEF_SPAN, BULK, CERTAIN, DATAGRAM_LIFE, LOSS_SPAN, MARK_DELAY,
    MAX_RECV_SETS, MAX_STRIPE_SPAN, MEMBER_ROOM, REPAIR_HEADER, REPORT_MOST, REPORT_REPEAT,
    STRIPE_MAX, STRIPE_MIN, STRIPE_QUIET, SURE,
};
use crate::stream::tally::{
    Arrivals, FarState, HeldStripe, Tally, AGAIN_UNIT, MAX_STRIPES_NAMED, SHORT_ROOM, STRIPES_ALL,
    TALLY_ROOM, WHOLE_ROOM,
};
use crate::stream::wire::{
    read_uvarint, StreamByteQueue, StreamFrameType, StreamWireCodec, StreamWireFrame,
    STREAM_FRAME_OVERHEAD,
};
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Notify;

// MARK: - Public Errors, Config & Stats

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    #[error("stream: connection closed")]
    Closed,
    #[error("stream: reset (code={0})")]
    Reset(u8),
    #[error("stream: read deadline exceeded")]
    Timeout,
    #[error("stream: address exceeds 255 bytes")]
    AddressTooLong,
    #[error("stream: server does not support streams")]
    Unavailable,
    #[error("stream: datagram too large for a packet")]
    DatagramTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StreamStats {
    pub srtt_ms: f64,
    pub min_rtt_ms: f64,
    pub bandwidth_bps: f64,
    pub cwnd: usize,
    pub inflight: usize,
    pub streams: usize,
    pub tail_repairs: u64,
    pub tail_rebuilt: u64,
    pub repairs: u64,
    pub repaired: u64,
    pub rebuilt: u64,
    pub stripes: u64,
    pub stripe_packets: u64,
    pub repairs_in: u64,
    pub repairs_late: u64,
    pub repairs_over: u64,
    pub lost: u64,
    pub ptos: u64,
    pub spurious: u64,
    pub loss_rate: f64,
    pub packet_loss: f64,
    pub pacing_rate_bps: f64,
    pub loss_factor: f64,
    pub knee_bps: f64,
    pub overdriven: bool,
    pub filled: bool,
    pub flushes: u64,
    pub sent_bytes: u64,
    pub sent_packets: u64,
    pub lost_bytes: u64,
    pub delivered_bytes: u64,
    pub datagrams_sent: u64,
    pub datagrams_dropped: u64,
    pub datagrams_recv: u64,
    pub datagrams_overrun: u64,
}

impl Default for StreamStats {
    fn default() -> Self {
        Self {
            srtt_ms: 0.0,
            min_rtt_ms: 0.0,
            bandwidth_bps: 0.0,
            cwnd: 0,
            inflight: 0,
            streams: 0,
            tail_repairs: 0,
            tail_rebuilt: 0,
            repairs: 0,
            repaired: 0,
            rebuilt: 0,
            stripes: 0,
            stripe_packets: 0,
            repairs_in: 0,
            repairs_late: 0,
            repairs_over: 0,
            lost: 0,
            ptos: 0,
            spurious: 0,
            loss_rate: -1.0,
            packet_loss: 0.0,
            pacing_rate_bps: 0.0,
            loss_factor: 1.0,
            knee_bps: 0.0,
            overdriven: false,
            filled: false,
            flushes: 0,
            sent_bytes: 0,
            sent_packets: 0,
            lost_bytes: 0,
            delivered_bytes: 0,
            datagrams_sent: 0,
            datagrams_dropped: 0,
            datagrams_recv: 0,
            datagrams_overrun: 0,
        }
    }
}

pub type SendPacketFn = Arc<dyn Fn(&[u8], bool) -> bool + Send + Sync>;
pub type SendOnPathFn = Arc<dyn Fn(u8, &[u8], bool) -> bool + Send + Sync>;
pub type SendBatchFn = Arc<dyn Fn(&[Vec<u8>], &[bool]) -> bool + Send + Sync>;
pub type MaxPacketFn = Arc<dyn Fn() -> usize + Send + Sync>;
pub type PathProviderFn = Arc<dyn Fn() -> Arc<PathEstimator> + Send + Sync>;
pub type PathsProviderFn = Arc<dyn Fn() -> (Vec<(u8, Arc<PathEstimator>)>, usize) + Send + Sync>;
pub type ReportingFn = Arc<dyn Fn(bool) + Send + Sync>;
pub type CapCheckFn = Arc<dyn Fn() -> bool + Send + Sync>;

pub struct StreamConfig {
    pub client: bool,
    pub send: SendPacketFn,
    pub send_on_path: Option<SendOnPathFn>,
    pub send_batch: Option<SendBatchFn>,
    pub overhead: usize,
    pub path: PathProviderFn,
    pub paths: Option<PathsProviderFn>,
    pub reporting: Option<ReportingFn>,
    pub reads_310: Option<CapCheckFn>,
    pub reads_312: Option<CapCheckFn>,
    pub max_packet: MaxPacketFn,
    pub resume: Option<StreamResume>,
    pub stream_window: u64,
    pub conn_window: u64,
    pub send_buffer: usize,
    pub max_ack_delay_s: f64,
    pub max_streams: usize,
    pub initial_rtt_s: f64,
    pub initial_mss: usize,
    pub tail_repair: bool,
    pub idle_timeout_s: f64,
    pub keepalive_s: f64,
    pub log: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

impl StreamConfig {
    /// Protocol-assumed initial receive windows (`internal/stream/conn.go`: 8 MiB / 32 MiB).
    pub const PROTOCOL_INITIAL_STREAM_WINDOW: u64 = 8 << 20;
    pub const PROTOCOL_INITIAL_CONN_WINDOW: u64 = 32 << 20;
    /// Windows desktop per-stream unsent write buffer default (8 MiB).
    pub const DEFAULT_SEND_BUFFER: usize = 8 << 20;

    pub fn new(send: SendPacketFn, max_packet: MaxPacketFn) -> Self {
        let default_path = Arc::new(PathEstimator::new());
        Self {
            client: true,
            send,
            send_on_path: None,
            send_batch: None,
            overhead: 0,
            path: Arc::new(move || Arc::clone(&default_path)),
            paths: None,
            reporting: None,
            reads_310: None,
            reads_312: None,
            max_packet,
            resume: None,
            stream_window: Self::PROTOCOL_INITIAL_STREAM_WINDOW,
            conn_window: Self::PROTOCOL_INITIAL_CONN_WINDOW,
            send_buffer: Self::DEFAULT_SEND_BUFFER,
            max_ack_delay_s: 0.005,
            max_streams: 4096,
            initial_rtt_s: 0.300,
            initial_mss: 1200,
            tail_repair: true,
            idle_timeout_s: 110.0,
            keepalive_s: 20.0,
            log: None,
        }
    }
}

const WINDOW_STEP: u64 = 8;
const CREDIT_STEP: u64 = 32;
const MAX_DATAGRAMS_OUT: usize = 64;
const MAX_DATAGRAMS_IN: usize = 64;
const DATAGRAM_MAX_AGE: Duration = Duration::from_millis(50);
const DATAGRAM_OVERHEAD: usize = 64;

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream + RFC 9221 Datagrams)

#[derive(Debug)]
pub enum NonBlockingReadResult {
    Data(Vec<u8>),
    WouldBlock,
    Eof,
    Error(StreamError),
}

type ObserverFn = Arc<dyn Fn() + Send + Sync>;

struct OutOfOrderSegment {
    off: u64,
    data: Vec<u8>,
}

struct StreamMutableState {
    addr: String,
    accepted: bool,

    // Sending state (`rc.3` stripe recovery: no stream-level byte retransmission)
    send_q: StreamByteQueue,
    send_next: u64,
    unacked: u64,
    write_closed: bool,
    fin_sent: bool,
    fin_acked: bool,
    fed: bool,
    peer_max: u64,
    peer_told: bool,
    heard_at: u64,
    open_sent: bool,
    open_acked: bool,

    // Receiving state + `readerPace` dynamic windowing (`stream.go:281-330`)
    read_q: StreamByteQueue,
    read_closed: bool,
    consumed: u64,
    recv_next: u64,
    recv_high: u64,
    recv_max: u64,
    said: u64,
    step: u64,
    pace: u64,
    took: u64,
    took_at: Option<Instant>,
    segs: Vec<OutOfOrderSegment>,
    fin_recv: bool,
    recv_fin_off: u64,

    // Terminal state
    reset_sent: bool,
    reset_recv: bool,
    reset_acked: bool,
    want_reset: bool,
    reset_code: u8,
    stream_err: Option<StreamError>,

    // Stream-associated datagrams
    dg_in: VecDeque<Vec<u8>>,

    // Optional non-blocking event observer (for `LocalTCPBridge`)
    observer: Option<ObserverFn>,
}

impl StreamMutableState {
    #[inline]
    fn fin_off(&self) -> u64 {
        self.send_next.wrapping_add(self.send_q.len() as u64)
    }

    #[inline]
    fn send_limit(&self, left: u64) -> u64 {
        let q = self
            .heard_at
            .saturating_add(left.saturating_add(self.send_next.saturating_sub(self.heard_at)) / 4);
        self.peer_max
            .min(self.send_next.saturating_add(left))
            .min(q)
    }

    fn has_sendable(&self, local: bool, left: u64) -> bool {
        if self.reset_sent || self.reset_recv {
            return false;
        }
        if local && !self.open_sent {
            return true;
        }
        let fo = self.fin_off();
        if self.send_next < fo && self.send_next < self.send_limit(left) {
            return true;
        }
        self.write_closed && !self.fin_sent && self.send_next == fo
    }

    #[inline]
    fn consumed_total(&self) -> u64 {
        self.consumed
    }

    /// Takes all bytes that have arrived on a reset stream as read for the
    /// connection's window, and drops out-of-order segments (`stream.go:275`).
    #[inline]
    fn write_off_locked(&mut self) {
        self.consumed = self.consumed.max(self.recv_high);
        self.segs.clear();
    }

    /// How far the reader has kept up: consumed bytes plus bytes arrived ahead of a hole
    /// (provided unread contiguous bytes ahead of the hole are below one credit step).
    #[inline]
    fn kept(&self) -> u64 {
        if self.recv_next.saturating_sub(self.consumed) >= self.step.max(1) {
            self.consumed
        } else {
            self.consumed
                .saturating_add(self.recv_high.saturating_sub(self.recv_next))
        }
    }

    fn window(&self, stream_window: u64, stream_top: u64, max_pkt: usize) -> u64 {
        if self.took_at.is_none() {
            return stream_window;
        }
        let mut w = 4u64.saturating_mul(self.pace);
        w = w.saturating_add(w / (WINDOW_STEP - 1));
        let min_w = (FIRST_WINDOW * max_pkt.max(1200)) as u64;
        w.max(min_w).min(stream_top)
    }

    #[inline]
    fn recv_limit(&self, stream_window: u64, stream_top: u64, max_pkt: usize) -> u64 {
        self.kept()
            .saturating_add(self.window(stream_window, stream_top, max_pkt))
    }

    fn reader_pace(&mut self, now: Instant, rtt: Duration, stream_window: u64) {
        if rtt.is_zero() {
            return;
        }
        let Some(took_at) = self.took_at else {
            self.pace = stream_window
                .saturating_mul(WINDOW_STEP - 1)
                / (4 * WINDOW_STEP);
            self.took = self.kept();
            self.took_at = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(took_at);
        let rtt_ns = rtt.as_nanos().max(1);
        let trips = (elapsed.as_nanos() / rtt_ns) as u64;
        if trips == 0 {
            return;
        }
        let shift = trips.min(63) as u32;
        let decayed = self.pace.checked_shr(shift).unwrap_or(0);
        let took = self.kept().max(self.took);
        let recent = took.saturating_sub(self.took) / trips;
        self.pace = recent.max(decayed);
        self.took = took;
        self.took_at = Some(now);
    }

    fn finished(&self) -> bool {
        if self.reset_recv || (self.reset_sent && self.reset_acked) {
            return true;
        }
        let send_done =
            self.write_closed && self.fin_acked && self.send_q.is_empty() && self.unacked == 0;
        let recv_done = self.fin_recv
            && self.recv_next >= self.recv_fin_off
            && (self.read_closed || self.read_q.is_empty());
        send_done && recv_done
    }

    fn deliver(&mut self, chunk: Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        let n = chunk.len() as u64;
        if self.read_closed {
            self.consumed = self.consumed.wrapping_add(n);
        } else {
            self.read_q.push(chunk);
        }
        self.recv_next = self.recv_next.wrapping_add(n);
    }

    fn keep_segment(&mut self, off: u64, data: Vec<u8>) {
        let idx = self.segs.partition_point(|s| s.off < off);
        if idx < self.segs.len() && self.segs[idx].off == off {
            if self.segs[idx].data.len() < data.len() {
                self.segs[idx].data = data;
            }
            return;
        }
        self.segs.insert(idx, OutOfOrderSegment { off, data });
    }
}

struct OutDatagram {
    stream_id: u64,
    data: Vec<u8>,
    at: Instant,
}

struct SharedState {
    streams: HashMap<u64, TsubasaStream>,
    next_id: u64,
    peer_window: u64,
    closed: bool,
    stats: StreamStats,
    inbound: VecDeque<(u8, Vec<u8>)>,
    accept_q: VecDeque<TsubasaStream>,
    dg_out: VecDeque<OutDatagram>,
    dg_sent: u64,
    dg_dropped: u64,
    ping_pending: bool,
}

struct StreamInner {
    id: u64,
    local: bool,
    conn_wake: Arc<Notify>,
    conn_shared: Arc<Mutex<SharedState>>,
    max_packet: MaxPacketFn,
    send_buffer_limit: usize,
    stream_window: u64,
    stream_top: u64,
    state: Mutex<StreamMutableState>,
    cond: Condvar,
    read_notify: Notify,
    write_notify: Notify,
}

#[derive(Clone)]
pub struct TsubasaStream {
    inner: Arc<StreamInner>,
}

impl TsubasaStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        conn_wake: Arc<Notify>,
        conn_shared: Arc<Mutex<SharedState>>,
        max_packet: MaxPacketFn,
        id: u64,
        addr: String,
        local: bool,
        send_buffer_limit: usize,
        stream_window: u64,
        conn_window: u64,
        peer_window: u64,
    ) -> Self {
        let stream_top = (conn_window / 2).max(stream_window);
        Self {
            inner: Arc::new(StreamInner {
                id,
                local,
                conn_wake,
                conn_shared,
                max_packet,
                send_buffer_limit,
                stream_window,
                stream_top,
                state: Mutex::new(StreamMutableState {
                    addr,
                    accepted: false,
                    send_q: StreamByteQueue::new(),
                    send_next: 0,
                    unacked: 0,
                    write_closed: false,
                    fin_sent: false,
                    fin_acked: false,
                    fed: false,
                    peer_max: peer_window,
                    peer_told: false,
                    heard_at: 0,
                    open_sent: false,
                    open_acked: false,
                    read_q: StreamByteQueue::new(),
                    read_closed: false,
                    consumed: 0,
                    recv_next: 0,
                    recv_high: 0,
                    recv_max: stream_window,
                    said: 0,
                    step: (conn_window / CREDIT_STEP).max(1),
                    pace: stream_window,
                    took: 0,
                    took_at: None,
                    segs: Vec::new(),
                    fin_recv: false,
                    recv_fin_off: 0,
                    reset_sent: false,
                    reset_recv: false,
                    reset_acked: false,
                    want_reset: false,
                    reset_code: 0,
                    stream_err: None,
                    dg_in: VecDeque::new(),
                    observer: None,
                }),
                cond: Condvar::new(),
                read_notify: Notify::new(),
                write_notify: Notify::new(),
            }),
        }
    }

    #[inline]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    #[inline]
    pub fn addr(&self) -> String {
        self.inner.state.lock().addr.clone()
    }

    /// Registers an observer invoked (outside locks) whenever new inbound bytes, EOF,
    /// reset/error, or outbound send-buffer space becomes available.
    pub fn set_event_observer(&self, handler: Option<ObserverFn>) {
        let fire = {
            let mut st = self.inner.state.lock();
            st.observer = handler.clone();
            let should_fire = handler.is_some()
                && (!st.read_q.is_empty()
                    || (st.fin_recv && st.recv_next >= st.recv_fin_off)
                    || st.stream_err.is_some());
            if should_fire {
                handler
            } else {
                None
            }
        };
        if let Some(cb) = fire {
            cb();
        }
    }

    #[inline]
    fn should_signal_window_locked(&self, st: &StreamMutableState) -> bool {
        let mp = (self.inner.max_packet)().max(1200);
        let win = st.window(self.inner.stream_window, self.inner.stream_top, mp);
        st.recv_limit(self.inner.stream_window, self.inner.stream_top, mp)
            >= st.recv_max.saturating_add(win / WINDOW_STEP)
            || st.kept() >= st.said.saturating_add(st.step)
    }

    // MARK: - Async API

    pub async fn write(&self, data: &[u8]) -> Result<(), StreamError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut offset = 0usize;
        let total = data.len();
        while offset < total {
            let notified = self.inner.write_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let mut wake_conn = false;
            let mut need_wait = false;
            {
                let mut st = self.inner.state.lock();
                if let Some(err) = st.stream_err {
                    return Err(err);
                }
                if st.write_closed {
                    return Err(StreamError::Closed);
                }
                let had = st.send_q.len();
                let room = self.inner.send_buffer_limit.saturating_sub(had);
                if room == 0 {
                    need_wait = true;
                } else {
                    let take = room.min(total - offset);
                    st.send_q.push(data[offset..offset + take].to_vec());
                    offset += take;
                    if had == 0 {
                        wake_conn = true;
                    }
                }
            }
            if wake_conn {
                self.inner.conn_wake.notify_one();
            }
            if need_wait {
                notified.await;
            }
        }
        Ok(())
    }

    /// Reads up to `max_bytes` in order. Returns an empty `Vec` on clean EOF.
    pub async fn read(
        &self,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StreamError> {
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            let notified = self.inner.read_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let mut need_signal = false;
            let ready = {
                let mut st = self.inner.state.lock();
                if !st.read_q.is_empty() {
                    let out = st.read_q.read(max_bytes);
                    if !st.reset_recv && !st.reset_sent {
                        st.consumed = st.consumed.wrapping_add(out.len() as u64);
                    }
                    need_signal = self.should_signal_window_locked(&st);
                    Some(Ok(out))
                } else if st.fin_recv && st.recv_next >= st.recv_fin_off {
                    Some(Ok(Vec::new()))
                } else if let Some(err) = st.stream_err {
                    Some(Err(err))
                } else if st.read_closed {
                    Some(Err(StreamError::Closed))
                } else {
                    None
                }
            };
            if need_signal {
                self.inner.conn_wake.notify_one();
            }
            if let Some(res) = ready {
                return res;
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    let st = self.inner.state.lock();
                    if !st.read_q.is_empty()
                        || (st.fin_recv && st.recv_next >= st.recv_fin_off)
                        || st.stream_err.is_some()
                        || st.read_closed
                    {
                        continue;
                    }
                    return Err(StreamError::Timeout);
                }
                let sleep_fut = tokio::time::sleep_until(tokio::time::Instant::from_std(dl));
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = sleep_fut => {}
                }
            } else {
                notified.await;
            }
        }
    }

    // MARK: - Datagram API (`datagram.go`)

    pub fn send_datagram(&self, payload: &[u8]) -> Result<(), StreamError> {
        let max_dg = (self.inner.max_packet)().saturating_sub(DATAGRAM_OVERHEAD);
        if payload.len() > max_dg {
            return Err(StreamError::DatagramTooLarge);
        }
        {
            let st = self.inner.state.lock();
            if let Some(err) = st.stream_err {
                return Err(err);
            }
            if st.reset_sent || st.reset_recv || st.write_closed {
                return Err(StreamError::Closed);
            }
        }
        {
            let mut sh = self.inner.conn_shared.lock();
            if sh.closed {
                return Err(StreamError::Closed);
            }
            if sh.dg_out.len() >= MAX_DATAGRAMS_OUT {
                sh.dg_out.pop_front();
                sh.dg_dropped += 1;
            }
            sh.dg_out.push_back(OutDatagram {
                stream_id: self.inner.id,
                data: payload.to_vec(),
                at: Instant::now(),
            });
        }
        self.inner.conn_wake.notify_one();
        Ok(())
    }

    pub async fn read_datagram(&self, timeout: Option<Duration>) -> Result<Vec<u8>, StreamError> {
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            let notified = self.inner.read_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut st = self.inner.state.lock();
                if let Some(pkt) = st.dg_in.pop_front() {
                    return Ok(pkt);
                }
                if st.fin_recv {
                    return Ok(Vec::new());
                }
                if let Some(err) = st.stream_err {
                    return Err(err);
                }
                if st.read_closed {
                    return Err(StreamError::Closed);
                }
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(StreamError::Timeout);
                }
                let sleep_fut = tokio::time::sleep_until(tokio::time::Instant::from_std(dl));
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = sleep_fut => {}
                }
            } else {
                notified.await;
            }
        }
    }

    // MARK: - Blocking API

    pub fn write_blocking(&self, data: &[u8]) -> Result<(), StreamError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut offset = 0usize;
        let total = data.len();
        let mut st = self.inner.state.lock();
        while offset < total {
            while st.stream_err.is_none()
                && !st.write_closed
                && st.send_q.len() >= self.inner.send_buffer_limit
            {
                self.inner.cond.wait(&mut st);
            }
            if let Some(err) = st.stream_err {
                return Err(err);
            }
            if st.write_closed {
                return Err(StreamError::Closed);
            }
            let had = st.send_q.len();
            let room = self.inner.send_buffer_limit.saturating_sub(had);
            let take = room.min(total - offset);
            if take == 0 {
                continue;
            }
            st.send_q.push(data[offset..offset + take].to_vec());
            offset += take;
            if had == 0 {
                self.inner.conn_wake.notify_one();
            }
        }
        Ok(())
    }

    pub fn read_blocking(
        &self,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StreamError> {
        let deadline = timeout.map(|d| Instant::now() + d);
        let mut st = self.inner.state.lock();
        loop {
            if !st.read_q.is_empty() {
                let out = st.read_q.read(max_bytes);
                if !st.reset_recv && !st.reset_sent {
                    st.consumed = st.consumed.wrapping_add(out.len() as u64);
                }
                let sig = self.should_signal_window_locked(&st);
                drop(st);
                if sig {
                    self.inner.conn_wake.notify_one();
                }
                return Ok(out);
            }
            if st.fin_recv && st.recv_next >= st.recv_fin_off {
                return Ok(Vec::new());
            }
            if let Some(err) = st.stream_err {
                return Err(err);
            }
            if st.read_closed {
                return Err(StreamError::Closed);
            }
            if let Some(dl) = deadline {
                if self.inner.cond.wait_until(&mut st, dl).timed_out()
                    && st.read_q.is_empty()
                    && !(st.fin_recv && st.recv_next >= st.recv_fin_off)
                    && st.stream_err.is_none()
                    && !st.read_closed
                {
                    return Err(StreamError::Timeout);
                }
            } else {
                self.inner.cond.wait(&mut st);
            }
        }
    }

    // MARK: - Non-Blocking API (for `LocalTCPBridge`)

    pub fn available_write_capacity(&self) -> usize {
        let st = self.inner.state.lock();
        if st.stream_err.is_some() || st.write_closed {
            return 0;
        }
        self.inner.send_buffer_limit.saturating_sub(st.send_q.len())
    }

    pub fn buffered_read_bytes(&self) -> usize {
        self.inner.state.lock().read_q.len()
    }

    pub fn write_non_blocking(&self, data: &[u8]) -> isize {
        if data.is_empty() {
            return 0;
        }
        let mut wake_conn = false;
        let take = {
            let mut st = self.inner.state.lock();
            if st.stream_err.is_some() || st.write_closed {
                return -1;
            }
            let had = st.send_q.len();
            let room = self.inner.send_buffer_limit.saturating_sub(had);
            let take = room.min(data.len());
            if take > 0 {
                st.send_q.push(data[..take].to_vec());
                if had == 0 {
                    wake_conn = true;
                }
            }
            take
        };
        if wake_conn {
            self.inner.conn_wake.notify_one();
        }
        take as isize
    }

    pub fn read_non_blocking(&self, max_bytes: usize) -> NonBlockingReadResult {
        let mut need_signal = false;
        let res = {
            let mut st = self.inner.state.lock();
            if !st.read_q.is_empty() {
                let out = st.read_q.read(max_bytes);
                if !st.reset_recv && !st.reset_sent {
                    st.consumed = st.consumed.wrapping_add(out.len() as u64);
                }
                need_signal = self.should_signal_window_locked(&st);
                NonBlockingReadResult::Data(out)
            } else if st.fin_recv && st.recv_next >= st.recv_fin_off {
                NonBlockingReadResult::Eof
            } else if let Some(err) = st.stream_err {
                NonBlockingReadResult::Error(err)
            } else if st.read_closed {
                NonBlockingReadResult::Error(StreamError::Closed)
            } else {
                NonBlockingReadResult::WouldBlock
            }
        };
        if need_signal {
            self.inner.conn_wake.notify_one();
        }
        res
    }

    pub fn close_write(&self) {
        {
            let mut st = self.inner.state.lock();
            st.write_closed = true;
            self.inner.cond.notify_all();
            self.inner.write_notify.notify_waiters();
        }
        self.inner.conn_wake.notify_one();
    }

    pub fn close(&self) {
        {
            let mut st = self.inner.state.lock();
            st.write_closed = true;
            st.read_closed = true;
            if !st.reset_recv && !st.reset_sent {
                let qlen = st.read_q.len() as u64;
                st.consumed = st.consumed.wrapping_add(qlen);
            }
            st.read_q.reset();
            st.dg_in.clear();
            st.observer = None;
            self.inner.cond.notify_all();
            self.inner.read_notify.notify_waiters();
            self.inner.write_notify.notify_waiters();
        }
        self.inner.conn_wake.notify_one();
    }

    pub fn reset(&self, code: u8) {
        let obs = {
            let mut st = self.inner.state.lock();
            if !st.reset_sent && !st.reset_recv {
                st.want_reset = true;
                st.reset_code = code;
            }
            if st.stream_err.is_none() {
                st.stream_err = Some(StreamError::Reset(code));
            }
            self.inner.cond.notify_all();
            self.inner.read_notify.notify_waiters();
            self.inner.write_notify.notify_waiters();
            st.observer.clone()
        };
        self.inner.conn_wake.notify_one();
        if let Some(cb) = obs {
            cb();
        }
    }

    /// Ordered reset (`stream.go:Cut`): stops reading and closes the write side, scheduling a
    /// reset code once outbound bytes are drained (or immediately if none remain).
    pub fn cut(&self, code: u8) {
        let obs = {
            let mut st = self.inner.state.lock();
            st.read_closed = true;
            st.consumed = st.consumed.max(st.recv_next);
            st.read_q = StreamByteQueue::new();
            st.write_closed = true;
            if !st.reset_sent && !st.reset_recv && st.send_q.is_empty() {
                st.want_reset = true;
                st.reset_code = code;
            }
            if st.stream_err.is_none() {
                st.stream_err = Some(StreamError::Reset(code));
            }
            self.inner.cond.notify_all();
            self.inner.read_notify.notify_waiters();
            self.inner.write_notify.notify_waiters();
            st.observer.clone()
        };
        self.inner.conn_wake.notify_one();
        if let Some(cb) = obs {
            cb();
        }
    }

    // MARK: - Internal Helpers (Called by `StreamConnLoop`)

    fn fail(&self, err: StreamError) {
        let obs = {
            let mut st = self.inner.state.lock();
            if st.stream_err.is_none() {
                st.stream_err = Some(err);
            }
            self.inner.cond.notify_all();
            self.inner.read_notify.notify_waiters();
            self.inner.write_notify.notify_waiters();
            st.observer.clone()
        };
        if let Some(cb) = obs {
            cb();
        }
    }

    fn push_datagram(&self, payload: Vec<u8>) -> bool {
        let mut overrun = false;
        let obs = {
            let mut st = self.inner.state.lock();
            if !st.reset_recv && !st.reset_sent && !st.read_closed {
                if st.dg_in.len() >= MAX_DATAGRAMS_IN {
                    st.dg_in.pop_front();
                    overrun = true;
                }
                st.dg_in.push_back(payload);
                self.inner.cond.notify_all();
                self.inner.read_notify.notify_waiters();
                st.observer.clone()
            } else {
                None
            }
        };
        if let Some(cb) = obs {
            cb();
        }
        overrun
    }

    fn ingest_data(
        &self,
        off: u64,
        data: Vec<u8>,
        fin: bool,
        cfg_stream_win: u64,
    ) -> (u64, Option<u8>, Option<ObserverFn>) {
        let end = off.wrapping_add(data.len() as u64);
        let mut st = self.inner.state.lock();
        if st.reset_recv || st.reset_sent {
            // The peer counted what it sent of a reset stream against the
            // connection's window: taken as read, it is given back (`conn.go:890`).
            let mut delta_high = 0u64;
            if end > st.recv_high {
                delta_high = end - st.recv_high;
                st.recv_high = end;
            }
            st.write_off_locked();
            return (delta_high, None, None);
        }
        let slack =
            StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW.max(cfg_stream_win) - cfg_stream_win;
        if end > st.recv_max.saturating_add(slack) {
            return (0, Some(2), None);
        }
        // PR #26: always advance recv_high and credit conn_recvd BEFORE checking read_closed reset,
        // so bytes arriving after a half-close still release connection flow-control window.
        let mut delta_high = 0u64;
        if end > st.recv_high {
            delta_high = end - st.recv_high;
            st.recv_high = end;
        }
        if st.read_closed && end > st.recv_next && !data.is_empty() {
            return (delta_high, Some(4), None);
        }
        if fin {
            st.fin_recv = true;
            st.recv_fin_off = end;
        }
        let mut delivered = false;
        if end > st.recv_next && !data.is_empty() {
            if off > st.recv_next {
                st.keep_segment(off, data);
            } else {
                let skip = (st.recv_next - off) as usize;
                let slice = if skip == 0 {
                    data
                } else {
                    data[skip..].to_vec()
                };
                st.deliver(slice);
                delivered = true;
                while let Some(first_off) = st.segs.first().map(|s| s.off) {
                    if first_off > st.recv_next {
                        break;
                    }
                    let seg = st.segs.remove(0);
                    let seg_end = seg.off.wrapping_add(seg.data.len() as u64);
                    if seg_end > st.recv_next {
                        let s_skip = (st.recv_next - seg.off) as usize;
                        let tail = if s_skip == 0 {
                            seg.data
                        } else {
                            seg.data[s_skip..].to_vec()
                        };
                        st.deliver(tail);
                    }
                }
            }
        }
        let notify = if delivered || fin {
            st.observer.clone()
        } else {
            None
        };
        self.inner.cond.notify_all();
        self.inner.read_notify.notify_waiters();
        (delta_high, None, notify)
    }
}

// MARK: - StreamConn (`rc.3` Stripe-Streams + BBR + 1ms Pacing Quantum + 0 Hz Idle)

#[derive(Clone, Copy)]
struct GoneStream {
    at: Instant,
    high: u64,
}

#[derive(Clone, Copy)]
struct CtrlFrame {
    frame_type: StreamFrameType,
    id: u64,
    max: u64,
    off: u64,
    code: u8,
}

#[derive(Clone, Copy)]
struct SentFrame {
    frame_type: StreamFrameType,
    id: u64,
    off: u64,
    len: u64,
    fin: bool,
    max: u64,
    code: u8,
}

impl SentFrame {
    fn new(frame_type: StreamFrameType) -> Self {
        Self {
            frame_type,
            id: 0,
            off: 0,
            len: 0,
            fin: false,
            max: 0,
            code: 0,
        }
    }
}

struct SentPacket {
    pn: u64,
    size: usize,
    mark: u64,
    on_path: u8,
}

/// Multi-path stream lane scoreboard row (`internal/stream/lane.go`).
struct Lane {
    id: u8,
    here: bool,
    path: Arc<PathEstimator>,
    pv: PathView,
    fated: u64,
    lost_seen: u64,
    next_send: Instant,
    outs: [(u64, i64); Self::OUTS_KEPT],
    out_n: usize,
    seen: bool,
    alike: bool,
    helps: bool,
}

impl Lane {
    const OUTS_KEPT: usize = 128;
    const OUTS_FEW: usize = 4;
    const TRY_TRIP: Duration = Duration::from_millis(20);
    const TRY_SHARE: f64 = 0.25;
    const YIELDS_MOST: f64 = 1.0 / 16.0;

    fn new(id: u8, path: Arc<PathEstimator>, now: Instant) -> Self {
        let pv = path.view();
        Self {
            id,
            here: true,
            fated: pv.fated,
            lost_seen: pv.lost,
            path,
            pv,
            next_send: now,
            outs: [(0u64, 0i64); Self::OUTS_KEPT],
            out_n: 0,
            seen: false,
            alike: false,
            helps: false,
        }
    }

    fn beside(&self, main: &Lane) -> (bool, bool) {
        if self.id == main.id || !self.here || !main.here {
            return (false, false);
        }
        let mut n = 0.0f64;
        let mut x = 0.0f64;
        let mut y = 0.0f64;
        let mut xx = 0.0f64;
        let mut yy = 0.0f64;
        let mut xy = 0.0f64;
        if main.out_n < 2 || self.out_n == 0 {
            return (false, false);
        }
        let mut j = (main.out_n - 2) as isize;
        let min_j = main.out_n.saturating_sub(Self::OUTS_KEPT) as isize;
        let min_i = self.out_n.saturating_sub(Self::OUTS_KEPT);
        for i in (min_i..self.out_n).rev() {
            let o = self.outs[i % Self::OUTS_KEPT];
            while j >= min_j && main.outs[(j as usize) % Self::OUTS_KEPT].0 > o.0 {
                j -= 1;
            }
            if j < min_j {
                break;
            }
            let from = main.outs[(j as usize) % Self::OUTS_KEPT];
            let to = main.outs[((j + 1) as usize) % Self::OUTS_KEPT];
            if to.0 < o.0 || to.0 == from.0 {
                continue;
            }
            let frac = (o.0.saturating_sub(from.0) as f64)
                / (to.0.saturating_sub(from.0).max(1) as f64);
            let out_us = (from.1 as f64) + ((to.1 - from.1) as f64) * frac;
            let a = (out_us - (main.pv.out_us as f64)) / 1_000_000.0;
            let b = ((o.1 - self.pv.out_us) as f64) / 1_000_000.0;
            n += 1.0;
            x += a;
            y += b;
            xx += a * a;
            yy += b * b;
            xy += a * b;
        }
        if n < Self::OUTS_FEW as f64 {
            return (false, false);
        }
        let vx = xx / n - (x * x) / (n * n);
        let vy = yy / n - (y * y) / (n * n);
        let cov = xy / n - (x * y) / (n * n);
        let thresh = main.pv.min_rtt.max(Self::TRY_TRIP).as_secs_f64() * Self::TRY_SHARE / 2.0;
        (vx.max(0.0).sqrt() > thresh, 4.0 * cov > vx + vy)
    }

    fn shared_queue(&self, main: &Lane) -> Duration {
        if !self.alike {
            return Duration::ZERO;
        }
        let its = self.pv.stood;
        let m = main.pv.stood;
        let diff = if its >= m { its - m } else { m - its };
        its.min(m).saturating_sub(diff).saturating_sub(self.pv.keep)
    }

    fn yields_factor(&self, main: &Lane) -> f64 {
        if !self.helps || self.id == main.id {
            return 1.0;
        }
        let sh = self.shared_queue(main).as_secs_f64();
        let denom = self.pv.min_rtt.as_secs_f64().max(1e-6);
        (1.0 - 4.0 * sh / denom).clamp(Self::YIELDS_MOST, 1.0)
    }
}

pub struct StreamConn {
    cfg: Arc<StreamConfig>,
    shared: Arc<Mutex<SharedState>>,
    wake: Arc<Notify>,
    accept_notify: Arc<Notify>,
    loss_permille: Arc<AtomicU32>,
}

impl StreamConn {
    pub fn new(config: StreamConfig, rt: &tokio::runtime::Handle) -> Arc<Self> {
        let next_id = if config.client { 1 } else { 2 };
        let cfg = Arc::new(config);
        let shared = Arc::new(Mutex::new(SharedState {
            streams: HashMap::new(),
            next_id,
            peer_window: StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
            closed: false,
            stats: StreamStats::default(),
            inbound: VecDeque::new(),
            accept_q: VecDeque::new(),
            dg_out: VecDeque::new(),
            dg_sent: 0,
            dg_dropped: 0,
            ping_pending: false,
        }));
        let wake = Arc::new(Notify::new());
        let accept_notify = Arc::new(Notify::new());
        let loss_permille = Arc::new(AtomicU32::new(0));

        let loop_cfg = Arc::clone(&cfg);
        let loop_shared = Arc::clone(&shared);
        let loop_wake = Arc::clone(&wake);
        let loop_accept = Arc::clone(&accept_notify);
        let loop_loss = Arc::clone(&loss_permille);
        rt.spawn(async move {
            let mut driver =
                StreamConnLoop::new(loop_cfg, loop_shared, loop_wake, loop_accept, loop_loss);
            driver.run().await;
        });

        Arc::new(Self {
            cfg,
            shared,
            wake,
            accept_notify,
            loss_permille,
        })
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.shared.lock().closed
    }

    #[inline]
    pub fn open_stream_count(&self) -> usize {
        self.shared.lock().streams.len()
    }

    #[inline]
    pub fn stats(&self) -> StreamStats {
        self.shared.lock().stats
    }

    #[inline]
    pub fn packet_loss(&self) -> f64 {
        (self.loss_permille.load(Ordering::Relaxed) as f64) / 1000.0
    }

    #[inline]
    pub fn max_datagram(&self) -> usize {
        (self.cfg.max_packet)().saturating_sub(DATAGRAM_OVERHEAD)
    }

    /// Opens a new stream to `addr` (`"host:port"`). Returns immediately (1-RTT: `OPEN` rides
    /// alongside initial application data in the first packet).
    pub fn open(&self, addr: &str) -> Result<TsubasaStream, StreamError> {
        if addr.len() > 255 {
            return Err(StreamError::AddressTooLong);
        }
        let s = {
            let mut st = self.shared.lock();
            if st.closed {
                return Err(StreamError::Closed);
            }
            let id = st.next_id;
            st.next_id = st.next_id.wrapping_add(2);
            let peer_win = st.peer_window;
            let stream = TsubasaStream::new(
                Arc::clone(&self.wake),
                Arc::clone(&self.shared),
                Arc::clone(&self.cfg.max_packet),
                id,
                addr.to_string(),
                true,
                self.cfg.send_buffer,
                self.cfg.stream_window,
                self.cfg.conn_window,
                peer_win,
            );
            st.streams.insert(id, stream.clone());
            stream
        };
        self.wake.notify_one();
        Ok(s)
    }

    /// Waits for an inbound peer-opened stream (`client == false` server / test peer).
    pub async fn accept(&self, timeout: Option<Duration>) -> Result<TsubasaStream, StreamError> {
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            let notified = self.accept_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut st = self.shared.lock();
                if let Some(s) = st.accept_q.pop_front() {
                    return Ok(s);
                }
                if st.closed {
                    return Err(StreamError::Closed);
                }
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(StreamError::Timeout);
                }
                let sleep_fut = tokio::time::sleep_until(tokio::time::Instant::from_std(dl));
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = sleep_fut => {}
                }
            } else {
                notified.await;
            }
        }
    }

    pub fn receive_batch(&self, packets: Vec<Vec<u8>>) {
        if packets.is_empty() {
            return;
        }
        self.receive_batch_on(packets.into_iter().map(|p| (0u8, p)).collect());
    }

    pub fn receive_batch_on(&self, packets: Vec<(u8, Vec<u8>)>) {
        if packets.is_empty() {
            return;
        }
        {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            for item in packets {
                if st.inbound.len() < 4096 {
                    st.inbound.push_back(item);
                }
            }
        }
        self.wake.notify_one();
    }

    pub fn receive(&self, packet: Vec<u8>) {
        self.receive_on(0, packet);
    }

    pub fn receive_on(&self, path: u8, packet: Vec<u8>) {
        self.receive_batch_on(vec![(path, packet)]);
    }

    pub fn ping(&self) {
        {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            st.ping_pending = true;
        }
        self.wake.notify_one();
    }

    /// Wakes the stream loop when a tunnel `FIELD_REPORT` updates the shared `PathEstimator`.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn close(&self) {
        let streams: Vec<TsubasaStream> = {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.inbound.clear();
            st.accept_q.clear();
            st.dg_out.clear();
            st.streams.values().cloned().collect()
        };
        for s in streams {
            s.fail(StreamError::Closed);
        }
        self.accept_notify.notify_waiters();
        self.wake.notify_one();
    }
}

// MARK: - Event-Driven Single-Task Connection Driver (`StreamConnLoop`)

struct StreamConnLoop {
    cfg: Arc<StreamConfig>,
    shared: Arc<Mutex<SharedState>>,
    wake: Arc<Notify>,
    accept_notify: Arc<Notify>,
    loss_permille: Arc<AtomicU32>,

    pn: u64,
    unacked: VecDeque<SentPacket>,
    listed: usize,
    settled: u64,

    path: Arc<PathEstimator>,
    pv: PathView,
    fated: u64,
    lost_seen: u64,
    limited: bool,
    held_at: Option<Instant>,
    pto_count: u32,
    last_eliciting: Option<Instant>,
    probes_due: usize,
    next_send: Instant,

    elicited_no_ack: usize,
    ack_thresh: usize,
    ack_delay: Duration,
    peer_af_seq: u64,
    af_seq: u64,
    af_thresh: usize,
    af_delay: Duration,
    ack_due: Option<Instant>,
    ack_now: bool,

    conn_peer_max: u64,
    conn_told: bool,
    windows_due: bool,
    conn_sent: u64,
    conn_recv_max: u64,
    conn_recvd: u64,
    conn_consumed: u64,
    conn_consumed_base: u64,
    ctrl: VecDeque<CtrlFrame>,

    last_recv: Instant,
    last_send_at: Instant,
    ping_due: bool,
    sent_bytes: u64,
    sent_packets: u64,
    flushes: u64,
    fed: Vec<TsubasaStream>,
    lost_bytes: u64,
    outq: Vec<Vec<u8>>,
    out_filler: Vec<bool>,
    out_path: Vec<u8>,
    rx_frames: Vec<StreamWireFrame>,
    rebuilt_frames: Vec<StreamWireFrame>,
    head_len: usize,
    send_err_at: Option<Instant>,
    send_err_count: usize,

    loss: LossShare,
    back: LossShare,
    spells: Spells,
    peer_again: f64,
    haste: Haste,
    lanes: Vec<Lane>,
    main_lane: u8,
    spread: usize,
    ways: Vec<u64>,
    told_all: Instant,
    spurious: u64,
    dg_recv: u64,
    dg_overrun: u64,
    new_data: bool,
    backlog: u64,
    burst_left: isize,
    burst_rate: f64,
    lost_count: u64,
    pto_total: u64,

    // Stripes (sender)
    stripes: VecDeque<Stripe>,
    live: usize,
    open: Option<u64>,       // `first` pn of currently open bulk stripe
    open_brief: Option<u64>, // `first` pn of currently open brief datagram stripe
    brief_due: Option<Instant>,
    brief_at: Option<Instant>,
    brief_gap: Duration,
    touched: Vec<u64>,
    supply: Vec<u64>, // sorted ascending by `first`
    quiet_due: Option<Instant>,
    quiet_held: bool,
    quiet_done: bool,
    last_member: u64,
    peer_mark: u64,
    mark_due: Option<Instant>,
    repairs_sent: u64,
    repaired: u64,
    stripes_closed: u64,
    stripe_packets: u64,

    // Stripes & Ledger (receiver)
    store: RecvStore,
    sets: Vec<RecvSet>,
    arr: Arrivals,
    far: FarState,
    tell_whole: usize,
    news: bool,
    retell: usize,
    repeating: bool,
    rebuilt: u64,
    repairs_in: u64,
    repairs_late: u64,
    repairs_over: u64,

    forgotten: HashMap<u64, GoneStream>,
}

impl StreamConnLoop {
    const ACK_EVERY: usize = 8;
    const MAX_PTO_PROBES: usize = 2;
    const MAX_SHORT_BURST: u64 = 256 << 10;
    const MAX_BATCH: usize = 64;
    const PACING_QUANTUM: Duration = Duration::from_millis(1);
    const MIN_PACKET_BYTES: usize = 256;
    const NO_PACKET_POLL: Duration = Duration::from_millis(20);

    fn new(
        cfg: Arc<StreamConfig>,
        shared: Arc<Mutex<SharedState>>,
        wake: Arc<Notify>,
        accept_notify: Arc<Notify>,
        loss_permille: Arc<AtomicU32>,
    ) -> Self {
        let now = Instant::now();
        let mss = (cfg.max_packet)().max(cfg.initial_mss).max(1200);
        let max_ack_delay = Duration::from_secs_f64(cfg.max_ack_delay_s.max(0.001));
        let windows_due = cfg.stream_window != StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW
            || cfg.conn_window != StreamConfig::PROTOCOL_INITIAL_CONN_WINDOW;

        let path = (cfg.path)();
        path.sizes(mss);
        let mut loss = LossShare::default();
        if let Some(r) = cfg.resume {
            path.resume(r);
            loss.remember(r.seen.max(r.loss));
        }
        let pv = path.view();
        let fated = pv.fated;
        let lost_seen = pv.lost;
        let limited = pv.limited_until > 0;

        Self {
            cfg: Arc::clone(&cfg),
            shared,
            wake,
            accept_notify,
            loss_permille,
            pn: 0,
            unacked: VecDeque::new(),
            listed: 0,
            settled: 0,
            path,
            pv,
            fated,
            lost_seen,
            limited,
            held_at: None,
            pto_count: 0,
            last_eliciting: None,
            probes_due: 0,
            next_send: now,
            elicited_no_ack: 0,
            ack_thresh: Self::ACK_EVERY,
            ack_delay: max_ack_delay,
            peer_af_seq: 0,
            af_seq: 0,
            af_thresh: 0,
            af_delay: Duration::ZERO,
            ack_due: None,
            ack_now: false,
            conn_peer_max: StreamConfig::PROTOCOL_INITIAL_CONN_WINDOW,
            conn_told: false,
            windows_due,
            conn_sent: 0,
            conn_recv_max: cfg.conn_window,
            conn_recvd: 0,
            conn_consumed: 0,
            conn_consumed_base: 0,
            ctrl: VecDeque::new(),
            last_recv: now,
            last_send_at: now,
            ping_due: false,
            sent_bytes: 0,
            sent_packets: 0,
            flushes: 0,
            fed: Vec::new(),
            lost_bytes: 0,
            outq: Vec::with_capacity(Self::MAX_BATCH),
            out_filler: Vec::with_capacity(Self::MAX_BATCH),
            out_path: Vec::with_capacity(Self::MAX_BATCH),
            rx_frames: Vec::with_capacity(8),
            rebuilt_frames: Vec::with_capacity(8),
            head_len: 0,
            send_err_at: None,
            send_err_count: 0,
            loss,
            back: LossShare::default(),
            spells: Spells::default(),
            peer_again: 0.0,
            haste: Haste::new(),
            lanes: Vec::new(),
            main_lane: 0,
            spread: 1,
            ways: Vec::new(),
            told_all: now,
            spurious: 0,
            dg_recv: 0,
            dg_overrun: 0,
            new_data: false,
            backlog: 0,
            burst_left: 0,
            burst_rate: 0.0,
            lost_count: 0,
            pto_total: 0,
            stripes: VecDeque::new(),
            live: 0,
            open: None,
            open_brief: None,
            brief_due: None,
            brief_at: None,
            brief_gap: Duration::ZERO,
            touched: Vec::new(),
            supply: Vec::new(),
            quiet_due: None,
            quiet_held: false,
            quiet_done: false,
            last_member: 0,
            peer_mark: 0,
            mark_due: None,
            repairs_sent: 0,
            repaired: 0,
            stripes_closed: 0,
            stripe_packets: 0,
            store: RecvStore::new(),
            sets: Vec::new(),
            arr: Arrivals::new(),
            far: FarState::default(),
            tell_whole: 0,
            news: false,
            retell: 0,
            repeating: false,
            rebuilt: 0,
            repairs_in: 0,
            repairs_late: 0,
            repairs_over: 0,
            forgotten: HashMap::new(),
        }
    }
}

impl StreamConnLoop {
    #[inline]
    fn is_closed(&self) -> bool {
        self.shared.lock().closed
    }

    #[inline]
    fn log_msg(&self, msg: String) {
        if let Some(ref cb) = self.cfg.log {
            cb(msg);
        }
    }

    fn close_conn(&self) {
        let streams: Vec<TsubasaStream> = {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.inbound.clear();
            st.accept_q.clear();
            st.dg_out.clear();
            st.streams.values().cloned().collect()
        };
        for s in streams {
            s.fail(StreamError::Closed);
        }
        self.accept_notify.notify_waiters();
    }

    fn gone(&self) {
        self.log_msg(
            "stream: far end reports packets never sent by this connection; sending GONE and closing"
                .to_string(),
        );
        let mut pkt = Vec::with_capacity(4);
        StreamWireCodec::report_part(&mut pkt, &[StreamFrameType::Gone as u8]);
        let _ = (self.cfg.send)(&pkt, true);
        self.close_conn();
    }

    async fn run(&mut self) {
        let wake = Arc::clone(&self.wake);
        loop {
            let notified = wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let mut batch = Vec::new();
            let mut ping_req = false;
            {
                let mut st = self.shared.lock();
                if st.closed {
                    return;
                }
                while batch.len() < 65 {
                    let Some(pkt) = st.inbound.pop_front() else {
                        break;
                    };
                    batch.push(pkt);
                }
                if st.ping_pending {
                    st.ping_pending = false;
                    ping_req = true;
                }
            }

            if ping_req {
                self.ping_due = true;
            }
            let now = Instant::now();
            for (in_path, pkt) in batch {
                self.on_packet(in_path, &pkt, now);
                if self.is_closed() {
                    return;
                }
            }

            let turn_now = Instant::now();
            self.look();
            self.on_timers(turn_now);
            if self.is_closed() {
                return;
            }
            self.send_all(turn_now);
            self.reap(turn_now);
            self.publish();

            // Re-check if more inbound packets arrived while we were sending/publishing.
            let has_more = {
                let st = self.shared.lock();
                if st.closed {
                    return;
                }
                !st.inbound.is_empty() || st.ping_pending
            };
            if has_more {
                continue;
            }

            match self.next_deadline(Instant::now()) {
                Some(delay) => {
                    let sleep_fut = tokio::time::sleep(delay);
                    tokio::select! {
                        biased;
                        _ = notified => {}
                        _ = sleep_fut => {}
                    }
                }
                None => {
                    // Strict 0 Hz idle sleep: zero active timers registered in Tokio's timer wheel.
                    notified.await;
                }
            }
        }
    }

    // MARK: - Stripe Lookup Helpers

    #[inline]
    fn find_stripe_idx(&self, first: u64) -> Option<usize> {
        self.stripes.binary_search_by_key(&first, |s| s.first).ok()
    }

    fn touch(&mut self, first: u64) {
        if let Some(idx) = self.find_stripe_idx(first) {
            let s = &mut self.stripes[idx];
            if !s.touched && !s.done {
                s.touched = true;
                self.touched.push(first);
            }
        }
    }

    fn watermark(&mut self, pn: u64) -> u64 {
        while self.stripes.front().is_some_and(|s| s.done) {
            self.stripes.pop_front();
        }
        self.stripes.front().map_or(pn, |s| s.first)
    }

    #[inline]
    fn mark_heard(&mut self, w: u64) {
        if w > self.peer_mark {
            self.peer_mark = w;
        }
    }

    fn mark_timer(&mut self, now: Instant) {
        let Some(due) = self.mark_due else {
            return;
        };
        if now < due {
            return;
        }
        self.mark_due = None;
        if self.live == 0 && self.peer_mark <= self.last_member {
            self.ping_due = true;
        }
    }

    // MARK: - Path Account View & Loss Sizing (`conn.go:982`, `stripe.go:261`)

    #[inline]
    fn reads_312(&self) -> bool {
        self.cfg.reads_312.as_ref().is_some_and(|f| f())
    }

    #[inline]
    fn reads_310(&self) -> bool {
        self.reads_312() || self.cfg.reads_310.as_ref().is_some_and(|f| f())
    }

    fn look(&mut self) {
        let now = Instant::now();
        let p = (self.cfg.path)();
        let v = p.view();
        if !Arc::ptr_eq(&p, &self.path) {
            self.path = p;
            self.fated = v.fated;
            self.lost_seen = v.lost;
            let (loss, known) = self.path.loss();
            if known && self.loss.seen == 0 {
                self.loss.remember(loss);
            }
        }
        let n = v.fated.saturating_sub(self.fated);
        if n > 0 {
            let lost_delta = v.lost.saturating_sub(self.lost_seen);
            self.haste.fates(n as usize, lost_delta as usize, &v);
            self.loss.fates(n as usize, lost_delta as usize);
            self.spells.add(n as f64, lost_delta as f64, now);
            self.lost_count = self.lost_count.wrapping_add(lost_delta);
            self.fated = v.fated;
            self.lost_seen = v.lost;
        }
        if v.delivered > self.pv.delivered {
            self.pto_count = 0;
        }
        self.limited = v.limited_until > 0;
        self.pv = v;

        // Multi-path `Cap312` lane scoreboard + shared-bottleneck detection (`lane.go`).
        if self.reads_312() {
            if let Some(ref paths_fn) = self.cfg.paths {
                let (avail, spread) = paths_fn();
                self.spread = spread.max(1);
                for l in &mut self.lanes {
                    l.here = false;
                }
                for (pid, est) in &avail {
                    if let Some(l) = self.lanes.iter_mut().find(|l| l.id == *pid) {
                        l.here = true;
                        l.path = Arc::clone(est);
                        l.pv = est.view();
                        let dn = l.pv.fated.saturating_sub(l.fated);
                        if dn > 0 {
                            l.fated = l.pv.fated;
                            l.lost_seen = l.pv.lost;
                        }
                    } else {
                        self.lanes.push(Lane::new(*pid, Arc::clone(est), now));
                    }
                }
                if let Some((first_id, _)) = avail.first() {
                    if !self.lanes.iter().any(|l| l.here && l.id == self.main_lane) {
                        self.main_lane = *first_id;
                    }
                }
                // Record one-way delay samples & detect shared queues (`listen` + `beside`).
                let main_srtt = self
                    .lanes
                    .iter()
                    .find(|l| l.here && l.id == self.main_lane)
                    .map_or(Duration::ZERO, |l| l.pv.srtt);
                let every_us = (main_srtt / 4).max(Duration::from_millis(31)).as_micros() as u64;
                let mut news = false;
                for l in &mut self.lanes {
                    if !l.here || !l.pv.out_known {
                        continue;
                    }
                    if l.out_n > 0 {
                        let last_at = l.outs[(l.out_n + Lane::OUTS_KEPT - 1) % Lane::OUTS_KEPT].0;
                        if l.pv.at_us < last_at {
                            l.out_n = 0;
                        } else if l.pv.at_us.saturating_sub(last_at) < every_us {
                            continue;
                        }
                    }
                    let slot = l.out_n % Lane::OUTS_KEPT;
                    l.outs[slot] = (l.pv.at_us, l.pv.out_us);
                    l.out_n += 1;
                    news = true;
                }
                if news {
                    if let Some(main_idx) = self
                        .lanes
                        .iter()
                        .position(|l| l.here && l.id == self.main_lane)
                    {
                        let main_snap_outs = self.lanes[main_idx].outs;
                        let main_snap_out_n = self.lanes[main_idx].out_n;
                        let main_snap_pv = self.lanes[main_idx].pv.clone();
                        let main_dummy = Lane {
                            id: self.main_lane,
                            here: true,
                            path: Arc::clone(&self.lanes[main_idx].path),
                            pv: main_snap_pv,
                            fated: 0,
                            lost_seen: 0,
                            next_send: now,
                            outs: main_snap_outs,
                            out_n: main_snap_out_n,
                            seen: false,
                            alike: false,
                            helps: false,
                        };
                        for l in &mut self.lanes {
                            if l.id != self.main_lane {
                                let (seen, alike) = l.beside(&main_dummy);
                                l.seen = seen;
                                l.alike = alike;
                            }
                        }
                    }
                }
                // Pick helper lanes (up to `self.spread - 1`) that don't share the main bottleneck.
                let mut helpers = 0usize;
                let max_helpers = self.spread.saturating_sub(1);
                for l in &mut self.lanes {
                    if !l.here || l.id == self.main_lane {
                        l.helps = false;
                        continue;
                    }
                    if helpers < max_helpers && !(l.seen && l.alike) {
                        l.helps = true;
                        helpers += 1;
                    } else {
                        l.helps = false;
                    }
                }
            }
        }
    }

    fn pick_send_lane(&self, now: Instant, size: usize, is_interactive: bool) -> (u8, f64) {
        if !self.reads_312() || self.cfg.send_on_path.is_none() || self.lanes.len() <= 1 {
            return (0, 1.0);
        }
        let Some(main_l) = self.lanes.iter().find(|l| l.here && l.id == self.main_lane) else {
            return (0, 1.0);
        };
        if is_interactive {
            let mut best = main_l;
            let mut best_rtt = main_l.pv.min_rtt.max(Duration::from_millis(1));
            for l in &self.lanes {
                if !l.here || l.id == main_l.id {
                    continue;
                }
                let r = l.pv.min_rtt.max(Duration::from_millis(1));
                if r + Duration::from_millis(5) < best_rtt
                    && l.pv.in_flight + size <= l.pv.window.max(FIRST_WINDOW * 1200)
                {
                    best = l;
                    best_rtt = r;
                }
            }
            return (best.id, best.yields_factor(main_l));
        }
        // Bulk download striping across main + non-shared helper lanes.
        let main_busy = main_l.pv.in_flight + size > main_l.pv.window
            || main_l.next_send > now + 2 * Self::PACING_QUANTUM;
        if main_busy {
            for l in &self.lanes {
                if l.here
                    && l.helps
                    && l.pv.in_flight + size <= l.pv.window
                    && l.next_send <= now + 2 * Self::PACING_QUANTUM
                {
                    return (l.id, l.yields_factor(main_l));
                }
            }
        }
        (main_l.id, 1.0)
    }

    #[inline]
    fn passed_on(&self, path: u8) -> u64 {
        self.ways
            .get(path as usize)
            .copied()
            .unwrap_or(0)
            .max(self.far.settled)
    }

    fn read_ways(&mut self, ways: &[u8], largest: u64) {
        let mut idx = 0usize;
        let Some(count) = read_uvarint(ways, &mut idx) else {
            return;
        };
        for _ in 0..count {
            if idx >= ways.len() {
                return;
            }
            let path = ways[idx] as usize;
            idx += 1;
            let Some(short) = read_uvarint(ways, &mut idx) else {
                return;
            };
            if short > largest + 1 {
                return;
            }
            if path >= self.ways.len() {
                self.ways.resize(path + 1, 0);
            }
            self.ways[path] = self.ways[path].max(largest + 1 - short);
        }
    }

    #[inline]
    fn rtt(&self) -> Duration {
        if !self.pv.srtt.is_zero() {
            self.pv.srtt
        } else {
            Duration::from_secs_f64(self.cfg.initial_rtt_s.max(0.020))
        }
    }

    fn sizing(&mut self) -> LossShare {
        if self.loss.seen == 0 && self.arr.passed > 0 {
            self.back = LossShare {
                share: (self.arr.gone as f64) / (self.arr.passed as f64),
                seen: (self.arr.passed as usize).min(LOSS_SPAN),
                recent: 0,
                filled: 0,
                settle: 0,
            };
            return self.back;
        }
        self.loss
    }

    // MARK: - Receiving & Packet Ledger (`conn.go:647`, `tally.go:275`, `stripe.go:917`)

    fn recv_next(&mut self) -> u64 {
        if self.arr.next < self.store.base {
            self.arr.next = self.store.base;
        }
        if self.arr.next == 0 {
            self.arr.next = 1;
        }
        while self.arr.next <= self.arr.top && self.store.got(self.arr.next) {
            self.arr.next += 1;
        }
        self.arr.next
    }

    fn append_report(&mut self, out: &mut Vec<u8>, now: Instant) {
        let rtt = self.rtt();
        self.arr.settle_with_trip(now, rtt);
        let next = self.recv_next();
        self.sets_below(next);
        let n_min = self.sets.len().min(MAX_STRIPES_NAMED);
        let tell_all = n_min < self.sets.len()
            && self.reads_310()
            && now.saturating_duration_since(self.told_all) >= rtt / 8;
        let mut room = if tell_all {
            self.told_all = now;
            (self.cfg.max_packet)().saturating_sub(TALLY_ROOM) as isize
        } else {
            0
        };
        let mut named = Vec::with_capacity(if tell_all {
            self.sets.len().min(STRIPES_ALL)
        } else {
            n_min
        });
        for (i, set) in self.sets.iter().enumerate() {
            room -= if set.whole {
                WHOLE_ROOM as isize
            } else {
                SHORT_ROOM as isize
            };
            if i >= n_min && (room < 0 || i >= STRIPES_ALL) {
                break;
            }
            named.push(HeldStripe {
                first: set.first,
                whole: set.whole,
                packets: set.got,
                repairs: set.repairs.len(),
            });
        }
        let more = named.len() < self.sets.len();
        let t = Tally {
            largest: self.arr.top,
            settled: self.arr.settled,
            next: next.min(self.arr.top + 1),
            stripes: named,
            more,
        };
        StreamWireCodec::append_tally(out, &t);
        if self.reads_310() {
            let thousandths = (self.arr.lost_again() * AGAIN_UNIT + 0.5) as u64;
            StreamWireCodec::append_again(out, thousandths);
        }
        if self.reads_312() {
            self.arr.append_ways(out);
        }
    }

    fn recv_advance(&mut self, w: u64) {
        if w <= self.store.base {
            return;
        }
        self.store.advance(w);
        let drop_n = self.sets.partition_point(|s| s.first < w);
        if drop_n > 0 {
            self.sets.drain(0..drop_n);
        }
    }

    fn sets_below(&mut self, next: u64) {
        while self.sets.len() > 1 && self.sets[1].first <= next {
            self.sets.remove(0);
        }
    }

    #[inline]
    fn find_set(&self, first: u64) -> Result<usize, usize> {
        self.sets.binary_search_by_key(&first, |s| s.first)
    }

    #[inline]
    fn set_fits(&self, first: u64) -> bool {
        self.find_set(first).is_ok() || self.sets.len() < MAX_RECV_SETS
    }

    fn set_of_mut(&mut self, first: u64) -> &mut RecvSet {
        match self.find_set(first) {
            Ok(i) => &mut self.sets[i],
            Err(i) => {
                self.sets.insert(i, RecvSet::new(first));
                &mut self.sets[i]
            }
        }
    }

    #[inline]
    fn recv_cap(&self) -> usize {
        (2usize).saturating_mul(self.cfg.conn_window as usize) + (4 << 20)
    }

    fn member_of(pn: u64, frames: &[StreamWireFrame]) -> (u64, usize, bool) {
        for f in frames {
            if f.frame_type == StreamFrameType::Member && f.off < pn && f.id < (STRIPE_MAX as u64) {
                return (pn - f.off, f.id as usize, f.brief);
            }
        }
        (0, 0, false)
    }

    fn on_packet(&mut self, in_path: u8, p: &[u8], now: Instant) {
        let mut frames = std::mem::take(&mut self.rx_frames);
        if let Some((pn, below)) = StreamWireCodec::parse_packet_into(p, &mut frames) {
            if below <= pn {
                self.on_packet_parsed(in_path, p, pn, below, &frames, now);
            }
        }
        frames.clear();
        self.rx_frames = frames;
    }

    fn on_packet_parsed(
        &mut self,
        in_path: u8,
        p: &[u8],
        pn: u64,
        below: u64,
        frames: &[StreamWireFrame],
        now: Instant,
    ) {
        self.last_recv = now;

        let mut nr = 0usize;
        let mut is_copy = false;
        while nr < frames.len() && frames[nr].frame_type.is_report() {
            if frames[nr].frame_type == StreamFrameType::Copy {
                is_copy = true;
            }
            nr += 1;
        }
        if nr > 0 {
            self.on_report_frames(&frames[..nr], now);
            if self.is_closed() {
                return;
            }
        }
        if pn == 0 {
            return;
        }
        let body = &frames[nr..];
        self.recv_advance(pn - below);

        let mut eliciting = false;
        let mut repair_first: Option<u64> = None;
        let (of, index, is_brief) = Self::member_of(pn, body);
        for f in body {
            match f.frame_type {
                StreamFrameType::Tally
                | StreamFrameType::Member
                | StreamFrameType::BriefMember => {}
                StreamFrameType::Repair
                | StreamFrameType::BriefRepair
                | StreamFrameType::WholeRepair
                | StreamFrameType::LastRepair => {
                    eliciting = true;
                    repair_first = Some(f.off);
                }
                _ => {
                    eliciting = true;
                }
            }
        }
        let is_member = of != 0;
        let dup = self.store.got(pn);
        if !dup {
            if (is_member && (self.store.held > self.recv_cap() || !self.set_fits(of)))
                || repair_first.is_some_and(|rf| !self.set_fits(rf))
            {
                return;
            }
            let keep = if is_member {
                let Some(own) = StreamWireCodec::own_part(p) else {
                    return;
                };
                Some(own.to_vec())
            } else {
                None
            };
            if !self.store.put(pn, keep, of, index) {
                return;
            }
            if is_member {
                let set = self.set_of_mut(of);
                set.got += 1;
                if is_brief {
                    set.brief = true;
                }
            }
        }

        let prev_top = self.arr.top;
        let prev_settled = self.arr.settled;
        let gap = pn > prev_top + 1;
        self.arr.add(pn, now, !dup);
        if !is_copy && (in_path > 0 || !self.arr.by.is_empty()) {
            self.arr.add_by(in_path, pn, now, gap);
        }
        let rtt = self.rtt();
        if pn > prev_top {
            if self.arr.settle_with_trip(now, rtt) {
                self.ack_now = true;
            }
        } else if eliciting && pn < prev_settled {
            self.ack_now = true;
        }
        if eliciting {
            self.news = true;
            if self.repeating && self.tell_whole == 0 {
                self.ack_due = None;
                self.repeating = false;
            }
            self.elicited_no_ack += 1;
            if self.elicited_no_ack >= self.ack_thresh {
                self.ack_now = true;
            } else if self.ack_due.is_none() {
                self.ack_due = Some(now + self.ack_delay);
            }
        }
        if dup {
            return;
        }
        self.on_frames(body, now);
        if is_member && !self.sets.is_empty() {
            self.sets_on_data(of, now);
        }
    }

    fn on_report_frames(&mut self, reports: &[StreamWireFrame], now: Instant) {
        let mut ways_slice: Option<&[u8]> = None;
        let mut tally_ref: Option<&Tally> = None;
        for f in reports {
            match f.frame_type {
                StreamFrameType::Gone => {
                    self.log_msg(
                        "stream: received GONE from far end; closing stream connection".to_string(),
                    );
                    self.close_conn();
                    return;
                }
                StreamFrameType::Again => {
                    self.peer_again = ((f.id as f64) / AGAIN_UNIT).clamp(0.0, 1.0);
                }
                StreamFrameType::Ways => {
                    ways_slice = Some(f.data.as_slice());
                }
                StreamFrameType::Tally => {
                    tally_ref = f.tally.as_ref();
                }
                StreamFrameType::Copy => {}
                _ => {}
            }
        }
        if let Some(t) = tally_ref {
            self.on_tally(t, ways_slice, now);
        }
    }

    fn on_rebuilt(&mut self, b: &[u8], now: Instant) {
        let mut frames = std::mem::take(&mut self.rebuilt_frames);
        if let Some((pn, _)) = StreamWireCodec::parse_packet_into(b, &mut frames) {
            if pn != 0 && !self.store.got(pn) && self.store.put(pn, None, 0, 0) {
                self.rebuilt += 1;
                self.on_frames(&frames, now);
            }
        }
        frames.clear();
        self.rebuilt_frames = frames;
    }

    fn on_repair(&mut self, f: &StreamWireFrame, now: Instant) {
        let first = f.off;
        let span = f.max;
        let k = f.id as usize;
        self.repairs_in += 1;
        if first != 0 && first < self.store.base {
            self.repairs_late += 1;
        }
        if !(1..=STRIPE_MAX).contains(&k)
            || span >= MAX_STRIPE_SPAN
            || (k as u64) > span + 1
            || f.data.is_empty()
            || first < self.store.base
            || first == 0
        {
            return;
        }
        let next = self.recv_next();
        match self.find_set(first) {
            Err(_) if first < next => {
                self.repairs_late += 1;
                self.report_whole();
                return;
            }
            Ok(idx) if self.sets[idx].whole => {
                self.repairs_late += 1;
                self.report_whole();
                return;
            }
            _ => {}
        }
        {
            let set = self.set_of_mut(first);
            if set.k == 0 {
                set.span = span;
                set.k = k;
                set.e = f.data.len();
                set.brief = f.brief;
                set.uncut = f.uncut;
            }
            if set.span != span
                || set.k != k
                || set.uncut != f.uncut
                || f.data.len() != set.e
                || set.repairs.len() >= set.cut() * k + 8
            {
                return;
            }
            set.repairs.push(RecvRepair {
                seed: f.seed,
                coded: f.data.clone(),
            });
        }
        self.set_try(first, now);
    }

    fn sets_on_data(&mut self, first: u64, now: Instant) {
        if self.find_set(first).is_ok() {
            self.set_try(first, now);
        }
    }

    fn set_try(&mut self, set_first: u64, now: Instant) {
        let Some(set_idx) = self.find_set(set_first).ok() else {
            return;
        };
        let (span, k, e, whole, uncut, cut, rep_len) = {
            let set = &self.sets[set_idx];
            (
                set.span,
                set.k,
                set.e,
                set.whole,
                set.uncut,
                set.cut(),
                set.repairs.len(),
            )
        };
        if k == 0 || whole {
            return;
        }

        // Gather kept source packets by stripe index.
        let mut have: Vec<Option<&[u8]>> = vec![None; k];
        let mut missing = k;
        for pn in set_first..=set_first + span {
            if let Some(sl) = self.store.slot(pn) {
                if sl.got && sl.first == set_first && sl.index < k && have[sl.index].is_none() {
                    let Some(ref raw) = sl.b else {
                        return; // already released, cannot rebuild
                    };
                    have[sl.index] = Some(raw.as_slice());
                    missing -= 1;
                }
            }
        }

        if missing == 0 {
            self.repairs_over += rep_len as u64;
            self.set_whole(set_first);
            return;
        }
        if rep_len < cut * missing {
            return;
        }

        let rebuilt_packets: Option<Vec<Vec<u8>>> = {
            let set = &self.sets[set_idx];
            let reps: Vec<BlockRepair> = set
                .repairs
                .iter()
                .map(|r| BlockRepair {
                    seed: r.seed,
                    coded: r.coded.clone(),
                })
                .collect();
            if uncut {
                fec_rebuild(&have, &reps, e).map(|got| {
                    let mut out = Vec::with_capacity(missing);
                    for (i, slot) in have.iter().enumerate() {
                        if slot.is_none() {
                            if let Some(pkt) = got.get(&i) {
                                out.push(pkt.clone());
                            }
                        }
                    }
                    out
                })
            } else {
                let mut halves: Vec<Option<&[u8]>> = vec![None; 2 * k];
                for (i, slot) in have.iter().enumerate() {
                    if let Some(b) = slot {
                        let h = b.len().div_ceil(2);
                        halves[2 * i] = Some(&b[..h]);
                        halves[2 * i + 1] = Some(&b[h..]);
                    }
                }
                fec_rebuild(&halves, &reps, e).map(|got| {
                    let mut out = Vec::with_capacity(missing);
                    for (i, slot) in have.iter().enumerate() {
                        if slot.is_none() {
                            let h0 = &got[&(2 * i)];
                            let h1 = &got[&(2 * i + 1)];
                            let mut pkt = Vec::with_capacity(h0.len() + h1.len());
                            pkt.extend_from_slice(h0);
                            pkt.extend_from_slice(h1);
                            out.push(pkt);
                        }
                    }
                    out
                })
            }
        };

        let Some(rebuilt_list) = rebuilt_packets else {
            return; // repairs not yet linearly independent
        };
        self.repairs_over += (rep_len - cut * missing) as u64;
        self.set_whole(set_first);
        for pkt in rebuilt_list {
            self.on_rebuilt(&pkt, now);
        }
    }

    fn set_whole(&mut self, set_first: u64) {
        let Some(set_idx) = self.find_set(set_first).ok() else {
            return;
        };
        let span = self.sets[set_idx].span;
        for pn in set_first..=set_first + span {
            let drop_len = if let Some(sl) = self.store.slot_mut(pn) {
                if sl.first == set_first {
                    sl.b.take().map_or(0, |v| v.len())
                } else {
                    0
                }
            } else {
                0
            };
            self.store.held = self.store.held.saturating_sub(drop_len);
        }
        self.sets[set_idx].whole = true;
        self.sets[set_idx].repairs.clear();
        self.report_whole();
    }

    #[inline]
    fn report_whole(&mut self) {
        self.tell_whole = REPORT_REPEAT;
        self.ack_now = true;
        self.news = true;
    }

    fn report_times(&mut self) -> usize {
        let p = self.sizing().sized(true);
        let mut n = 1usize;
        let mut miss = p;
        while miss > 1.0 - SURE && n < REPORT_MOST {
            miss *= p;
            n += 1;
        }
        n
    }

    fn reports_sent(&mut self, now: Instant) {
        if self.news {
            self.news = false;
            let rt = self.report_times();
            self.retell = self.retell.max(rt);
        }
        self.repeating = false;
        self.tell_whole = self.tell_whole.saturating_sub(1);
        self.retell = self.retell.saturating_sub(1);
        if (self.tell_whole > 0 || self.retell > 0) && self.ack_due.is_none() {
            self.ack_due = Some(now + self.report_gap());
            self.repeating = true;
        }
    }

    fn report_gap(&self) -> Duration {
        (self.rtt() / 16).clamp(Duration::from_millis(2), Duration::from_millis(20))
    }

    fn get_stream(&self, id: u64) -> Option<TsubasaStream> {
        self.shared.lock().streams.get(&id).cloned()
    }

    fn peer_stream(&mut self, id: u64) -> Option<TsubasaStream> {
        let mut st = self.shared.lock();
        if let Some(s) = st.streams.get(&id) {
            return Some(s.clone());
        }
        let peer_odd = !self.cfg.client;
        if id == 0 || ((id % 2 == 1) != peer_odd) || st.closed {
            return None;
        }
        if self.forgotten.contains_key(&id) {
            return None;
        }
        let peer_count = st
            .streams
            .keys()
            .filter(|&&sid| (sid % 2 == 1) == peer_odd)
            .count();
        if peer_count >= self.cfg.max_streams {
            return None;
        }
        let peer_win = st.peer_window;
        let s = TsubasaStream::new(
            Arc::clone(&self.wake),
            Arc::clone(&self.shared),
            Arc::clone(&self.cfg.max_packet),
            id,
            String::new(),
            false,
            self.cfg.send_buffer,
            self.cfg.stream_window,
            self.cfg.conn_window,
            peer_win,
        );
        st.streams.insert(id, s.clone());
        Some(s)
    }

    fn on_frames(&mut self, frames: &[StreamWireFrame], now: Instant) {
        for f in frames {
            match f.frame_type {
                StreamFrameType::Tally => {
                    if let Some(ref t) = f.tally {
                        self.on_tally(t, None, now);
                        if self.is_closed() {
                            return;
                        }
                    }
                }
                StreamFrameType::Gone => {
                    self.log_msg(
                        "stream: received GONE from far end; closing stream connection".to_string(),
                    );
                    self.close_conn();
                    return;
                }
                StreamFrameType::Repair
                | StreamFrameType::BriefRepair
                | StreamFrameType::WholeRepair
                | StreamFrameType::LastRepair => {
                    self.on_repair(f, now);
                }
                StreamFrameType::Datagram => {
                    if let Some(s) = self.peer_stream(f.id) {
                        if s.push_datagram(f.data.clone()) {
                            self.dg_overrun += 1;
                        }
                        self.dg_recv += 1;
                    }
                }
                StreamFrameType::AckFreq => {
                    if f.id > self.peer_af_seq {
                        self.peer_af_seq = f.id;
                        self.ack_thresh = (f.max as usize).clamp(1, Self::ACK_EVERY);
                        let max_delay = Duration::from_secs_f64(self.cfg.max_ack_delay_s.max(0.001));
                        self.ack_delay = Duration::from_micros(f.off).min(max_delay);
                    }
                }
                StreamFrameType::Stream => {
                    if let Some(s) = self.peer_stream(f.id) {
                        let (delta_high, reset_code, notify) =
                            s.ingest_data(f.off, f.data.clone(), f.fin, self.cfg.stream_window);
                        self.conn_recvd = self.conn_recvd.wrapping_add(delta_high);
                        if let Some(code) = reset_code {
                            self.reset_stream(&s, code);
                        }
                        if let Some(cb) = notify {
                            cb();
                        }
                    } else {
                        self.late_data(f.id, f.off.wrapping_add(f.data.len() as u64));
                    }
                }
                StreamFrameType::Open => {
                    if let Some(s) = self.peer_stream(f.id) {
                        let announce = {
                            let mut st = s.inner.state.lock();
                            let ann = st.addr.is_empty() && !st.accepted;
                            st.addr = f.addr.clone();
                            st.accepted = st.accepted || ann;
                            ann
                        };
                        if announce {
                            let mut rejected = false;
                            {
                                let mut sh = self.shared.lock();
                                if sh.accept_q.len() < 64 {
                                    sh.accept_q.push_back(s.clone());
                                } else {
                                    rejected = true;
                                }
                            }
                            if rejected {
                                self.reset_stream(&s, 1);
                            } else {
                                self.accept_notify.notify_one();
                            }
                        }
                    }
                }
                StreamFrameType::Windows => {
                    if !self.conn_told {
                        self.conn_peer_max = f.max;
                    }
                    let streams: Vec<TsubasaStream> = {
                        let mut sh = self.shared.lock();
                        sh.peer_window = f.id;
                        sh.streams.values().cloned().collect()
                    };
                    for s in streams {
                        let mut st = s.inner.state.lock();
                        if !st.peer_told {
                            st.peer_max = f.id;
                        }
                    }
                }
                StreamFrameType::MaxData => {
                    if f.id == 0 {
                        self.conn_told = true;
                        if f.max > self.conn_peer_max {
                            self.conn_peer_max = f.max;
                        }
                    } else if let Some(s) = self.get_stream(f.id) {
                        let mut st = s.inner.state.lock();
                        if f.max >= st.peer_max || !st.peer_told {
                            st.peer_max = f.max;
                            st.heard_at = st.send_next;
                        }
                        st.peer_told = true;
                    }
                }
                StreamFrameType::Reset => {
                    if let Some(s) = self.get_stream(f.id) {
                        {
                            let mut st = s.inner.state.lock();
                            st.reset_recv = true;
                            st.write_off_locked();
                        }
                        s.fail(StreamError::Reset(f.code));
                    }
                }
                StreamFrameType::Ping
                | StreamFrameType::Member
                | StreamFrameType::BriefMember
                | StreamFrameType::Again
                | StreamFrameType::Ways
                | StreamFrameType::Copy
                | StreamFrameType::Last => {}
            }
        }
    }

    // MARK: - Sender `onTally` & Stripe State Machine (`tally.go:331-513`, `stripe.go:399-756`)

    fn sent_packet(&self, pn: u64) -> Option<&SentPacket> {
        let first = self.unacked.front()?;
        if pn < first.pn {
            return None;
        }
        let idx = (pn - first.pn) as usize;
        self.unacked.get(idx)
    }

    fn on_tally(&mut self, t: &Tally, ways: Option<&[u8]>, now: Instant) {
        if t.largest > self.pn {
            self.gone();
            return;
        }
        let was = self.far;
        if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
            return;
        }
        self.far = FarState {
            largest: t.largest,
            settled: t.settled,
            next: t.next,
        };
        if let Some(w) = ways {
            self.read_ways(w, t.largest);
        }
        if t.largest > was.largest {
            if let Some(p_mark) = self.sent_packet(t.largest).map(|p| p.mark) {
                self.mark_heard(p_mark);
            }
        }
        self.settle(t);
        self.stripes_held(t, now);
    }

    fn settle(&mut self, t: &Tally) {
        let mut n = 0usize;
        let mut sent = 0usize;
        while n < self.unacked.len() {
            let sp = &self.unacked[n];
            let bound = self.passed_on(sp.on_path).max(t.next);
            if sp.pn >= bound {
                break;
            }
            sent += sp.size;
            n += 1;
        }
        if n == 0 {
            return;
        }
        for _ in 0..n {
            let _ = self.unacked.pop_front();
        }
        self.listed = self.listed.saturating_sub(sent);
        self.settled = self.settled.wrapping_add(sent as u64);
        if self.unacked.len() > 256 && self.unacked.capacity() > 4 * self.unacked.len() {
            self.unacked.shrink_to_fit();
        }
    }

    fn stripes_held(&mut self, t: &Tally, now: Instant) {
        let mut named_slice = t.stripes.as_slice();
        let last = named_slice.last().map_or(0, |s| s.first);
        let mut bound = t.settled.max(t.next);
        for &w in &self.ways {
            bound = bound.max(w);
        }

        for idx in 0..self.stripes.len() {
            let s_first = self.stripes[idx].first;
            if s_first >= bound && s_first > last {
                break;
            }
            if self.stripes[idx].done {
                continue;
            }
            while !named_slice.is_empty() && named_slice[0].first < s_first {
                named_slice = &named_slice[1..];
            }

            // Acknowledge any member packets below `t.next`.
            let mut to_ack = Vec::new();
            {
                let s = &mut self.stripes[idx];
                while s.heard < s.members.len() && s.members[s.heard].pn < t.next {
                    if !s.members[s.heard].in_far {
                        s.members[s.heard].in_far = true;
                        to_ack.extend_from_slice(&s.members[s.heard].frames);
                    }
                    s.heard += 1;
                }
            }
            for af in to_ack {
                self.on_frame_acked(af);
            }

            let closed = self.stripes[idx].closed;
            let span = self.stripes[idx].span;
            let on_path = self.stripes[idx].on_path;
            let s_passed = self.passed_on(on_path);
            if closed && s_first + span < t.next {
                self.stripe_whole_by_idx(idx);
            } else if !named_slice.is_empty() && named_slice[0].first == s_first {
                if named_slice[0].whole {
                    if closed {
                        self.stripe_whole_by_idx(idx);
                    }
                } else {
                    self.stripe_count_by_idx(
                        idx,
                        named_slice[0].packets,
                        named_slice[0].repairs,
                        s_passed,
                    );
                }
            } else if s_first < s_passed && (!t.more || s_first < last) {
                let below = self.stripes[idx]
                    .members
                    .partition_point(|m| m.pn < t.next);
                self.stripe_count_by_idx(idx, below, 0, s_passed);
            }
        }

        if t.more && !t.stripes.is_empty() {
            self.stripes_review(now);
            let wm = self.watermark(self.pn + 1);
            if t.stripes[0].first < wm {
                self.ping_due = true;
            }
        }
    }

    fn stripe_count_by_idx(&mut self, idx: usize, packets: usize, repairs: usize, settled: u64) {
        let mut to_ack = Vec::new();
        let first = {
            let s = &mut self.stripes[idx];
            s.got = packets.min(s.k);
            s.rep_got = repairs;
            if s.got == s.k {
                for m in &mut s.members {
                    if !m.in_far {
                        m.in_far = true;
                        to_ack.extend_from_slice(&m.frames);
                    }
                }
            }
            s.fly = s.members.len() - s.members.partition_point(|m| m.pn < settled);
            s.rep_fly = s.reps.len() - s.reps.partition_point(|&rpn| rpn < settled);
            s.first
        };
        for af in to_ack {
            self.on_frame_acked(af);
        }
        self.touch(first);
    }

    fn stripe_whole_by_idx(&mut self, idx: usize) {
        let mut to_ack = Vec::new();
        let first = {
            let s = &mut self.stripes[idx];
            for m in &mut s.members {
                if !m.in_far {
                    m.in_far = true;
                    to_ack.extend_from_slice(&m.frames);
                }
            }
            s.got = s.k;
            s.fly = 0;
            s.first
        };
        for af in to_ack {
            self.on_frame_acked(af);
        }
        self.touch(first);
    }

    fn on_frame_acked(&self, f: AckableFrame) {
        if let Some(ty) = StreamFrameType::from_u8(f.frame_type) {
            match ty {
                StreamFrameType::Stream => {
                    if let Some(s) = self.get_stream(f.id) {
                        let mut st = s.inner.state.lock();
                        st.unacked = st.unacked.saturating_sub(f.len);
                        if f.fin {
                            st.fin_acked = true;
                        }
                    }
                }
                StreamFrameType::Open => {
                    if let Some(s) = self.get_stream(f.id) {
                        s.inner.state.lock().open_acked = true;
                    }
                }
                StreamFrameType::Reset => {
                    if let Some(s) = self.get_stream(f.id) {
                        s.inner.state.lock().reset_acked = true;
                    }
                }
                _ => {}
            }
        }
    }

    // MARK: - Stripe Sender (`stripe.go:399-756`)

    fn stripe_for(&mut self, pn: u64, on_path: u8, brief: bool, now: Instant) -> (Option<u64>, usize) {
        let open_opt = if brief { self.open_brief } else { self.open };
        if let Some(open_first) = open_opt {
            if let Some(idx) = self.find_stripe_idx(open_first) {
                let len = self.stripes[idx].members.len();
                let same_path = self.stripes[idx].on_path == on_path;
                if !same_path || pn - open_first >= MAX_STRIPE_SPAN || len >= STRIPE_MAX {
                    if brief {
                        self.brief_close(now);
                    } else {
                        let conf = self.ahead_conf();
                        self.stripe_close(open_first, now, conf);
                    }
                    return (None, 0);
                }
                return (Some(open_first), len);
            }
            if brief {
                self.open_brief = None;
            } else {
                self.open = None;
            }
        }
        (None, 0)
    }

    fn member_flags(frames: &[SentFrame]) -> (bool, bool, bool) {
        let mut is = false;
        let mut must = false;
        let mut has_dg = false;
        for f in frames {
            if f.frame_type != StreamFrameType::Ping {
                is = true;
                if f.frame_type == StreamFrameType::Datagram {
                    has_dg = true;
                } else {
                    must = true;
                }
            }
        }
        (is, must, is && has_dg && !must)
    }

    #[allow(clippy::too_many_arguments)]
    fn stripe_add(
        &mut self,
        of: Option<u64>,
        pn: u64,
        on_path: u8,
        brief: bool,
        now: Instant,
        own_bytes: Vec<u8>,
        frames: &[SentFrame],
        must: bool,
    ) {
        let first = match of {
            Some(f) => f,
            None => {
                self.stripes.push_back(Stripe::new_on(pn, on_path, brief, now));
                if brief {
                    self.open_brief = Some(pn);
                } else {
                    self.open = Some(pn);
                }
                self.live += 1;
                pn
            }
        };
        self.last_member = pn;
        let ackables: Vec<AckableFrame> = frames
            .iter()
            .filter(|f| {
                matches!(
                    f.frame_type,
                    StreamFrameType::Stream | StreamFrameType::Open | StreamFrameType::Reset
                )
            })
            .map(|f| AckableFrame {
                frame_type: f.frame_type as u8,
                id: f.id,
                len: f.len,
                fin: f.fin,
            })
            .collect();
        let raw_len = own_bytes.len();
        let mut brief_began = None;
        if let Some(idx) = self.find_stripe_idx(first) {
            let s = &mut self.stripes[idx];
            s.size += raw_len;
            s.longest = s.longest.max(raw_len);
            s.members.push(StripeMember {
                pn,
                b: Some(own_bytes),
                frames: ackables,
                in_far: false,
            });
            s.k = s.members.len();
            s.span = pn - s.first;
            s.fly += 1;
            if must {
                s.must += 1;
            }
            if self.burst_left > 0 {
                s.burst_rate = self.burst_rate;
            }
            if brief {
                brief_began = Some(s.began);
            }
        }
        if let Some(began) = brief_began {
            let end = self.brief_end_for(began, now);
            if end <= now {
                self.brief_close(now);
            } else {
                self.brief_due = Some(end);
            }
        }
        if !brief {
            self.quiet_due = None;
            self.quiet_done = false;
        }
    }

    fn brief_end_for(&mut self, began: Instant, now: Instant) -> Instant {
        let gap = match self.brief_at {
            Some(prev) => now.saturating_duration_since(prev).min(BRIEF_SPAN),
            None => BRIEF_SPAN,
        };
        self.brief_at = Some(now);
        self.brief_gap = gap.max(self.brief_gap.saturating_sub(self.brief_gap / 16));
        let end = began + BRIEF_SPAN;
        if self.brief_gap >= BRIEF_SPAN || now + self.brief_gap > end {
            return now;
        }
        let quiet = now + 2 * self.brief_gap;
        if quiet < end {
            quiet
        } else {
            end
        }
    }

    fn brief_close(&mut self, now: Instant) {
        let Some(first) = self.open_brief.take() else {
            return;
        };
        self.brief_due = None;
        let mp = (self.cfg.max_packet)();
        let is_312 = self.reads_312();
        if let Some(idx) = self.find_stripe_idx(first) {
            let s = &mut self.stripes[idx];
            s.uncut = is_312 && s.longest + REPAIR_HEADER <= (mp * 7) / 8;
            s.tail = true;
        }
        self.stripe_close(first, now, CERTAIN);
    }

    fn brief_timer(&mut self, now: Instant) {
        if let Some(due) = self.brief_due {
            if now >= due {
                self.brief_close(now);
            }
        }
        let expired: Vec<u64> = self
            .stripes
            .iter()
            .filter(|s| {
                s.brief
                    && !s.done
                    && self.open_brief != Some(s.first)
                    && s.must == 0
                    && now.saturating_duration_since(s.began) > DATAGRAM_LIFE
            })
            .map(|s| s.first)
            .collect();
        for first in expired {
            if let Some(idx) = self.find_stripe_idx(first) {
                let s = &mut self.stripes[idx];
                s.must = 0;
                s.aim = 0.0;
                s.poke = 0;
            }
            self.touch(first);
        }
    }

    #[inline]
    fn stripe_size(&self) -> usize {
        (self.pv.bdp / self.pv.mss.max(1)).clamp(STRIPE_MIN, STRIPE_MAX)
    }

    fn stripe_full(&mut self, now: Instant) {
        if let Some(open_first) = self.open {
            if let Some(idx) = self.find_stripe_idx(open_first) {
                let len = self.stripes[idx].members.len();
                if len >= self.stripe_size() || (self.pn + 1 - open_first) >= MAX_STRIPE_SPAN {
                    let conf = self.ahead_conf();
                    self.stripe_close(open_first, now, conf);
                }
            }
        }
    }

    #[inline]
    fn ahead_conf(&self) -> f64 {
        if self.limited {
            SURE
        } else {
            BULK
        }
    }

    fn stripe_close(&mut self, first: u64, _now: Instant, conf: f64) {
        let Some(idx) = self.find_stripe_idx(first) else {
            return;
        };
        if self.stripes[idx].closed {
            return;
        }
        let mp = (self.cfg.max_packet)();
        if self.reads_312() && !self.stripes[idx].uncut {
            let longest = self.stripes[idx].longest;
            if longest > 0 && longest + REPAIR_HEADER <= (mp * 7) / 8 {
                self.stripes[idx].uncut = true;
            }
        }
        self.stripes[idx].closed = true;
        self.stripes_closed += 1;
        self.stripe_packets += self.stripes[idx].members.len() as u64;
        if self.open == Some(first) {
            self.open = None;
        }
        if self.open_brief == Some(first) {
            self.open_brief = None;
            self.brief_due = None;
        }
        if conf > 0.0 {
            self.stripe_ahead(first, conf);
        }
        self.touch(first);
    }

    fn stripe_ahead(&mut self, first: u64, conf: f64) {
        if !self.cfg.tail_repair {
            return;
        }
        let Some(idx) = self.find_stripe_idx(first) else {
            return;
        };
        if self.stripes[idx].done || self.stripes[idx].got == self.stripes[idx].k {
            return;
        }
        self.stripe_aim(first, conf, true);
    }

    fn stripe_aim(&mut self, first: u64, conf: f64, ahead: bool) {
        let Some(idx) = self.find_stripe_idx(first) else {
            return;
        };
        let s = &mut self.stripes[idx];
        if conf > s.aim {
            s.aim = conf;
            s.ahead = s.ahead || ahead;
        } else if !ahead || s.ahead {
            return;
        } else {
            s.ahead = true;
        }
        self.stripe_queue(first);
    }

    fn stripe_queue(&mut self, first: u64) {
        let Some(idx) = self.find_stripe_idx(first) else {
            return;
        };
        if self.stripes[idx].queued || self.stripes[idx].done {
            return;
        }
        self.stripes[idx].queued = true;
        let pos = self.supply.partition_point(|&f| f < first);
        self.supply.insert(pos, first);
    }

    fn stripe_wants(&mut self, first: u64) -> bool {
        let Some(idx) = self.find_stripe_idx(first) else {
            return false;
        };
        if self.stripes[idx].done {
            return false;
        }
        if self.stripes[idx].poke > 0 {
            return true;
        }
        let (aim, ahead, fly, rep_fly, members_len, tail, size, need, cut, brief) = {
            let s = &self.stripes[idx];
            (
                s.aim,
                s.ahead,
                s.fly,
                s.rep_fly,
                s.members.len(),
                s.tail,
                s.size,
                s.need(),
                s.cut(),
                s.brief,
            )
        };
        if aim > 0.0 && rep_fly < 4 * members_len + 8 {
            let srcs = if ahead { fly } else { 0 };
            let mut p = self
                .sizing()
                .sized(tail || size <= crate::stream::stripe::SMALL_STRIPE_BYTES);
            if aim < SURE && self.pv.loss_known {
                p = p.min(self.pv.loss_below);
            }
            let cov = if brief {
                let p_spell = p.max(self.spells.share());
                let q = p_spell.max(self.peer_again);
                covered_spells(p_spell, q, cut, need, srcs, rep_fly)
            } else {
                covered_cut(p, cut, need, srcs, rep_fly)
            };
            if cov < aim {
                return true;
            }
        }
        if let Some(i2) = self.find_stripe_idx(first) {
            self.stripes[i2].aim = 0.0;
            self.stripes[i2].ahead = false;
        }
        false
    }

    fn stripes_review(&mut self, now: Instant) {
        let mut i = 0usize;
        while i < self.touched.len() {
            let first = self.touched[i];
            i += 1;
            if let Some(idx) = self.find_stripe_idx(first) {
                self.stripes[idx].touched = false;
                self.stripe_review(first, now);
            }
        }
        self.touched.clear();
    }

    fn stripe_review(&mut self, first: u64, now: Instant) {
        let Some(idx) = self.find_stripe_idx(first) else {
            return;
        };
        if self.stripes[idx].done {
            return;
        }
        if self.stripes[idx].settled() {
            self.stripe_done(first);
            if self.live == 0 && self.peer_mark <= self.last_member {
                self.mark_due = Some(now + MARK_DELAY);
            }
            return;
        }
        if self.stripes[idx].must == 0 || self.stripes[idx].missing() == 0 {
            return;
        }
        if !self.stripes[idx].closed {
            self.stripe_close(first, now, 0.0);
        }
        let Some(idx2) = self.find_stripe_idx(first) else {
            return;
        };
        let need = self.stripes[idx2].need();
        if need <= 0 {
            let s = &mut self.stripes[idx2];
            if s.rep_fly == 0 && s.fly == 0 && s.aim == 0.0 && s.poke == 0 {
                s.poke = 1;
                self.stripe_queue(first);
            }
            return;
        }
        let conf = self.stripes[idx2].sure_conf();
        let aim = self.stripes[idx2].aim;
        let rep_fly = self.stripes[idx2].rep_fly;
        let cut = self.stripes[idx2].cut();
        let p = self.sizing().sized(false);
        if aim < conf && covered_cut(p, cut, need, 0, rep_fly) < 1.0 - conf {
            self.stripe_aim(first, conf, false);
        }
    }

    fn stripe_done(&mut self, first: u64) {
        let mut to_ack = Vec::new();
        if let Some(idx) = self.find_stripe_idx(first) {
            let s = &mut self.stripes[idx];
            if !s.done {
                if s.closed && s.missing() == 0 {
                    for m in &mut s.members {
                        if !m.in_far {
                            m.in_far = true;
                            to_ack.extend_from_slice(&m.frames);
                        }
                    }
                }
                s.done = true;
                self.live = self.live.saturating_sub(1);
                s.aim = 0.0;
                s.poke = 0;
                s.members.clear();
                s.reps.clear();
                s.block = None;
            }
        }
        for af in to_ack {
            self.on_frame_acked(af);
        }
    }

    fn stripe_owing(&mut self) -> Option<u64> {
        while let Some(&first) = self.supply.first() {
            if self.stripe_wants(first) {
                return Some(first);
            }
            self.supply.remove(0);
            if let Some(idx) = self.find_stripe_idx(first) {
                self.stripes[idx].queued = false;
            }
            self.touch(first);
        }
        None
    }

    fn stripe_probe(&mut self, now: Instant) -> Option<u64> {
        let mut target_first = None;
        for s in &self.stripes {
            if s.done || s.must == 0 || s.got == s.k {
                continue;
            }
            target_first = Some(s.first);
            break;
        }
        let first = target_first?;
        let closed = self
            .find_stripe_idx(first)
            .is_some_and(|i| self.stripes[i].closed);
        if !closed {
            self.stripe_close(first, now, 0.0);
        }
        let p = self.sizing().sized(true);
        if let Some(idx) = self.find_stripe_idx(first) {
            let s = &mut self.stripes[idx];
            if s.poke == 0 {
                let sure_c = s.sure_conf();
                let cut = s.cut();
                s.poke = 4;
                while s.poke < 16 && covered_cut(p, cut, cut as isize, 0, s.poke) < sure_c {
                    s.poke += 1;
                }
            }
        }
        self.stripe_queue(first);
        Some(first)
    }

    #[allow(clippy::type_complexity)]
    fn stripe_repair(
        &mut self,
        first: u64,
    ) -> Option<(u64, u64, usize, bool, bool, usize, f64, u32, Vec<u8>)> {
        let idx = self.find_stripe_idx(first)?;
        let mut newly_built = false;
        {
            let s = &mut self.stripes[idx];
            if s.block.is_none() {
                if s.uncut {
                    let whole: Vec<Vec<u8>> = s
                        .members
                        .iter_mut()
                        .map(|m| m.b.take().unwrap_or_default())
                        .collect();
                    s.block = Some(FECBlock::new(&whole));
                } else {
                    let mut halves: Vec<Vec<u8>> = Vec::with_capacity(2 * s.members.len());
                    for m in &mut s.members {
                        let raw = m.b.take().unwrap_or_default();
                        let h = raw.len().div_ceil(2);
                        halves.push(raw[..h].to_vec());
                        halves.push(raw[h..].to_vec());
                    }
                    s.block = Some(FECBlock::new(&halves));
                }
                newly_built = true;
            }
        }
        if newly_built {
            self.repaired += 1;
        }
        let s = &mut self.stripes[idx];
        let r_idx = s.next_r;
        let (seed, sym) = s.block.as_ref()?.repair(r_idx);
        s.next_r += 1;
        Some((
            s.first,
            s.span,
            s.k,
            s.brief,
            s.uncut,
            r_idx,
            s.burst_rate,
            seed,
            sym,
        ))
    }

    fn quiet(&mut self, now: Instant, held: bool) {
        if self.quiet_done || self.stripes.is_empty() {
            return;
        }
        if self.quiet_due.is_none() {
            self.quiet_due = Some(now + STRIPE_QUIET);
            self.quiet_held = held;
        } else if !held {
            self.quiet_held = false;
        }
    }

    fn quiet_timer(&mut self, now: Instant) {
        let Some(due) = self.quiet_due else {
            return;
        };
        if now < due {
            return;
        }
        self.quiet_due = None;
        self.quiet_done = true;
        let open_first = self.open;
        if let Some(of) = open_first {
            self.stripe_close(of, now, 0.0);
        }
        if self.quiet_held {
            if let Some(of) = open_first {
                let conf = self.ahead_conf();
                self.stripe_ahead(of, conf);
                if let Some(idx) = self.find_stripe_idx(of) {
                    self.stripes[idx].tail = true;
                }
            }
            return;
        }
        let closed_list: Vec<(u64, f64)> = self
            .stripes
            .iter()
            .filter(|s| !s.done && s.closed)
            .map(|s| (s.first, s.sure_conf()))
            .collect();
        for (first, conf) in closed_list {
            self.stripe_ahead(first, conf);
            if let Some(idx) = self.find_stripe_idx(first) {
                self.stripes[idx].tail = true;
            }
            self.touch(first);
        }
    }

    // MARK: - AckFreq, PTO & Timers (`conn.go:1061-1178`)

    fn queue_ack_frequency(&mut self) {
        let mp = (self.cfg.max_packet)();
        if self.pv.srtt.is_zero() || mp < Self::MIN_PACKET_BYTES {
            return;
        }
        let every = (self.pv.window / (4 * mp)).clamp(1, Self::ACK_EVERY);
        let max_ack_d = Duration::from_secs_f64(self.cfg.max_ack_delay_s.max(0.001));
        let delay = (self.pv.srtt / 4).clamp(Duration::from_millis(1), max_ack_d);
        if every == self.af_thresh
            && delay > (self.af_delay * 3) / 4
            && delay < (self.af_delay * 5) / 4
        {
            return;
        }
        self.af_seq += 1;
        self.af_thresh = every;
        self.af_delay = delay;
        self.ctrl.push_back(CtrlFrame {
            frame_type: StreamFrameType::AckFreq,
            id: self.af_seq,
            max: every as u64,
            off: delay.as_micros() as u64,
            code: 0,
        });
    }

    fn pto(&self) -> Duration {
        let (srtt, mut v) = if self.pv.srtt.is_zero() {
            let init = Duration::from_secs_f64(self.cfg.initial_rtt_s.max(0.020));
            (init, init / 2)
        } else {
            (self.pv.srtt, self.pv.rttvar)
        };
        if 4 * v < Duration::from_millis(1) {
            v = Duration::from_micros(250);
        }
        let max_ack_d = Duration::from_secs_f64(self.cfg.max_ack_delay_s.max(0.001));
        let base = srtt + 4 * v + max_ack_d;
        base.saturating_mul(1u32 << self.pto_count.min(10))
    }

    fn keeps_alive(&self) -> bool {
        if self.cfg.keepalive_s <= 0.0 || self.listed != 0 {
            return false;
        }
        !self.shared.lock().streams.is_empty()
    }

    fn on_timers(&mut self, now: Instant) {
        if self.cfg.idle_timeout_s > 0.0
            && now.saturating_duration_since(self.last_recv)
                > Duration::from_secs_f64(self.cfg.idle_timeout_s)
        {
            self.log_msg(format!(
                "stream: idle timeout ({:.0}s) exceeded; closing",
                self.cfg.idle_timeout_s
            ));
            self.close_conn();
            return;
        }
        if self.keeps_alive()
            && !self.ping_due
            && now.saturating_duration_since(self.last_send_at)
                >= Duration::from_secs_f64(self.cfg.keepalive_s)
        {
            self.ping_due = true;
        }
        if self.listed > 0 {
            if let Some(le) = self.last_eliciting {
                if now >= le + self.pto() {
                    self.pto_count = (self.pto_count + 1).min(10);
                    self.pto_total += 1;
                    self.probes_due = Self::MAX_PTO_PROBES;
                    self.last_eliciting = Some(now);
                }
            }
        }
        if let Some(due) = self.ack_due {
            if now >= due {
                self.ack_now = true;
            }
        }
        let rtt = self.rtt();
        if let Some(due) = self.arr.settle_due() {
            if now >= due && self.arr.settle_with_trip(now, rtt) {
                self.ack_now = true;
                self.news = true;
            }
        }
        self.quiet_timer(now);
        self.brief_timer(now);
        self.mark_timer(now);
    }

    fn next_deadline(&self, now: Instant) -> Option<Duration> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |opt: Option<Instant>| {
            if let Some(t) = opt {
                earliest = Some(match earliest {
                    Some(cur) if cur <= t => cur,
                    _ => t,
                });
            }
        };

        consider(self.ack_due);
        consider(self.arr.settle_due());
        if self.cfg.idle_timeout_s > 0.0 {
            consider(Some(
                self.last_recv
                    + Duration::from_secs_f64(self.cfg.idle_timeout_s)
                    + Duration::from_millis(1),
            ));
        }
        if self.keeps_alive() {
            consider(Some(
                self.last_send_at + Duration::from_secs_f64(self.cfg.keepalive_s),
            ));
        }
        consider(self.quiet_due);
        consider(self.brief_due);
        consider(self.mark_due);
        if self.listed > 0 {
            if let Some(le) = self.last_eliciting {
                consider(Some(le + self.pto()));
            }
        }
        let mp = (self.cfg.max_packet)();
        if self.want_send() && self.window_open(mp) {
            consider(Some(self.pace_wake()));
        }

        earliest.map(|t| {
            let mut d = t.saturating_duration_since(now);
            if mp < Self::MIN_PACKET_BYTES && d < Self::NO_PACKET_POLL {
                d = Self::NO_PACKET_POLL;
            }
            d
        })
    }

    // MARK: - Sending, Pacing Quantum & Batching (`conn.go:1181-1660`)

    fn window_open(&self, size: usize) -> bool {
        let mut w = self.pv.window;
        if let Some(&sup_first) = self.supply.first() {
            if !self.pv.probe_rtt
                && self
                    .find_stripe_idx(sup_first)
                    .is_some_and(|i| self.stripes[i].tail)
            {
                w = w.saturating_mul(2);
            }
        }
        self.pv.in_flight + size + self.cfg.overhead <= w
    }

    #[inline]
    fn credit_left(&self) -> u64 {
        self.conn_peer_max
            .saturating_sub(self.conn_sent.min(self.conn_peer_max))
    }

    #[inline]
    fn free(&self) -> u64 {
        let held = self
            .conn_recvd
            .saturating_sub(self.conn_consumed.min(self.conn_recvd));
        self.cfg
            .conn_window
            .saturating_sub(held.min(self.cfg.conn_window))
    }

    fn reporting(&self) {
        if let Some(ref cb) = self.cfg.reporting {
            if self.ack_now || self.ack_due.is_some() {
                cb(self.repeating && !self.news);
            }
        }
    }

    fn has_unsent(&self) -> bool {
        if !self.supply.is_empty() {
            return true;
        }
        let streams: Vec<TsubasaStream> = {
            let sh = self.shared.lock();
            if !sh.dg_out.is_empty() {
                return true;
            }
            sh.streams.values().cloned().collect()
        };
        for s in streams {
            let st = s.inner.state.lock();
            if !st.reset_sent && !st.reset_recv && st.send_next < st.fin_off() {
                return true;
            }
        }
        false
    }

    fn want_send(&self) -> bool {
        if !self.ctrl.is_empty()
            || self.probes_due > 0
            || self.ping_due
            || !self.supply.is_empty()
        {
            return true;
        }
        let streams: Vec<TsubasaStream> = {
            let sh = self.shared.lock();
            if !sh.dg_out.is_empty() {
                return true;
            }
            sh.streams.values().cloned().collect()
        };
        let left = self.credit_left();
        for s in streams {
            let st = s.inner.state.lock();
            if st.has_sendable(s.inner.local, left) {
                return true;
            }
        }
        false
    }

    #[inline]
    fn pace_may_send(&self, now: Instant) -> bool {
        self.next_send <= now + 2 * Self::PACING_QUANTUM
    }

    #[inline]
    fn pace_wake(&self) -> Instant {
        self.next_send
            .checked_sub(Self::PACING_QUANTUM)
            .unwrap_or(self.next_send)
    }

    fn send_all(&mut self, mut now: Instant) {
        self.queue_window_updates(now);
        self.queue_ack_frequency();
        self.stripes_review(now);

        if self.backlog == 0 && self.listed > 0 {
            self.quiet(now, false);
            self.haste.end(&self.pv);
        }
        if self.listed == 0
            && self.backlog > 0
            && self.backlog <= Self::MAX_SHORT_BURST
            && self.burst_left <= 0
        {
            let srtt_s = self.rtt().as_secs_f64();
            let first_rate = (self.backlog as f64) / (srtt_s / 4.0).max(0.000_250);
            self.burst_left = self.backlog as isize;
            if self.reads_312() {
                self.haste.begin(self.pv.pacing, first_rate, now);
                self.burst_rate = self.haste.pace;
            } else {
                self.burst_rate = first_rate;
            }
        }

        let mp_init = (self.cfg.max_packet)();
        let waiting = self
            .backlog
            .saturating_add((self.supply.len() as u64).saturating_mul(mp_init as u64));
        self.limited = self.path.offer(waiting.min(1 << 30) as isize, now);

        for _ in 0..1024 {
            // Contract: notify link `report_now(again)` BEFORE reading `max_packet()` so 41B is reserved.
            self.reporting();
            let mp = (self.cfg.max_packet)();
            if mp < Self::MIN_PACKET_BYTES {
                break;
            }
            let probe = self.probes_due > 0;
            let cwnd_ok = self.window_open(mp);
            if !probe && !(cwnd_ok && self.pace_may_send(now)) {
                if self.ack_now {
                    self.send_packet(now, mp, false);
                }
                if !self.want_send() {
                    self.quiet(now, false);
                } else if !cwnd_ok {
                    self.quiet(now, true);
                } else if self.held_at.is_none() {
                    self.held_at = Some(now);
                }
                break;
            }
            let (sent, eliciting) = self.send_packet(now, mp, true);
            if !sent {
                if cwnd_ok && !self.has_unsent() {
                    self.path.dry();
                    self.limited = true;
                    self.quiet(now, false);
                }
                break;
            }
            if probe && eliciting {
                self.probes_due = self.probes_due.saturating_sub(1);
            }
            if !eliciting {
                break;
            }
            if let Some(held) = self.held_at.take() {
                self.path.gap(now.saturating_duration_since(held));
            }
            now = Instant::now();
        }

        self.flush(now);
        self.wake_writers();
    }

    fn datagram_head(&self) -> usize {
        let sh = self.shared.lock();
        let Some(d) = sh.dg_out.front() else {
            return 0;
        };
        1 + StreamWireCodec::uv_len(d.stream_id)
            + StreamWireCodec::uv_len(d.data.len() as u64)
            + d.data.len()
    }

    fn send_packet(&mut self, now: Instant, max_packet: usize, mut with_data: bool) -> (bool, bool) {
        self.stripe_full(now);
        self.pn += 1;
        let pn = self.pn;
        self.new_data = false;
        let mark = self.watermark(pn);
        self.head_len = StreamWireCodec::uv_len(pn) + StreamWireCodec::uv_len(pn - mark);

        let mut rep_info: Option<(u64, u64, usize, bool, bool, usize, f64, u32, Vec<u8>)> = None;
        if with_data {
            let mut rep_first = self.stripe_owing();
            if rep_first.is_none() && self.probes_due > 0 {
                rep_first = self.stripe_probe(now);
            }
            if let Some(rf) = rep_first {
                rep_info = self.stripe_repair(rf);
            }
        }

        let need = if with_data && rep_info.is_none() {
            self.datagram_head()
        } else {
            0
        };

        let head_len = self.head_len;
        let before = |n: usize| -> usize { 1 + StreamWireCodec::uv_len(n as u64) + n + head_len };

        let mut reports = Vec::new();
        let mut has_ack = false;
        let ack_rides = !self.ack_now;
        if (self.ack_now || (self.ack_due.is_some() && with_data)) && self.arr.top_at.is_some() {
            let mut ack = Vec::with_capacity(64);
            self.append_report(&mut ack, now);
            let n = before(ack.len());
            let rep_overflow = rep_info
                .as_ref()
                .is_some_and(|(_, _, _, _, _, _, _, _, sym)| {
                    n + REPAIR_HEADER + sym.len() > max_packet
                });
            let dg_overflow = need > 0 && n + need > max_packet.saturating_sub(MEMBER_ROOM);
            if rep_overflow || dg_overflow {
                if self.ack_now {
                    if let Some((rf, _, _, _, _, _, _, _, _)) = rep_info.take() {
                        if let Some(idx) = self.find_stripe_idx(rf) {
                            self.stripes[idx].next_r = self.stripes[idx].next_r.saturating_sub(1);
                        }
                    }
                    with_data = false;
                    reports = ack;
                    has_ack = true;
                }
            } else {
                reports = ack;
                has_ack = true;
            }
        }

        let is_interactive = rep_info.is_some() || need > 0 || self.backlog <= (max_packet as u64) * 4;
        let (send_path, lane_yield) = self.pick_send_lane(now, max_packet, is_interactive);

        let mut b = Vec::with_capacity(max_packet);
        StreamWireCodec::report_part(&mut b, &reports);
        let own = b.len();
        StreamWireCodec::append_uvarint(&mut b, pn);
        StreamWireCodec::append_uvarint(&mut b, pn - mark);

        let mut frames = Vec::new();
        let mut of_stripe: Option<u64> = None;
        let mut is_member = false;
        let mut is_brief = false;
        let mut must = false;
        let mut last_stream: Option<(usize, u64, u64, bool, usize)> = None;

        if let Some((r_first, r_span, r_k, r_brief, r_uncut, r_idx, _, seed, ref sym)) = rep_info {
            let back = pn.saturating_sub(r_first);
            if self.reads_312()
                && back <= 0x00FF_FFFF
                && r_span <= 0xFFFF
                && (1..=256).contains(&r_k)
                && r_idx <= 0xFFFF
            {
                StreamWireCodec::append_last_repair(
                    &mut b, back, r_span, r_k, r_brief, r_uncut, r_idx, sym,
                );
            } else if self.reads_312() && (r_brief || r_uncut) {
                StreamWireCodec::append_repair_ex(
                    &mut b, r_first, r_span, r_k, r_brief, r_uncut, r_idx, sym,
                );
            } else {
                StreamWireCodec::append_repair(&mut b, r_first, r_span, r_k, seed, sym);
            }
            frames.push(SentFrame::new(StreamFrameType::Repair));
        } else if with_data {
            let fill_cap = max_packet.saturating_sub(MEMBER_ROOM);
            self.fill(&mut b, fill_cap, &mut frames, &mut last_stream);
            if frames.is_empty() && (self.ping_due || self.probes_due > 0) {
                StreamWireCodec::append_ping(&mut b);
                frames.push(SentFrame::new(StreamFrameType::Ping));
            }
            let (im, m, brief_dg) = Self::member_flags(&frames);
            is_member = im;
            must = m;
            is_brief = brief_dg && self.reads_312();
            if is_member {
                let (of, index) = self.stripe_for(pn, send_path, is_brief, now);
                of_stripe = of;
                let first = of.unwrap_or(pn);
                let off_from_first = pn - first;
                if self.reads_312()
                    && index <= 255
                    && off_from_first <= 0xFFFF
                    && frames.last().is_some_and(|f| f.frame_type == StreamFrameType::Stream)
                {
                    if let Some((frame_start, sid, soff, sfin, data_start)) = last_stream {
                        let payload = b[data_start..].to_vec();
                        b.truncate(frame_start);
                        let at = StreamWireCodec::append_last(&mut b, sid, soff, sfin);
                        b.extend_from_slice(&payload);
                        StreamWireCodec::end_last(&mut b, at, index, is_brief, off_from_first);
                    } else {
                        StreamWireCodec::append_member_ex(&mut b, index, is_brief, off_from_first);
                    }
                } else {
                    StreamWireCodec::append_member_ex(&mut b, index, is_brief, off_from_first);
                }
            }
        }

        if frames.is_empty() && (!has_ack || ack_rides) {
            self.pn -= 1;
            return (false, false);
        }
        if has_ack {
            self.ack_now = false;
            self.ack_due = None;
            self.elicited_no_ack = 0;
            self.reports_sent(now);
        }
        if frames.is_empty() {
            // Report-only packet: unnumbered, filler=true.
            self.pn -= 1;
            b.truncate(own);
            self.emit(now, send_path, b, true);
            return (true, false);
        }

        let pkt_len = b.len();
        let own_bytes = if is_member && rep_info.is_none() {
            Some(b[own..].to_vec())
        } else {
            None
        };
        let carries = rep_info.is_some()
            || frames.iter().any(|f| {
                matches!(
                    f.frame_type,
                    StreamFrameType::Stream | StreamFrameType::Datagram
                )
            });
        self.emit(now, send_path, b, !carries);

        self.ping_due = false;
        self.last_send_at = now;

        let sp = SentPacket {
            pn,
            size: pkt_len,
            mark,
            on_path: send_path,
        };

        let mut rep_burst_rate = 0.0;
        if let Some((r_first, _, _, _, _, _, r_br, _, _)) = rep_info {
            rep_burst_rate = r_br;
            if let Some(idx) = self.find_stripe_idx(r_first) {
                let s = &mut self.stripes[idx];
                s.reps.push(pn);
                s.rep_paths.push(send_path);
                s.poke = s.poke.saturating_sub(1);
                s.rep_fly += 1;
            }
            self.repairs_sent += 1;
        } else if let Some(ob) = own_bytes {
            self.stripe_add(of_stripe, pn, send_path, is_brief, now, ob, &frames, must);
        }

        self.unacked.push_back(sp);
        self.listed += pkt_len;
        let wire = pkt_len + self.cfg.overhead;
        self.pv.in_flight += wire;
        self.haste.sent(wire, rep_info.is_none() && carries, now);
        self.last_eliciting = Some(now);

        let mut rate = self.pv.pacing * lane_yield;
        if self.burst_left > 0 {
            rate = rate.max(self.burst_rate);
            self.burst_left -= pkt_len as isize;
            if self.burst_left <= 0 {
                self.haste.end(&self.pv);
            }
        } else if rep_burst_rate > 0.0 {
            rate = rate.max(rep_burst_rate);
        }
        if rate > 0.0 {
            let gap = Duration::from_secs_f64((wire as f64) / rate);
            if let Some(floor) = now.checked_sub(Duration::from_millis(2)) {
                if self.next_send < floor {
                    self.next_send = floor;
                }
            }
            self.next_send += gap;
            if let Some(l) = self.lanes.iter_mut().find(|l| l.id == send_path) {
                l.pv.in_flight += wire;
                if let Some(floor) = now.checked_sub(Duration::from_millis(2)) {
                    if l.next_send < floor {
                        l.next_send = floor;
                    }
                }
                l.next_send += gap;
            }
        }
        (true, true)
    }

    fn emit(&mut self, now: Instant, path: u8, pkt: Vec<u8>, filler: bool) {
        self.sent_bytes = self.sent_bytes.wrapping_add(pkt.len() as u64);
        self.sent_packets = self.sent_packets.wrapping_add(1);
        self.outq.push(pkt);
        self.out_filler.push(filler);
        self.out_path.push(path);
        if self.outq.len() >= Self::MAX_BATCH {
            self.flush(now);
        }
    }

    fn flush(&mut self, now: Instant) {
        if self.outq.is_empty() {
            return;
        }
        self.flushes = self.flushes.wrapping_add(1);
        let multi_path_send = self.cfg.send_on_path.is_some()
            && self.out_path.iter().any(|&p| p != 0);
        if multi_path_send {
            let send_on = self.cfg.send_on_path.as_ref().unwrap();
            let mut failed = 0usize;
            for ((pkt, &filler), &path) in self
                .outq
                .iter()
                .zip(self.out_filler.iter())
                .zip(self.out_path.iter())
            {
                if !send_on(path, pkt, filler) {
                    failed += 1;
                }
            }
            if failed > 0 {
                self.note_send_failed(now, failed);
            }
        } else if let Some(ref batch_fn) = self.cfg.send_batch {
            if !batch_fn(&self.outq, &self.out_filler) {
                self.note_send_failed(now, self.outq.len());
            }
        } else {
            let mut failed = 0usize;
            for (pkt, &filler) in self.outq.iter().zip(self.out_filler.iter()) {
                if !(self.cfg.send)(pkt, filler) {
                    failed += 1;
                }
            }
            if failed > 0 {
                self.note_send_failed(now, failed);
            }
        }
        self.outq.clear();
        self.out_filler.clear();
        self.out_path.clear();
    }

    fn note_send_failed(&mut self, now: Instant, n: usize) {
        self.send_err_count += n;
        let should_log = self
            .send_err_at
            .map_or(true, |at| now.saturating_duration_since(at) >= Duration::from_secs(10));
        if should_log {
            self.log_msg(format!(
                "stream: {} send(s) failed over last 10s",
                self.send_err_count
            ));
            self.send_err_at = Some(now);
            self.send_err_count = 0;
        }
    }

    fn wake_writers(&mut self) {
        let mut observers = Vec::new();
        for s in self.fed.drain(..) {
            let obs = {
                let mut st = s.inner.state.lock();
                st.fed = false;
                s.inner.cond.notify_all();
                s.inner.write_notify.notify_waiters();
                st.observer.clone()
            };
            if let Some(cb) = obs {
                observers.push(cb);
            }
        }
        for cb in observers {
            cb();
        }
    }

    fn queue_window_updates(&mut self, now: Instant) {
        self.backlog = 0;
        let rtt = self.rtt();
        let renew = (self.free() / CREDIT_STEP).max(1);
        let mp = (self.cfg.max_packet)().max(1200);
        let streams: Vec<TsubasaStream> = {
            let sh = self.shared.lock();
            sh.streams.values().cloned().collect()
        };
        let mut consumed = 0u64;
        let mut resets = Vec::new();
        for s in streams {
            let mut st = s.inner.state.lock();
            if st.want_reset && !st.reset_sent {
                resets.push((s.clone(), st.reset_code));
            }
            consumed = consumed.wrapping_add(st.consumed_total());
            if !st.reset_sent && !st.reset_recv {
                self.backlog = self.backlog.saturating_add(st.fin_off() - st.send_next);
            }
            st.reader_pace(now, rtt, self.cfg.stream_window);
            st.step = renew;
            let win = st.window(self.cfg.stream_window, s.inner.stream_top, mp);
            let limit = st.recv_limit(self.cfg.stream_window, s.inner.stream_top, mp);
            let kept = st.kept();
            if !st.fin_recv
                && !st.reset_recv
                && !st.reset_sent
                && (limit >= st.recv_max.saturating_add(win / WINDOW_STEP)
                    || kept >= st.said.saturating_add(st.step))
            {
                st.recv_max = st.recv_max.max(limit);
                st.said = kept;
                self.ctrl.push_back(CtrlFrame {
                    frame_type: StreamFrameType::MaxData,
                    id: s.inner.id,
                    max: st.recv_max,
                    off: 0,
                    code: 0,
                });
            }
        }
        for (s, code) in resets {
            self.reset_stream(&s, code);
        }
        {
            let sh = self.shared.lock();
            for d in &sh.dg_out {
                self.backlog = self.backlog.saturating_add(d.data.len() as u64);
            }
        }
        self.conn_consumed = self.conn_consumed_base.wrapping_add(consumed);
        let conn_step = (self.free() / CREDIT_STEP).max(1);
        let next = self.conn_consumed.saturating_add(self.cfg.conn_window);
        if next >= self.conn_recv_max.saturating_add(conn_step) {
            self.conn_recv_max = next;
            self.ctrl.push_back(CtrlFrame {
                frame_type: StreamFrameType::MaxData,
                id: 0,
                max: self.conn_recv_max,
                off: 0,
                code: 0,
            });
        }
    }

    fn fill(
        &mut self,
        b: &mut Vec<u8>,
        max_packet: usize,
        frames: &mut Vec<SentFrame>,
        last_stream: &mut Option<(usize, u64, u64, bool, usize)>,
    ) {
        if self.windows_due {
            let saved = b.len();
            StreamWireCodec::append_windows(b, self.cfg.stream_window, self.cfg.conn_window);
            if b.len() <= max_packet {
                frames.push(SentFrame::new(StreamFrameType::Windows));
                self.windows_due = false;
            } else {
                b.truncate(saved);
            }
        }

        while let Some(&f) = self.ctrl.front() {
            let saved = b.len();
            match f.frame_type {
                StreamFrameType::MaxData => {
                    StreamWireCodec::append_max_data(b, f.id, f.max);
                }
                StreamFrameType::Reset => {
                    StreamWireCodec::append_reset(b, f.id, f.code);
                }
                StreamFrameType::AckFreq => {
                    StreamWireCodec::append_ack_freq(b, f.id, f.max, f.off);
                }
                _ => {}
            }
            if b.len() > max_packet {
                b.truncate(saved);
                break;
            }
            let mut sf = SentFrame::new(f.frame_type);
            sf.id = f.id;
            sf.max = f.max;
            sf.off = f.off;
            sf.code = f.code;
            frames.push(sf);
            self.ctrl.pop_front();
        }

        let before_dg = frames.len();
        self.fill_datagrams(b, max_packet, frames);
        // Under v312, keep datagram packets in brief stripes separate from bulk stream bytes.
        if self.reads_312() && frames.len() > before_dg {
            return;
        }

        let mut streams: Vec<TsubasaStream> = {
            let sh = self.shared.lock();
            sh.streams.values().cloned().collect()
        };
        if streams.is_empty() {
            return;
        }
        streams.sort_unstable_by_key(|s| s.inner.id);
        let n = streams.len();
        for k in 0..n {
            if b.len() + STREAM_FRAME_OVERHEAD >= max_packet {
                return;
            }
            let s = &streams[((self.pn as usize) + k) % n];
            self.fill_stream(s, b, max_packet, frames, last_stream);
        }
    }

    fn fill_datagrams(&mut self, b: &mut Vec<u8>, max_packet: usize, frames: &mut Vec<SentFrame>) {
        let mut sh = self.shared.lock();
        if sh.dg_out.is_empty() {
            return;
        }
        let now = Instant::now();
        while let Some(front) = sh.dg_out.front() {
            if now.saturating_duration_since(front.at) > DATAGRAM_MAX_AGE {
                sh.dg_out.pop_front();
                sh.dg_dropped += 1;
                continue;
            }
            let saved = b.len();
            StreamWireCodec::append_datagram(b, front.stream_id, &front.data);
            if b.len() > max_packet {
                let frame_len = b.len() - saved;
                b.truncate(saved);
                if self.head_len + frame_len > max_packet {
                    sh.dg_out.pop_front();
                    sh.dg_dropped += 1;
                    continue;
                }
                break;
            }
            let sid = front.stream_id;
            sh.dg_out.pop_front();
            sh.dg_sent += 1;
            let mut sf = SentFrame::new(StreamFrameType::Datagram);
            sf.id = sid;
            frames.push(sf);
            self.new_data = true;
        }
    }

    fn fill_stream(
        &mut self,
        s: &TsubasaStream,
        b: &mut Vec<u8>,
        max_packet: usize,
        frames: &mut Vec<SentFrame>,
        last_stream: &mut Option<(usize, u64, u64, bool, usize)>,
    ) {
        let mut st = s.inner.state.lock();
        if st.reset_sent || st.reset_recv {
            return;
        }
        if s.inner.local && !st.open_sent {
            let saved = b.len();
            StreamWireCodec::append_open(b, s.inner.id, &st.addr);
            if b.len() + STREAM_FRAME_OVERHEAD < max_packet {
                let mut sf = SentFrame::new(StreamFrameType::Open);
                sf.id = s.inner.id;
                frames.push(sf);
                st.open_sent = true;
                *last_stream = None;
            } else {
                b.truncate(saved);
                return;
            }
        }
        loop {
            if b.len() + STREAM_FRAME_OVERHEAD >= max_packet {
                return;
            }
            let room = max_packet - b.len() - STREAM_FRAME_OVERHEAD;
            let end = st.fin_off().min(st.send_limit(self.credit_left()));

            let (off, n, mut fin) = if st.send_next >= end {
                if st.write_closed && !st.fin_sent && st.send_next == st.fin_off() {
                    (st.send_next, 0u64, true)
                } else {
                    return;
                }
            } else {
                let take = (end - st.send_next).min(room as u64);
                self.conn_sent = self.conn_sent.wrapping_add(take);
                self.new_data = true;
                (st.send_next, take, false)
            };
            if st.write_closed && off + n == st.fin_off() {
                fin = true;
            }

            let frame_start = b.len();
            StreamWireCodec::append_stream_header(b, s.inner.id, off, n, fin);
            let data_start = b.len();
            if n > 0 {
                st.send_q.append_at(b, 0, n as usize);
                st.send_q.discard(n as usize);
                st.send_next = st.send_next.wrapping_add(n);
                st.unacked = st.unacked.wrapping_add(n);
                if !st.fed {
                    st.fed = true;
                    self.fed.push(s.clone());
                }
            }
            *last_stream = Some((frame_start, s.inner.id, off, fin, data_start));
            let mut sf = SentFrame::new(StreamFrameType::Stream);
            sf.id = s.inner.id;
            sf.off = off;
            sf.len = n;
            sf.fin = fin;
            frames.push(sf);
            if fin {
                st.fin_sent = true;
            }
            if n == 0 {
                return;
            }
        }
    }

    fn reset_stream(&mut self, s: &TsubasaStream, code: u8) {
        let already = {
            let mut st = s.inner.state.lock();
            let was = st.reset_sent;
            st.reset_sent = true;
            st.write_off_locked();
            was
        };
        if !already {
            self.ctrl.push_back(CtrlFrame {
                frame_type: StreamFrameType::Reset,
                id: s.inner.id,
                max: 0,
                off: 0,
                code,
            });
        }
        s.fail(StreamError::Reset(code));
    }

    fn reap(&mut self, now: Instant) {
        let mut sh = self.shared.lock();
        let mut to_remove = Vec::new();
        for (&id, s) in &sh.streams {
            let st = s.inner.state.lock();
            if st.finished() {
                to_remove.push((id, st.consumed_total(), st.recv_high));
            }
        }
        for (id, consumed, high) in to_remove {
            self.conn_consumed_base = self.conn_consumed_base.wrapping_add(consumed);
            sh.streams.remove(&id);
            self.forgotten.insert(id, GoneStream { at: now, high });
        }
        if self.forgotten.len() > 1024 {
            let max_age = Duration::from_secs(60);
            self.forgotten
                .retain(|_, g| now.saturating_duration_since(g.at) <= max_age);
        }
    }

    /// Takes data arriving for a forgotten stream past its last received offset
    /// as read, giving the connection's window back (`conn.go:1719`).
    fn late_data(&mut self, id: u64, end: u64) {
        if let Some(g) = self.forgotten.get_mut(&id) {
            if end > g.high {
                let delta = end - g.high;
                self.conn_consumed_base = self.conn_consumed_base.wrapping_add(delta);
                self.conn_recvd = self.conn_recvd.wrapping_add(delta);
                g.high = end;
            }
        }
    }

    fn publish(&self) {
        let v = &self.pv;
        let loss_rate = if v.loss_known { v.loss_below } else { -1.0 };
        self.loss_permille
            .store((self.loss.share * 1000.0) as u32, Ordering::Relaxed);

        let mut sh = self.shared.lock();
        sh.stats = StreamStats {
            srtt_ms: v.srtt.as_secs_f64() * 1000.0,
            min_rtt_ms: v.min_rtt.as_secs_f64() * 1000.0,
            bandwidth_bps: v.bandwidth,
            cwnd: v.window,
            inflight: v.in_flight,
            streams: sh.streams.len(),
            tail_repairs: self.repairs_sent,
            tail_rebuilt: self.rebuilt,
            repairs: self.repairs_sent,
            repaired: self.repaired,
            rebuilt: self.rebuilt,
            stripes: self.stripes_closed,
            stripe_packets: self.stripe_packets,
            repairs_in: self.repairs_in,
            repairs_late: self.repairs_late,
            repairs_over: self.repairs_over,
            lost: self.lost_count,
            ptos: self.pto_total,
            spurious: self.spurious,
            loss_rate,
            packet_loss: self.loss.share,
            pacing_rate_bps: v.pacing,
            loss_factor: v.loss_factor,
            knee_bps: v.knee,
            overdriven: v.overdriven,
            filled: v.filled,
            flushes: self.flushes,
            sent_bytes: self.sent_bytes,
            sent_packets: self.sent_packets,
            lost_bytes: self.lost_bytes,
            delivered_bytes: v.delivered,
            datagrams_sent: sh.dg_sent,
            datagrams_dropped: sh.dg_dropped,
            datagrams_recv: self.dg_recv,
            datagrams_overrun: self.dg_overrun,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::bbr::AckReport;
    use std::sync::atomic::AtomicU64;

    /// Lightweight bidirectional loopback wire with real `PathEstimator` accounting so unit tests
    /// exercise the exact Wire v2 `PathEstimator` <-> `StreamConn` contracts.
    struct LoopbackEnd {
        est: Arc<PathEstimator>,
        epoch: Instant,
        ctr: AtomicU64,
        recv_pkts: AtomicU64,
        recv_bytes: AtomicU64,
    }

    impl LoopbackEnd {
        fn new(epoch: Instant) -> Arc<Self> {
            Arc::new(Self {
                est: Arc::new(PathEstimator::new_at(epoch)),
                epoch,
                ctr: AtomicU64::new(0),
                recv_pkts: AtomicU64::new(0),
                recv_bytes: AtomicU64::new(0),
            })
        }

        fn record_send(&self, bytes: usize, filler: bool) -> u64 {
            let c = self.ctr.fetch_add(1, Ordering::Relaxed) + 1;
            self.est.on_send(c, bytes, Instant::now(), filler);
            c
        }

        fn record_deliver(&self, ctr: u64, bytes: usize, sender_est: &PathEstimator, sender_conn: &StreamConn) {
            let now = Instant::now();
            let pkts = self.recv_pkts.fetch_add(1, Ordering::Relaxed) + 1;
            let tot = self.recv_bytes.fetch_add(bytes as u64, Ordering::Relaxed) + bytes as u64;
            sender_est.on_ack(
                AckReport {
                    ctr,
                    number: ctr,
                    packets: pkts,
                    bytes: tot,
                    recv_at_micros: now.saturating_duration_since(self.epoch).as_micros() as u64,
                    hold_micros: 0,
                },
                now,
            );
            sender_conn.wake();
        }
    }

    #[test]
    fn stripe_recovery_under_25_percent_loss_and_zero_hz_idle_sleep() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let epoch = Instant::now();
            let cl_end = LoopbackEnd::new(epoch);
            let sv_end = LoopbackEnd::new(epoch);
            let (c2s_tx, mut c2s_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
            let (s2c_tx, mut s2c_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();

            let tx_count = Arc::new(AtomicU64::new(0));
            let rx_count = Arc::new(AtomicU64::new(0));
            let loss_active = Arc::new(std::sync::atomic::AtomicBool::new(true));

            let tx_c = Arc::clone(&tx_count);
            let cl_e_send = Arc::clone(&cl_end);
            let mut cl_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    tx_c.fetch_add(1, Ordering::Relaxed);
                    let ctr = cl_e_send.record_send(pkt.len(), filler);
                    c2s_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let cl_est = Arc::clone(&cl_end.est);
            cl_cfg.path = Arc::new(move || Arc::clone(&cl_est));
            cl_cfg.initial_rtt_s = 0.020;
            cl_cfg.keepalive_s = 20.0;

            let rx_c = Arc::clone(&rx_count);
            let sv_e_send = Arc::clone(&sv_end);
            let mut sv_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    rx_c.fetch_add(1, Ordering::Relaxed);
                    let ctr = sv_e_send.record_send(pkt.len(), filler);
                    s2c_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let sv_est = Arc::clone(&sv_end.est);
            sv_cfg.path = Arc::new(move || Arc::clone(&sv_est));
            sv_cfg.client = false;
            sv_cfg.initial_rtt_s = 0.020;
            sv_cfg.keepalive_s = 20.0;
            sv_cfg.stream_window = 4 << 20;
            sv_cfg.conn_window = 16 << 20;

            let cl = StreamConn::new(cl_cfg, &tokio::runtime::Handle::current());
            let sv = StreamConn::new(sv_cfg, &tokio::runtime::Handle::current());

            let sv_in = Arc::clone(&sv);
            let cl_ref = Arc::clone(&cl);
            let cl_end_ack = Arc::clone(&cl_end);
            let sv_end_rx = Arc::clone(&sv_end);
            let la1 = Arc::clone(&loss_active);
            tokio::spawn(async move {
                let mut seq = 0u64;
                while let Some(first) = c2s_rx.recv().await {
                    let mut batch = Vec::with_capacity(16);
                    let mut delivered = Vec::with_capacity(16);
                    seq += 1;
                    if !(la1.load(Ordering::Relaxed) && seq % 4 == 0) {
                        delivered.push((first.0, first.1.len()));
                        batch.push(first.1);
                    }
                    while let Ok((ctr, pkt)) = c2s_rx.try_recv() {
                        seq += 1;
                        if !(la1.load(Ordering::Relaxed) && seq % 4 == 0) {
                            delivered.push((ctr, pkt.len()));
                            batch.push(pkt);
                        }
                    }
                    tokio::task::yield_now().await;
                    if !batch.is_empty() {
                        sv_in.receive_batch(batch);
                        for (ctr, len) in delivered {
                            sv_end_rx.record_deliver(ctr, len, &cl_end_ack.est, &cl_ref);
                        }
                    }
                }
            });

            let cl_in = Arc::clone(&cl);
            let sv_ref = Arc::clone(&sv);
            let sv_end_ack = Arc::clone(&sv_end);
            let cl_end_rx = Arc::clone(&cl_end);
            let la2 = Arc::clone(&loss_active);
            tokio::spawn(async move {
                let mut seq = 0u64;
                while let Some(first) = s2c_rx.recv().await {
                    let mut batch = Vec::with_capacity(16);
                    let mut delivered = Vec::with_capacity(16);
                    seq += 1;
                    if !(la2.load(Ordering::Relaxed) && seq % 4 == 3) {
                        delivered.push((first.0, first.1.len()));
                        batch.push(first.1);
                    }
                    while let Ok((ctr, pkt)) = s2c_rx.try_recv() {
                        seq += 1;
                        if !(la2.load(Ordering::Relaxed) && seq % 4 == 3) {
                            delivered.push((ctr, pkt.len()));
                            batch.push(pkt);
                        }
                    }
                    tokio::task::yield_now().await;
                    if !batch.is_empty() {
                        cl_in.receive_batch(batch);
                        for (ctr, len) in delivered {
                            cl_end_rx.record_deliver(ctr, len, &sv_end_ack.est, &sv_ref);
                        }
                    }
                }
            });

            let payload: Vec<u8> = (0..(256 * 1024))
                .map(|i| ((i * 73 + 19) & 0xFF) as u8)
                .collect();
            let payload_sv = payload.clone();

            let sv_handle = Arc::clone(&sv);
            let server_task = tokio::spawn(async move {
                let s = sv_handle
                    .accept(Some(Duration::from_secs(5)))
                    .await
                    .expect("accept");
                assert_eq!(s.addr(), "echo.v2:443");
                let mut got = Vec::with_capacity(payload_sv.len());
                while got.len() < payload_sv.len() {
                    let chunk = s
                        .read(65536, Some(Duration::from_secs(5)))
                        .await
                        .expect("sv read");
                    if chunk.is_empty() {
                        break;
                    }
                    got.extend_from_slice(&chunk);
                }
                assert_eq!(got, payload_sv);
                s.write(&got).await.expect("sv echo write");
                s.close_write();
                let eof = s
                    .read(16, Some(Duration::from_secs(5)))
                    .await
                    .expect("sv eof");
                assert!(eof.is_empty());
                s.close();
            });

            let cs = cl.open("echo.v2:443").expect("open");
            cs.write(&payload).await.expect("cl write");
            cs.close_write();

            let mut echoed = Vec::with_capacity(payload.len());
            loop {
                let chunk = cs
                    .read(65536, Some(Duration::from_secs(5)))
                    .await
                    .expect("cl read");
                if chunk.is_empty() {
                    break;
                }
                echoed.extend_from_slice(&chunk);
            }
            assert_eq!(echoed, payload);
            cs.close();
            server_task.await.unwrap();

            assert!(
                sv.stats().rebuilt > 0 && cl.stats().rebuilt > 0,
                "both ends must rebuild lost packets via 2-half stripe repairs (sv={}, cl={})",
                sv.stats().rebuilt,
                cl.stats().rebuilt
            );

            loss_active.store(false, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(1400)).await;
            assert_eq!(cl.stats().streams, 0);
            assert_eq!(sv.stats().streams, 0);

            let tx_before = tx_count.load(Ordering::Relaxed);
            let rx_before = rx_count.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(tx_count.load(Ordering::Relaxed), tx_before, "client must be 0 Hz idle");
            assert_eq!(rx_count.load(Ordering::Relaxed), rx_before, "server must be 0 Hz idle");

            cl.close();
            sv.close();
        });
    }

    #[test]
    fn custom_windows_with_zero_max_packet_and_zero_streams_never_polls_20ms() {
        let max_pkt = Arc::new(AtomicU32::new(0));
        let sent_pkts = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));

        let mp_cb = Arc::clone(&max_pkt);
        let sp_cb = Arc::clone(&sent_pkts);
        let mut cfg = StreamConfig::new(
            Arc::new(move |pkt: &[u8], _filler: bool| {
                sp_cb.lock().push(pkt.to_vec());
                true
            }),
            Arc::new(move || mp_cb.load(Ordering::Relaxed) as usize),
        );
        cfg.stream_window = 4 << 20;
        cfg.conn_window = 6 << 20;
        cfg.idle_timeout_s = 0.0;

        let cfg_arc = Arc::new(cfg);
        let shared = Arc::new(Mutex::new(SharedState {
            streams: HashMap::new(),
            next_id: 1,
            peer_window: StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
            closed: false,
            stats: StreamStats::default(),
            inbound: VecDeque::new(),
            accept_q: VecDeque::new(),
            dg_out: VecDeque::new(),
            dg_sent: 0,
            dg_dropped: 0,
            ping_pending: false,
        }));
        let mut driver = StreamConnLoop::new(
            Arc::clone(&cfg_arc),
            Arc::clone(&shared),
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
            Arc::new(AtomicU32::new(0)),
        );
        assert!(driver.windows_due);
        assert!(!driver.want_send());

        let now = Instant::now();
        driver.on_timers(now);
        driver.send_all(now);
        assert_eq!(driver.next_deadline(now), None);

        let mp_cb2 = Arc::clone(&max_pkt);
        let mut cfg_with_idle = StreamConfig::new(
            Arc::new(|_, _| true),
            Arc::new(move || mp_cb2.load(Ordering::Relaxed) as usize),
        );
        cfg_with_idle.stream_window = 4 << 20;
        cfg_with_idle.conn_window = 6 << 20;
        cfg_with_idle.idle_timeout_s = 110.0;
        let driver2 = StreamConnLoop::new(
            Arc::new(cfg_with_idle),
            Arc::clone(&shared),
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
            Arc::new(AtomicU32::new(0)),
        );
        let dl = driver2
            .next_deadline(Instant::now())
            .expect("110s idle deadline");
        assert!(dl >= Duration::from_secs(109));

        max_pkt.store(1300, Ordering::Relaxed);
        driver.send_all(Instant::now());
        assert!(!driver.windows_due);
        let emitted = sent_pkts.lock();
        assert_eq!(emitted.len(), 1);
        let (_, _, frames) = StreamWireCodec::parse_packet(&emitted[0]).expect("parse fWindows pkt");
        assert!(frames
            .iter()
            .any(|f| f.frame_type == StreamFrameType::Windows && f.id == (4 << 20) && f.max == (6 << 20)));
    }

    #[test]
    fn late_data_for_forgotten_stream_is_taken_as_read() {
        let cfg = Arc::new(StreamConfig::new(Arc::new(|_, _| true), Arc::new(|| 1300)));
        let shared = Arc::new(Mutex::new(SharedState {
            streams: HashMap::new(),
            next_id: 1,
            peer_window: StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
            closed: false,
            stats: StreamStats::default(),
            inbound: VecDeque::new(),
            accept_q: VecDeque::new(),
            dg_out: VecDeque::new(),
            dg_sent: 0,
            dg_dropped: 0,
            ping_pending: false,
        }));
        let mut driver = StreamConnLoop::new(
            cfg,
            shared,
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
            Arc::new(AtomicU32::new(0)),
        );
        driver.forgotten.insert(
            4,
            GoneStream {
                at: Instant::now(),
                high: 1000,
            },
        );
        for (end, want) in [(900u64, 0u64), (1500, 500), (1500, 500), (1600, 600)] {
            driver.late_data(4, end);
            assert_eq!(driver.conn_consumed_base, want);
            assert_eq!(driver.conn_recvd, want);
        }
        driver.late_data(6, 5000);
        assert_eq!(driver.conn_consumed_base, 600);
    }

    #[test]
    fn reset_streams_do_not_wear_connections_window_away() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let epoch = Instant::now();
            let cl_end = LoopbackEnd::new(epoch);
            let sv_end = LoopbackEnd::new(epoch);
            let (c2s_tx, mut c2s_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
            let (s2c_tx, mut s2c_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();

            let cl_e_send = Arc::clone(&cl_end);
            let mut cl_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    let ctr = cl_e_send.record_send(pkt.len(), filler);
                    c2s_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let cl_est = Arc::clone(&cl_end.est);
            cl_cfg.path = Arc::new(move || Arc::clone(&cl_est));
            cl_cfg.initial_rtt_s = 0.020;
            cl_cfg.conn_window = 2 << 20;
            cl_cfg.stream_window = 1 << 20;
            cl_cfg.idle_timeout_s = 0.0;
            cl_cfg.keepalive_s = 0.0;

            let sv_e_send = Arc::clone(&sv_end);
            let mut sv_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    let ctr = sv_e_send.record_send(pkt.len(), filler);
                    s2c_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let sv_est = Arc::clone(&sv_end.est);
            sv_cfg.path = Arc::new(move || Arc::clone(&sv_est));
            sv_cfg.client = false;
            sv_cfg.initial_rtt_s = 0.020;
            sv_cfg.conn_window = 2 << 20;
            sv_cfg.stream_window = 1 << 20;
            sv_cfg.idle_timeout_s = 0.0;
            sv_cfg.keepalive_s = 0.0;

            let cl = StreamConn::new(cl_cfg, &tokio::runtime::Handle::current());
            let sv = StreamConn::new(sv_cfg, &tokio::runtime::Handle::current());

            let sv_in = Arc::clone(&sv);
            let cl_ref = Arc::clone(&cl);
            let cl_end_ack = Arc::clone(&cl_end);
            let sv_end_rx = Arc::clone(&sv_end);
            tokio::spawn(async move {
                let mut seq = 0u64;
                while let Some(first) = c2s_rx.recv().await {
                    let mut batch = Vec::with_capacity(16);
                    let mut delivered = Vec::with_capacity(16);
                    seq += 1;
                    if seq % 20 != 0 {
                        delivered.push((first.0, first.1.len()));
                        batch.push(first.1);
                    }
                    while let Ok((ctr, pkt)) = c2s_rx.try_recv() {
                        seq += 1;
                        if seq % 20 != 0 {
                            delivered.push((ctr, pkt.len()));
                            batch.push(pkt);
                        }
                    }
                    tokio::task::yield_now().await;
                    if !batch.is_empty() {
                        sv_in.receive_batch(batch);
                        for (ctr, len) in delivered {
                            sv_end_rx.record_deliver(ctr, len, &cl_end_ack.est, &cl_ref);
                        }
                    }
                }
            });

            let cl_in = Arc::clone(&cl);
            let sv_ref = Arc::clone(&sv);
            let sv_end_ack = Arc::clone(&sv_end);
            let cl_end_rx = Arc::clone(&cl_end);
            tokio::spawn(async move {
                let mut seq = 0u64;
                while let Some(first) = s2c_rx.recv().await {
                    let mut batch = Vec::with_capacity(16);
                    let mut delivered = Vec::with_capacity(16);
                    seq += 1;
                    if seq % 20 != 7 {
                        delivered.push((first.0, first.1.len()));
                        batch.push(first.1);
                    }
                    while let Ok((ctr, pkt)) = s2c_rx.try_recv() {
                        seq += 1;
                        if seq % 20 != 7 {
                            delivered.push((ctr, pkt.len()));
                            batch.push(pkt);
                        }
                    }
                    tokio::task::yield_now().await;
                    if !batch.is_empty() {
                        cl_in.receive_batch(batch);
                        for (ctr, len) in delivered {
                            cl_end_rx.record_deliver(ctr, len, &sv_end_ack.est, &sv_ref);
                        }
                    }
                }
            });

            let sv_accept = Arc::clone(&sv);
            tokio::spawn(async move {
                while let Ok(ss) = sv_accept.accept(None).await {
                    tokio::spawn(async move {
                        let _ = ss.read(2, Some(Duration::from_secs(3))).await;
                        let buf = vec![0xABu8; 64 << 10];
                        while ss.write(&buf).await.is_ok() {}
                        ss.close();
                    });
                }
            });

            async fn read_and_reset(cl: Arc<StreamConn>, dur: Duration, most: usize) -> usize {
                let Ok(s) = cl.open("x:1") else {
                    return 0;
                };
                let _ = s.write(b"go").await;
                let deadline = Instant::now() + dur;
                let mut total = 0usize;
                while total < most {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let want = (most - total).min(64 << 10);
                    match s.read(want, Some(rem)).await {
                        Ok(chunk) if !chunk.is_empty() => total += chunk.len(),
                        _ => break,
                    }
                }
                s.reset(1);
                s.close();
                total
            }

            for round in 1..=6usize {
                let mut tasks = Vec::with_capacity(4);
                for _ in 0..4 {
                    tasks.push(tokio::spawn(read_and_reset(
                        Arc::clone(&cl),
                        Duration::from_millis(200),
                        usize::MAX,
                    )));
                }
                for t in tasks {
                    let _ = t.await;
                }
                let got = read_and_reset(Arc::clone(&cl), Duration::from_secs(3), 64 << 10).await;
                assert!(
                    got >= (64 << 10),
                    "after {round} rounds of reset streams a new stream read only {got} bytes in 3s"
                );
            }

            cl.close();
            sv.close();
        });
    }

    /// Verifies the Wire v2 paused-stream fix (`send_limit(left)` + `free()/8` + repeated `fMaxData`):
    /// 4 unread/paused downloads cannot starve a 5th active stream on the same connection.
    #[test]
    fn four_paused_streams_do_not_block_fifth_active_stream() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let epoch = Instant::now();
            let cl_end = LoopbackEnd::new(epoch);
            let sv_end = LoopbackEnd::new(epoch);
            let (c2s_tx, mut c2s_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
            let (s2c_tx, mut s2c_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();

            let cl_e_send = Arc::clone(&cl_end);
            let mut cl_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    let ctr = cl_e_send.record_send(pkt.len(), filler);
                    c2s_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let cl_est = Arc::clone(&cl_end.est);
            cl_cfg.path = Arc::new(move || Arc::clone(&cl_est));
            cl_cfg.initial_rtt_s = 0.015;
            cl_cfg.conn_window = 2 << 20;
            cl_cfg.stream_window = 1 << 20;
            cl_cfg.idle_timeout_s = 0.0;
            cl_cfg.keepalive_s = 0.0;

            let sv_e_send = Arc::clone(&sv_end);
            let mut sv_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    let ctr = sv_e_send.record_send(pkt.len(), filler);
                    s2c_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let sv_est = Arc::clone(&sv_end.est);
            sv_cfg.path = Arc::new(move || Arc::clone(&sv_est));
            sv_cfg.client = false;
            sv_cfg.initial_rtt_s = 0.015;
            sv_cfg.conn_window = 2 << 20;
            sv_cfg.stream_window = 1 << 20;
            sv_cfg.idle_timeout_s = 0.0;
            sv_cfg.keepalive_s = 0.0;

            let cl = StreamConn::new(cl_cfg, &tokio::runtime::Handle::current());
            let sv = StreamConn::new(sv_cfg, &tokio::runtime::Handle::current());

            let sv_in = Arc::clone(&sv);
            let cl_ref = Arc::clone(&cl);
            let cl_end_ack = Arc::clone(&cl_end);
            let sv_end_rx = Arc::clone(&sv_end);
            tokio::spawn(async move {
                while let Some((ctr, pkt)) = c2s_rx.recv().await {
                    let len = pkt.len();
                    sv_in.receive(pkt);
                    sv_end_rx.record_deliver(ctr, len, &cl_end_ack.est, &cl_ref);
                }
            });
            let cl_in = Arc::clone(&cl);
            let sv_ref = Arc::clone(&sv);
            let sv_end_ack = Arc::clone(&sv_end);
            let cl_end_rx = Arc::clone(&cl_end);
            tokio::spawn(async move {
                while let Some((ctr, pkt)) = s2c_rx.recv().await {
                    let len = pkt.len();
                    cl_in.receive(pkt);
                    cl_end_rx.record_deliver(ctr, len, &sv_end_ack.est, &sv_ref);
                }
            });

            // Server blasts 1 MiB on every accepted stream.
            let sv_acc = Arc::clone(&sv);
            tokio::spawn(async move {
                while let Ok(ss) = sv_acc.accept(None).await {
                    tokio::spawn(async move {
                        let _ = ss.read(2, Some(Duration::from_secs(3))).await;
                        let chunk = vec![0x5Au8; 64 << 10];
                        for _ in 0..16 {
                            if ss.write(&chunk).await.is_err() {
                                break;
                            }
                        }
                        ss.close_write();
                    });
                }
            });

            // Open 4 paused streams and NEVER read from them.
            let mut paused = Vec::new();
            for i in 0..4 {
                let s = cl.open(&format!("paused.{i}:443")).unwrap();
                s.write(b"go").await.unwrap();
                paused.push(s);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;

            // Open a 5th active stream and read all 1 MiB smoothly!
            let active = cl.open("active.5:443").unwrap();
            active.write(b"go").await.unwrap();
            let mut got = 0usize;
            while got < (1 << 20) {
                let chunk = active
                    .read(65536, Some(Duration::from_secs(5)))
                    .await
                    .expect("5th active stream must not stall behind 4 paused streams");
                if chunk.is_empty() {
                    break;
                }
                got += chunk.len();
            }
            assert_eq!(got, 1 << 20);

            for s in paused {
                s.close();
            }
            active.close();
            cl.close();
            sv.close();
        });
    }

    #[test]
    fn v310_stripe_count_reap_and_zero_copy_fec() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
            let sent_cb = Arc::clone(&sent);
            let mut cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], _filler: bool| {
                    sent_cb.lock().push(pkt.to_vec());
                    true
                }),
                Arc::new(|| 1280),
            );
            cfg.client = true;
            cfg.initial_rtt_s = 0.01;
            cfg.initial_mss = 1200;
            cfg.tail_repair = false;
            cfg.idle_timeout_s = 0.0;
            cfg.keepalive_s = 25.0;
            let conn = StreamConn::new(cfg, &tokio::runtime::Handle::current());

            let s = conn.open("reap.test:443").expect("open");
            s.write(&vec![0xABu8; 1600]).await.expect("write");
            s.close_write();
            tokio::time::sleep(Duration::from_millis(40)).await;

            let out_pkts = sent.lock().clone();
            assert!(out_pkts.len() >= 2, "expected >=2 packets in stripe");
            let mut stripe_first = 0u64;
            let mut member_count = 0usize;
            let mut max_pn = 0u64;
            for pkt in &out_pkts {
                let Some((pn, _, frames)) = StreamWireCodec::parse_packet(pkt) else {
                    continue;
                };
                if pn > max_pn {
                    max_pn = pn;
                }
                for f in frames {
                    if f.frame_type == StreamFrameType::Member {
                        let first = pn - f.off;
                        if stripe_first == 0 {
                            stripe_first = first;
                        }
                        if first == stripe_first {
                            member_count += 1;
                        }
                    }
                }
            }
            assert!(stripe_first > 0);
            assert!(member_count >= 2);

            let mut fin_pkt = Vec::new();
            StreamWireCodec::append_uvarint(&mut fin_pkt, 1);
            StreamWireCodec::append_uvarint(&mut fin_pkt, 0);
            StreamWireCodec::append_stream(&mut fin_pkt, s.id(), 0, &[], true);
            conn.receive(fin_pkt);
            let eof = s.read(64, Some(Duration::from_secs(1))).await.expect("eof");
            assert!(eof.is_empty());
            s.close();

            let mut partial_rep = Vec::new();
            StreamWireCodec::append_tally(
                &mut partial_rep,
                &Tally {
                    largest: max_pn,
                    settled: max_pn + 1,
                    next: stripe_first,
                    stripes: vec![HeldStripe {
                        first: stripe_first,
                        whole: false,
                        packets: member_count - 1,
                        repairs: 0,
                    }],
                    more: false,
                },
            );
            let mut partial_pkt = Vec::new();
            StreamWireCodec::report_part(&mut partial_pkt, &partial_rep);
            conn.receive(partial_pkt);
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(conn.stats().streams, 1, "partial count < k must not ack stripe");

            let mut full_rep = Vec::new();
            StreamWireCodec::append_tally(
                &mut full_rep,
                &Tally {
                    largest: max_pn,
                    settled: max_pn + 1,
                    next: stripe_first,
                    stripes: vec![HeldStripe {
                        first: stripe_first,
                        whole: false,
                        packets: member_count,
                        repairs: 0,
                    }],
                    more: false,
                },
            );
            let mut full_pkt = Vec::new();
            StreamWireCodec::report_part(&mut full_pkt, &full_rep);
            conn.receive(full_pkt);
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                conn.stats().streams,
                0,
                "stripe_count_by_idx with packets == k must ack members and reap closed stream"
            );

            let mut scratch = Vec::with_capacity(8);
            let cap_before = scratch.capacity();
            for pkt in &out_pkts {
                let (pn_exp, below_exp, f_exp) = StreamWireCodec::parse_packet(pkt).expect("parse");
                let (pn_got, below_got) =
                    StreamWireCodec::parse_packet_into(pkt, &mut scratch).expect("parse_into");
                assert_eq!((pn_got, below_got), (pn_exp, below_exp));
                assert_eq!(scratch.len(), f_exp.len());
                assert!(scratch.capacity() >= cap_before);
            }

            conn.close();
        });
    }

    #[test]
    fn concurrent_two_packet_echo_half_close_never_premature_eof() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let epoch = Instant::now();
            let cl_end = LoopbackEnd::new(epoch);
            let sv_end = LoopbackEnd::new(epoch);
            let (c2s_tx, mut c2s_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
            let (s2c_tx, mut s2c_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();

            let cl_e_send = Arc::clone(&cl_end);
            let mut cl_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    let ctr = cl_e_send.record_send(pkt.len(), filler);
                    c2s_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let cl_est = Arc::clone(&cl_end.est);
            cl_cfg.path = Arc::new(move || Arc::clone(&cl_est));
            cl_cfg.initial_rtt_s = 0.005;
            cl_cfg.keepalive_s = 20.0;

            let sv_e_send = Arc::clone(&sv_end);
            let mut sv_cfg = StreamConfig::new(
                Arc::new(move |pkt: &[u8], filler: bool| {
                    let ctr = sv_e_send.record_send(pkt.len(), filler);
                    s2c_tx.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1300),
            );
            let sv_est = Arc::clone(&sv_end.est);
            sv_cfg.path = Arc::new(move || Arc::clone(&sv_est));
            sv_cfg.client = false;
            sv_cfg.initial_rtt_s = 0.005;
            sv_cfg.keepalive_s = 20.0;

            let cl = StreamConn::new(cl_cfg, &tokio::runtime::Handle::current());
            let sv = StreamConn::new(sv_cfg, &tokio::runtime::Handle::current());

            let sv_in = Arc::clone(&sv);
            let cl_ref = Arc::clone(&cl);
            let cl_end_ack = Arc::clone(&cl_end);
            let sv_end_rx = Arc::clone(&sv_end);
            let fwd1 = tokio::spawn(async move {
                while let Some((ctr, pkt)) = c2s_rx.recv().await {
                    let len = pkt.len();
                    sv_in.receive(pkt);
                    sv_end_rx.record_deliver(ctr, len, &cl_end_ack.est, &cl_ref);
                }
            });

            let cl_in = Arc::clone(&cl);
            let sv_ref = Arc::clone(&sv);
            let sv_end_ack = Arc::clone(&sv_end);
            let cl_end_rx = Arc::clone(&cl_end);
            let fwd2 = tokio::spawn(async move {
                while let Some((ctr, pkt)) = s2c_rx.recv().await {
                    let len = pkt.len();
                    cl_in.receive(pkt);
                    cl_end_rx.record_deliver(ctr, len, &sv_end_ack.est, &sv_ref);
                }
            });

            // Chunk-by-chunk echo server over pure StreamConn.
            let sv_acc = Arc::clone(&sv);
            let acc_task = tokio::spawn(async move {
                while let Ok(s) = sv_acc.accept(Some(Duration::from_secs(5))).await {
                    tokio::spawn(async move {
                        loop {
                            match s.read(32768, Some(Duration::from_secs(5))).await {
                                Ok(chunk) if chunk.is_empty() => {
                                    s.close_write();
                                    break;
                                }
                                Ok(chunk) => {
                                    if s.write(&chunk).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        s.close();
                    });
                }
            });

            // 8 concurrent workers x 15 iterations = 120 two-packet 2048B echo+half-close streams.
            let mut tasks = Vec::new();
            for w in 0..8u8 {
                let cl_w = Arc::clone(&cl);
                tasks.push(tokio::spawn(async move {
                    for iter in 0..15u8 {
                        let s = cl_w.open("echo.local:443").expect("open");
                        let mut data = vec![0x42u8; 2048];
                        data[0] = w;
                        data[1] = iter;
                        s.write(&data).await.unwrap();
                        s.close_write();
                        let mut echoed = Vec::with_capacity(2048);
                        loop {
                            let chunk = s.read(32768, Some(Duration::from_secs(5))).await.unwrap();
                            if chunk.is_empty() {
                                break;
                            }
                            echoed.extend_from_slice(&chunk);
                        }
                        s.close();
                        assert_eq!(echoed.len(), 2048, "w={w} iter={iter} truncated");
                        assert_eq!(echoed, data);
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }

            cl.close();
            sv.close();
            acc_task.abort();
            fwd1.abort();
            fwd2.abort();
        });
    }

    #[test]
    fn pr26_read_closed_credits_conn_window_and_read_drains_before_reset() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let conn = StreamConn::new(
                StreamConfig::new(Arc::new(|_, _| true), Arc::new(|| 1200)),
                &rt.handle().clone(),
            );
            // 1. PR #26: read_closed stream receiving new data still returns delta_high > 0
            //    and updates recv_high so conn_recvd releases flow-control credit.
            let s1 = conn.open("pr26.local:443").expect("open s1");
            s1.close(); // sets read_closed = true
            let (delta_high, reset_code, _) = s1.ingest_data(
                0,
                vec![0xAB; 4096],
                false,
                StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
            );
            assert_eq!(reset_code, Some(4));
            assert_eq!(
                delta_high, 4096,
                "PR #26: delta_high must be credited before read_closed reset branch"
            );
            assert_eq!(s1.inner.state.lock().recv_high, 4096);

            // 2. Buffered read_q drains completely before StreamError::Reset surfaces.
            let s2 = conn.open("drain.local:443").expect("open s2");
            let (dh2, rc2, _) = s2.ingest_data(
                0,
                b"hello-before-reset".to_vec(),
                false,
                StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
            );
            assert_eq!(dh2, 18);
            assert_eq!(rc2, None);
            s2.fail(StreamError::Reset(1));
            match s2.read_non_blocking(64) {
                NonBlockingReadResult::Data(d) => assert_eq!(d, b"hello-before-reset"),
                other => panic!("expected buffered bytes before reset, got {other:?}"),
            }
            match s2.read_non_blocking(64) {
                NonBlockingReadResult::Error(StreamError::Reset(1)) => {}
                other => panic!("expected Reset(1) after draining read_q, got {other:?}"),
            }

            // 3. Hole-aware kept(): advances ahead of a hole when unread contiguous bytes < step,
            //    and stops advancing when unread contiguous bytes >= step.
            let s3 = conn.open("kept.local:443").expect("open s3");
            {
                let mut st = s3.inner.state.lock();
                st.step = 1000;
                st.consumed = 0;
                st.recv_next = 500; // unread = 500 < step (1000)
                st.recv_high = 2500; // 2000 bytes arrived behind hole
                assert_eq!(st.kept(), 2000);
                st.recv_next = 1000; // unread = 1000 >= step -> stalled reader
                assert_eq!(st.kept(), 0);
            }

            conn.close();
        });
    }

    #[test]
    fn v312_stream_uncut_last_frames_and_brief_datagrams_recover_under_loss() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let epoch = Instant::now();
            let cl_end = LoopbackEnd::new(epoch);
            let sv_end = LoopbackEnd::new(epoch);
            let (tx_cs, mut rx_cs) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
            let (tx_sc, mut rx_sc) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();

            let saw_v312_last = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_v312_again = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_v312_last_c = Arc::clone(&saw_v312_last);
            let saw_v312_again_c = Arc::clone(&saw_v312_again);

            let cl_end_s = Arc::clone(&cl_end);
            let tx_cs_s = tx_cs.clone();
            let mut cl_cfg = StreamConfig::new(
                Arc::new(move |pkt, filler| {
                    if let Some(own) = StreamWireCodec::own_part(pkt) {
                        let mut idx = 0usize;
                        if read_uvarint(own, &mut idx).is_some()
                            && read_uvarint(own, &mut idx).is_some()
                            && own[idx..].iter().any(|&b| (0x18..=0x1B).contains(&b))
                        {
                            saw_v312_last_c.store(true, Ordering::Relaxed);
                        }
                    }
                    if pkt.first() == Some(&0) && pkt.contains(&0x12) {
                        saw_v312_again_c.store(true, Ordering::Relaxed);
                    }
                    let ctr = cl_end_s.record_send(pkt.len(), filler);
                    tx_cs_s.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1200),
            );
            cl_cfg.client = true;
            let cl_est = Arc::clone(&cl_end.est);
            cl_cfg.path = Arc::new(move || Arc::clone(&cl_est));
            cl_cfg.reads_312 = Some(Arc::new(|| true));

            let sv_end_s = Arc::clone(&sv_end);
            let tx_sc_s = tx_sc.clone();
            let mut sv_cfg = StreamConfig::new(
                Arc::new(move |pkt, filler| {
                    let ctr = sv_end_s.record_send(pkt.len(), filler);
                    tx_sc_s.send((ctr, pkt.to_vec())).is_ok()
                }),
                Arc::new(|| 1200),
            );
            sv_cfg.client = false;
            let sv_est = Arc::clone(&sv_end.est);
            sv_cfg.path = Arc::new(move || Arc::clone(&sv_est));
            sv_cfg.reads_312 = Some(Arc::new(|| true));

            let cl = StreamConn::new(cl_cfg, &rt.handle().clone());
            let sv = StreamConn::new(sv_cfg, &rt.handle().clone());

            let sv_rx = Arc::clone(&sv);
            let cl_ref1 = Arc::clone(&cl);
            let cl_end_f = Arc::clone(&cl_end);
            let sv_end_f = Arc::clone(&sv_end);
            let fwd1 = tokio::spawn(async move {
                let mut seq = 0u64;
                while let Some((ctr, pkt)) = rx_cs.recv().await {
                    seq += 1;
                    // Drop every 7th packet (~14% loss) to force v312 fLastRepair recovery!
                    if seq % 7 == 3 {
                        continue;
                    }
                    let plen = pkt.len();
                    sv_rx.receive_on(0, pkt);
                    sv_end_f.record_deliver(ctr, plen, &cl_end_f.est, &cl_ref1);
                }
            });
            let cl_rx = Arc::clone(&cl);
            let sv_ref2 = Arc::clone(&sv);
            let cl_end_f2 = Arc::clone(&cl_end);
            let sv_end_f2 = Arc::clone(&sv_end);
            let fwd2 = tokio::spawn(async move {
                while let Some((ctr, pkt)) = rx_sc.recv().await {
                    let plen = pkt.len();
                    cl_rx.receive_on(0, pkt);
                    cl_end_f2.record_deliver(ctr, plen, &sv_end_f2.est, &sv_ref2);
                }
            });

            let sv_acc = Arc::clone(&sv);
            let acc_task = tokio::spawn(async move {
                if let Ok(s) = sv_acc.accept(Some(Duration::from_secs(5))).await {
                    let mut all = Vec::new();
                    loop {
                        match s.read(32768, Some(Duration::from_secs(5))).await {
                            Ok(chunk) if chunk.is_empty() => break,
                            Ok(chunk) => all.extend_from_slice(&chunk),
                            Err(_) => break,
                        }
                    }
                    let _ = s.write(&all).await;
                    s.close_write();
                }
            });

            let s = cl.open("v312.local:443").expect("open");
            // Small payload + larger burst so both uncut and two-halves stripes get exercised!
            let payload: Vec<u8> = (0..12_000usize).map(|i| (i * 31 % 251) as u8).collect();
            s.write(&payload).await.unwrap();
            s.close_write();

            let mut got = Vec::with_capacity(payload.len());
            loop {
                let chunk = s.read(32768, Some(Duration::from_secs(6))).await.unwrap();
                if chunk.is_empty() {
                    break;
                }
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, payload);
            assert!(
                saw_v312_last.load(Ordering::Relaxed),
                "v312 peer must emit compact fLast frames"
            );
            assert!(
                saw_v312_again.load(Ordering::Relaxed),
                "v312 peer must emit fAgain spell-correlation frames"
            );

            cl.close();
            sv.close();
            acc_task.abort();
            fwd1.abort();
            fwd2.abort();
        });
    }
}
