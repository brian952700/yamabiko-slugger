use crate::fec::{FECDecoder, FECEncoder, RepairMeta, SYM_OVERHEAD};
use crate::stream::bbr::{BbrMode, RateSample, StreamBBR};
use crate::stream::wire::{
    StreamByteQueue, StreamFrameType, StreamRangeSet, StreamReorderTracker, StreamWireCodec,
    StreamWireFrame, REPAIR_HEADER, STREAM_FRAME_OVERHEAD,
};
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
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
    pub lost: u64,
    pub ptos: u64,
    pub loss_rate: f64,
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
            lost: 0,
            ptos: 0,
            loss_rate: -1.0,
        }
    }
}

pub struct StreamConfig {
    pub send: Arc<dyn Fn(&[u8]) -> bool + Send + Sync>,
    pub max_packet: Arc<dyn Fn() -> usize + Send + Sync>,
    pub stream_window: u64,
    pub conn_window: u64,
    pub send_buffer: usize,
    pub max_ack_delay_s: f64,
    pub initial_rtt_s: f64,
    pub initial_mss: usize,
    pub tail_repair: bool,
    pub idle_timeout_s: f64,
    pub keepalive_s: f64,
    pub log: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

impl StreamConfig {
    /// Protocol-assumed initial receive windows (must match Go `internal/stream/conn.go` defaults).
    pub const PROTOCOL_INITIAL_STREAM_WINDOW: u64 = 8 << 20;
    pub const PROTOCOL_INITIAL_CONN_WINDOW: u64 = 32 << 20;

    pub fn new(
        send: Arc<dyn Fn(&[u8]) -> bool + Send + Sync>,
        max_packet: Arc<dyn Fn() -> usize + Send + Sync>,
    ) -> Self {
        Self {
            send,
            max_packet,
            stream_window: Self::PROTOCOL_INITIAL_STREAM_WINDOW,
            conn_window: Self::PROTOCOL_INITIAL_CONN_WINDOW,
            send_buffer: 4 << 20,
            max_ack_delay_s: 0.005,
            initial_rtt_s: 0.250,
            initial_mss: 1200,
            tail_repair: true,
            idle_timeout_s: 110.0,
            keepalive_s: 20.0,
            log: None,
        }
    }
}

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream)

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
    // Sending state
    send_q: StreamByteQueue,
    send_base: u64,
    send_next: u64,
    write_closed: bool,
    fin_sent: bool,
    fin_acked: bool,
    retx: StreamRangeSet,
    retx_tries: HashMap<u64, u8>,
    acked: StreamRangeSet,
    peer_max: u64,
    open_sent: bool,
    open_acked: bool,

    // Receiving state
    read_q: StreamByteQueue,
    read_closed: bool,
    consumed: u64,
    recv_next: u64,
    recv_high: u64,
    recv_max: u64,
    segs: Vec<OutOfOrderSegment>,
    seg_bytes: usize,
    fin_recv: bool,
    recv_fin_off: u64,

    // Terminal state
    reset_sent: bool,
    reset_recv: bool,
    reset_acked: bool,
    want_reset: bool,
    reset_code: u8,
    stream_err: Option<StreamError>,

    // Optional non-blocking event observer (for LocalTCPBridge)
    observer: Option<ObserverFn>,
}

impl StreamMutableState {
    fn fin_off(&self) -> u64 {
        self.send_base.wrapping_add(self.send_q.len() as u64)
    }

    fn has_sendable(&self, local: bool, conn_credit: bool) -> bool {
        if self.reset_sent || self.reset_recv {
            return false;
        }
        if local && !self.open_sent {
            return true;
        }
        if !self.retx.is_empty() {
            return true;
        }
        let fo = self.fin_off();
        if self.send_next < fo && self.send_next < self.peer_max && conn_credit {
            return true;
        }
        self.write_closed && !self.fin_sent && self.send_next == fo
    }

    fn has(&self, off: u64, length: u64) -> bool {
        off >= self.send_base && off.wrapping_add(length) <= self.fin_off()
    }

    fn consumed_total(&self) -> u64 {
        if self.read_closed {
            self.recv_high
        } else {
            self.consumed
        }
    }

    fn finished(&self) -> bool {
        if self.reset_recv {
            return true;
        }
        if self.reset_sent {
            return self.reset_acked;
        }
        let send_done = self.write_closed && self.fin_acked && self.send_q.is_empty();
        let recv_done = (self.fin_recv && self.recv_next >= self.recv_fin_off && self.read_q.is_empty())
            || (self.read_closed && self.fin_recv);
        send_done && recv_done
    }

    fn deliver(&mut self, chunk: Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        let n = chunk.len() as u64;
        if !self.read_closed {
            self.read_q.push(chunk);
        } else {
            self.consumed = self.consumed.wrapping_add(n);
        }
        self.recv_next = self.recv_next.wrapping_add(n);
    }

    fn keep_segment(&mut self, off: u64, data: Vec<u8>, ooo_cap: usize) {
        let mut lo = 0usize;
        let mut hi = self.segs.len();
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if self.segs[mid].off < off {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let end = off.wrapping_add(data.len() as u64);
        if lo < self.segs.len() && self.segs[lo].off == off && self.segs[lo].data.len() >= data.len()
        {
            return;
        }
        if lo > 0
            && self.segs[lo - 1]
                .off
                .wrapping_add(self.segs[lo - 1].data.len() as u64)
                >= end
        {
            return;
        }
        if self.seg_bytes + data.len() > ooo_cap {
            return;
        }
        self.seg_bytes += data.len();
        self.segs.insert(lo, OutOfOrderSegment { off, data });
    }
}

struct StreamInner {
    id: u64,
    addr: String,
    local: bool,
    conn_wake: Arc<Notify>,
    send_buffer_limit: usize,
    refill_window: u64,
    ooo_cap: usize,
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
    fn new(
        conn_wake: Arc<Notify>,
        id: u64,
        addr: String,
        local: bool,
        send_buffer_limit: usize,
        refill_window: u64,
    ) -> Self {
        let ooo_cap = StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW.max(refill_window) as usize;
        Self {
            inner: Arc::new(StreamInner {
                id,
                addr,
                local,
                conn_wake,
                send_buffer_limit,
                refill_window,
                ooo_cap,
                state: Mutex::new(StreamMutableState {
                    send_q: StreamByteQueue::new(),
                    send_base: 0,
                    send_next: 0,
                    write_closed: false,
                    fin_sent: false,
                    fin_acked: false,
                    retx: StreamRangeSet::new(),
                    retx_tries: HashMap::new(),
                    acked: StreamRangeSet::new(),
                    peer_max: StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
                    open_sent: false,
                    open_acked: false,
                    read_q: StreamByteQueue::new(),
                    read_closed: false,
                    consumed: 0,
                    recv_next: 0,
                    recv_high: 0,
                    recv_max: StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
                    segs: Vec::new(),
                    seg_bytes: 0,
                    fin_recv: false,
                    recv_fin_off: 0,
                    reset_sent: false,
                    reset_recv: false,
                    reset_acked: false,
                    want_reset: false,
                    reset_code: 0,
                    stream_err: None,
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
    pub fn addr(&self) -> &str {
        &self.inner.addr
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

    // MARK: - Async API (for Tokio ProxyServer & Async Tests)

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

            let mut pushed = false;
            let mut need_wait = false;
            {
                let mut st = self.inner.state.lock();
                if let Some(err) = st.stream_err {
                    return Err(err);
                }
                if st.write_closed {
                    return Err(StreamError::Closed);
                }
                let room = self.inner.send_buffer_limit.saturating_sub(st.send_q.len());
                if room == 0 {
                    need_wait = true;
                } else {
                    let take = room.min(total - offset);
                    st.send_q.push(data[offset..offset + take].to_vec());
                    offset += take;
                    pushed = true;
                }
            }
            if pushed {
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
                    st.consumed = st.consumed.wrapping_add(out.len() as u64);
                    if st.recv_max.wrapping_sub(st.consumed) < self.inner.refill_window / 2 {
                        need_signal = true;
                    }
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
            let room = self.inner.send_buffer_limit.saturating_sub(st.send_q.len());
            let take = room.min(total - offset);
            if take == 0 {
                continue;
            }
            st.send_q.push(data[offset..offset + take].to_vec());
            offset += take;
            self.inner.conn_wake.notify_one();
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
                st.consumed = st.consumed.wrapping_add(out.len() as u64);
                let sig = st.recv_max.wrapping_sub(st.consumed) < self.inner.refill_window / 2;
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

    // MARK: - Non-Blocking API (for LocalTCPBridge)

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
        let take = {
            let mut st = self.inner.state.lock();
            if st.stream_err.is_some() || st.write_closed {
                return -1;
            }
            let room = self.inner.send_buffer_limit.saturating_sub(st.send_q.len());
            let take = room.min(data.len());
            if take > 0 {
                st.send_q.push(data[..take].to_vec());
            }
            take
        };
        if take > 0 {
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
                st.consumed = st.consumed.wrapping_add(out.len() as u64);
                if st.recv_max.wrapping_sub(st.consumed) < self.inner.refill_window / 2 {
                    need_signal = true;
                }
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
            let qlen = st.read_q.len() as u64;
            st.consumed = st.consumed.wrapping_add(qlen);
            st.read_q.reset();
            st.segs.clear();
            st.segs.shrink_to_fit();
            st.seg_bytes = 0;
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

    // MARK: - Internal Helpers (Called by StreamConn event loop)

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

    fn release_acked_locked(&self, st: &mut StreamMutableState) -> Option<ObserverFn> {
        let end = st.acked.prefix_end(st.send_base).min(st.fin_off());
        if end <= st.send_base {
            return None;
        }
        let was_full = st.send_q.len() >= self.inner.send_buffer_limit;
        st.send_q.discard((end - st.send_base) as usize);
        st.send_base = end;
        st.acked.trim_below(st.send_base);
        self.inner.cond.notify_all();
        self.inner.write_notify.notify_waiters();
        if was_full || st.send_q.len() < self.inner.send_buffer_limit / 2 {
            st.observer.clone()
        } else {
            None
        }
    }

    fn ingest_data(
        &self,
        off: u64,
        data: Vec<u8>,
        fin: bool,
    ) -> (u64, Option<u8>, Option<ObserverFn>) {
        let end = off.wrapping_add(data.len() as u64);
        let mut st = self.inner.state.lock();
        if st.reset_recv || st.reset_sent {
            return (0, None, None);
        }
        if end > st.recv_max {
            return (0, Some(2), None);
        }
        if st.read_closed && end > st.recv_next && !data.is_empty() {
            return (0, Some(4), None);
        }
        if fin {
            st.fin_recv = true;
            st.recv_fin_off = end;
        }
        let mut delta_high = 0u64;
        if end > st.recv_high {
            delta_high = end - st.recv_high;
            st.recv_high = end;
        }
        let mut delivered = false;
        if end > st.recv_next && !data.is_empty() {
            if off > st.recv_next {
                st.keep_segment(off, data, self.inner.ooo_cap);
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
                    st.seg_bytes = st.seg_bytes.saturating_sub(seg.data.len());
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

// MARK: - StreamConn (BBR + RFC 9002 + SACK + Tail-FEC + 0 Hz Idle Timer)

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
    tries: u8,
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
            tries: 0,
        }
    }
}

struct SentPacket {
    pn: u64,
    at: Instant,
    size: usize,
    frames: Vec<SentFrame>,
    delivered: u64,
    delivered_at: Instant,
    first_sent_at: Instant,
    app_limited: bool,
    phase: u8,
    gap_seen: bool,
    rebuilt: bool,
    copied: bool,
    last_copy_at: Option<Instant>,
    repaired_at: Option<Instant>,
}

#[derive(Clone, Default)]
struct SentRecord {
    pn: u64,
    bytes: Option<Vec<u8>>,
}

struct TailRepair {
    seed: u32,
    coded: Vec<u8>,
}

struct TailSet {
    uid: u64,
    first: u64,
    bitmap: u64,
    e: usize,
    repairs: Vec<TailRepair>,
}

impl TailSet {
    fn covered(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for i in 0..StreamConnLoop::TAIL_SPAN {
            if (self.bitmap & (1u64 << i)) != 0 {
                out.push(self.first.wrapping_add(i));
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
struct RebuiltReport {
    first: u64,
    bitmap: u64,
    left: usize,
}

struct LaterCopy {
    at: Instant,
    bytes: Vec<u8>,
}

struct SharedState {
    streams: HashMap<u64, TsubasaStream>,
    next_id: u64, // client uses odd stream IDs 1, 3, 5...
    closed: bool,
    stats: StreamStats,
    inbound: VecDeque<Vec<u8>>,
    ping_pending: bool,
}

pub struct StreamConn {
    cfg: Arc<StreamConfig>,
    shared: Arc<Mutex<SharedState>>,
    wake: Arc<Notify>,
}

impl StreamConn {
    pub fn new(config: StreamConfig, rt: &tokio::runtime::Handle) -> Arc<Self> {
        let cfg = Arc::new(config);
        let shared = Arc::new(Mutex::new(SharedState {
            streams: HashMap::new(),
            next_id: 1,
            closed: false,
            stats: StreamStats::default(),
            inbound: VecDeque::new(),
            ping_pending: false,
        }));
        let wake = Arc::new(Notify::new());

        let loop_cfg = Arc::clone(&cfg);
        let loop_shared = Arc::clone(&shared);
        let loop_wake = Arc::clone(&wake);
        rt.spawn(async move {
            let mut driver = StreamConnLoop::new(loop_cfg, loop_shared, Arc::clone(&loop_wake));
            driver.run().await;
        });

        Arc::new(Self { cfg, shared, wake })
    }

    pub fn is_closed(&self) -> bool {
        self.shared.lock().closed
    }

    pub fn open_stream_count(&self) -> usize {
        self.shared.lock().streams.len()
    }

    pub fn stats(&self) -> StreamStats {
        self.shared.lock().stats
    }

    /// Opens a new client stream to `addr` (`"host:port"`). Returns immediately (1-RTT: `OPEN`
    /// rides in the very first packet alongside initial application data).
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
            let stream = TsubasaStream::new(
                Arc::clone(&self.wake),
                id,
                addr.to_string(),
                true,
                self.cfg.send_buffer,
                self.cfg.stream_window,
            );
            st.streams.insert(id, stream.clone());
            stream
        };
        self.wake.notify_one();
        Ok(s)
    }

    /// Hands a batch of inbound stream-layer packets to this connection.
    pub fn receive_batch(&self, packets: Vec<Vec<u8>>) {
        if packets.is_empty() {
            return;
        }
        {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            st.inbound.extend(packets);
        }
        self.wake.notify_one();
    }

    /// Hands a single inbound stream-layer packet to this connection.
    pub fn receive(&self, packet: Vec<u8>) {
        self.receive_batch(vec![packet]);
    }

    /// Sends a PING so the server rebinds this `StreamConn` token to a newly-rehandshaked UDP session.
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

    pub fn close(&self) {
        let streams: Vec<TsubasaStream> = {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.inbound.clear();
            st.streams.drain().map(|(_, s)| s).collect()
        };
        for s in streams {
            s.fail(StreamError::Closed);
        }
        self.wake.notify_one();
    }
}

struct StreamConnLoop {
    cfg: Arc<StreamConfig>,
    shared: Arc<Mutex<SharedState>>,
    wake: Arc<Notify>,

    pn: u64,
    unacked: VecDeque<Option<SentPacket>>,
    inflight: usize,

    largest_acked: u64,
    have_acked: bool,
    srtt: f64,
    rttvar: f64,
    latest_rtt: f64,
    min_rtt: f64,
    loss_time: Option<Instant>,
    pto_count: usize,
    last_eliciting: Option<Instant>,
    probes_due: usize,
    delivered: u64,
    delivered_at: Instant,
    first_sent_at: Instant,
    app_limited_until: u64,
    cc: StreamBBR,
    next_send: Instant,

    recvd: StreamRangeSet,
    largest_recv: u64,
    largest_at: Option<Instant>,
    elicited_no_ack: usize,
    gap_ack_at: u64,
    last_gap_ack: Option<Instant>,
    ack_thresh: usize,
    ack_delay: f64,
    peer_af_seq: u64,
    af_seq: u64,
    af_thresh: usize,
    af_delay: f64,
    ack_due: Option<Instant>,
    ack_now: bool,

    conn_peer_max: u64,
    conn_sent: u64,
    conn_recv_max: u64,
    conn_recvd: u64,
    conn_consumed: u64,
    conn_consumed_base: u64,
    ctrl: VecDeque<CtrlFrame>,

    last_recv: Instant,
    last_send_at: Instant,
    ping_due: bool,

    // Tail-FEC sender & receiver state
    tail_ring: Vec<SentRecord>,
    tail_pns: VecDeque<u64>,
    tail_due: Option<Instant>,
    tail_tau: f64,
    tail_sent_at: Option<Instant>,
    tail_budget: f64,
    tail_loss_ewma: f64,
    tail_loss_seen: usize,
    tail_repairs_sent: u64,
    tail_small: f64,
    tail_small_at: Instant,

    tail_sets: Vec<TailSet>,
    next_tail_uid: u64,
    recv_ring: Vec<SentRecord>,
    tail_rebuilt: u64,
    rebuilt_reports: Vec<RebuiltReport>,

    reo: StreamReorderTracker,
    later_copies: Vec<LaterCopy>,
    copy_credit: usize,
    new_data: bool,
    backlog: u64,
    burst_left: isize,
    burst_rate: f64,
    lost_count: u64,
    pto_total: u64,
}

impl StreamConnLoop {
    const ACK_EVERY: usize = 8;
    const MAX_ACK_RANGES: usize = 32;
    const MAX_RECV_RANGES: usize = 64;
    const PACKET_THRESH: u64 = 3;
    const MAX_PTO_PROBES: usize = 2;
    const MAX_SHORT_BURST: u64 = 256 << 10;
    const PACING_QUANTUM_SEC: f64 = 0.001;
    const MIN_PACKET_BYTES: usize = 256;
    const NO_PACKET_POLL: Duration = Duration::from_millis(20);
    const MAX_COPIES: u8 = 3;
    const COPY_SHARE: usize = 8;
    const COPY_CREDIT_MAX: usize = 64 << 10;

    // Tail-FEC constants (matching `internal/stream/tail.go`)
    const TAIL_MAX: usize = 64;
    const TAIL_SPAN: u64 = 64;
    const TAIL_RING_SIZE: usize = 128;
    const RECV_RING_SIZE: usize = 256;
    const LOSS_SPAN: usize = 512;
    const TAIL_MIN_LOSS: f64 = 0.003;
    const TAIL_FAIL: f64 = 0.03;
    const TAIL_BUDGET_SHARE: f64 = 0.50;
    const TAIL_START_PACKETS: f64 = 16.0;
    const TAIL_TAU_MIN_SEC: f64 = 0.001;
    const TAIL_TAU_START_SEC: f64 = 0.002;
    const MAX_TAIL_SETS: usize = 16;
    const SMALL_PACKET_BYTES: usize = 512;
    const SMALL_PER_SEC: f64 = 50.0;
    const REBUILT_REPEAT: usize = 3;
    const MAX_REBUILT_REPS: usize = 8;

    fn new(
        cfg: Arc<StreamConfig>,
        shared: Arc<Mutex<SharedState>>,
        wake: Arc<Notify>,
    ) -> Self {
        let now = Instant::now();
        let mss = cfg.initial_mss.max(1200);
        let ack_delay = cfg.max_ack_delay_s;
        Self {
            cfg,
            shared,
            wake,
            pn: 0,
            unacked: VecDeque::new(),
            inflight: 0,
            largest_acked: 0,
            have_acked: false,
            srtt: 0.0,
            rttvar: 0.0,
            latest_rtt: 0.0,
            min_rtt: 0.0,
            loss_time: None,
            pto_count: 0,
            last_eliciting: None,
            probes_due: 0,
            delivered: 0,
            delivered_at: now,
            first_sent_at: now,
            app_limited_until: 0,
            cc: StreamBBR::new(mss, now),
            next_send: now,
            recvd: StreamRangeSet::new(),
            largest_recv: 0,
            largest_at: None,
            elicited_no_ack: 0,
            gap_ack_at: 0,
            last_gap_ack: None,
            ack_thresh: Self::ACK_EVERY,
            ack_delay,
            peer_af_seq: 0,
            af_seq: 0,
            af_thresh: 0,
            af_delay: 0.0,
            ack_due: None,
            ack_now: false,
            conn_peer_max: StreamConfig::PROTOCOL_INITIAL_CONN_WINDOW,
            conn_sent: 0,
            conn_recv_max: StreamConfig::PROTOCOL_INITIAL_CONN_WINDOW,
            conn_recvd: 0,
            conn_consumed: 0,
            conn_consumed_base: 0,
            ctrl: VecDeque::new(),
            last_recv: now,
            last_send_at: now,
            ping_due: false,
            tail_ring: vec![SentRecord::default(); Self::TAIL_RING_SIZE],
            tail_pns: VecDeque::new(),
            tail_due: None,
            tail_tau: Self::TAIL_TAU_START_SEC,
            tail_sent_at: None,
            tail_budget: Self::TAIL_START_PACKETS * (mss as f64),
            tail_loss_ewma: 0.0,
            tail_loss_seen: 0,
            tail_repairs_sent: 0,
            tail_small: 0.0,
            tail_small_at: now,
            tail_sets: Vec::new(),
            next_tail_uid: 1,
            recv_ring: vec![SentRecord::default(); Self::RECV_RING_SIZE],
            tail_rebuilt: 0,
            rebuilt_reports: Vec::new(),
            reo: StreamReorderTracker::new(now),
            later_copies: Vec::new(),
            copy_credit: 0,
            new_data: false,
            backlog: 0,
            burst_left: 0,
            burst_rate: 0.0,
            lost_count: 0,
            pto_total: 0,
        }
    }

    async fn run(&mut self) {
        loop {
            let (closed, got_ping, inbound) = {
                let mut st = self.shared.lock();
                if st.closed {
                    return;
                }
                let p = st.ping_pending;
                st.ping_pending = false;
                let pkts: Vec<Vec<u8>> = st.inbound.drain(..).collect();
                (false, p, pkts)
            };
            if closed {
                return;
            }
            if got_ping {
                self.ping_due = true;
            }

            let now = Instant::now();
            for pkt in inbound {
                self.on_packet(pkt, now);
            }
            let turn_now = Instant::now();
            if self.on_timers(turn_now) {
                return;
            }
            self.send_all(turn_now);
            self.reap();
            self.publish();

            if self.is_closed() {
                return;
            }

            // Truly 0 Hz deadline-driven sleep: parks until the exact next protocol deadline or wakeup.
            let now = Instant::now();
            if let Some(target) = self.next_deadline(now) {
                if target <= now {
                    tokio::task::yield_now().await;
                } else {
                    let sleep_fut =
                        tokio::time::sleep_until(tokio::time::Instant::from_std(target));
                    tokio::select! {
                        biased;
                        _ = self.wake.notified() => {}
                        _ = sleep_fut => {}
                    }
                }
            } else {
                self.wake.notified().await;
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.shared.lock().closed
    }

    fn open_stream_count(&self) -> usize {
        self.shared.lock().streams.len()
    }

    fn close_conn(&self) {
        let streams: Vec<TsubasaStream> = {
            let mut st = self.shared.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.inbound.clear();
            st.streams.drain().map(|(_, s)| s).collect()
        };
        for s in streams {
            s.fail(StreamError::Closed);
        }
    }

    fn stream_for(&self, id: u64) -> Option<TsubasaStream> {
        self.shared.lock().streams.get(&id).cloned()
    }

    fn all_streams_snapshot(&self) -> Vec<TsubasaStream> {
        self.shared.lock().streams.values().cloned().collect()
    }

    // MARK: - Inbound Packet Handling

    fn on_packet(&mut self, packet: Vec<u8>, now: Instant) {
        let Some((rx_pn, frames)) = StreamWireCodec::parse_packet(&packet) else {
            return;
        };
        self.last_recv = now;
        let dup = self.recvd.contains(rx_pn);
        if !dup {
            self.recv_ring[(rx_pn % (Self::RECV_RING_SIZE as u64)) as usize] = SentRecord {
                pn: rx_pn,
                bytes: Some(packet),
            };
        }
        self.recvd.add(rx_pn, rx_pn.wrapping_add(1));
        self.recvd.keep_newest(Self::MAX_RECV_RANGES);

        let mut eliciting = false;
        for f in &frames {
            if f.frame_type != StreamFrameType::Ack
                && f.frame_type != StreamFrameType::Repair
                && f.frame_type != StreamFrameType::Rebuilt
            {
                eliciting = true;
            }
        }

        let gap_cooldown_s = (0.002_f64)
            .max(self.srtt / 16.0)
            .min(self.cfg.max_ack_delay_s);
        let maybe_gap_ack = |ack_now: &mut bool, last_gap_ack: &mut Option<Instant>| {
            if last_gap_ack
                .is_none_or(|t| now.saturating_duration_since(t).as_secs_f64() >= gap_cooldown_s)
            {
                *ack_now = true;
                *last_gap_ack = Some(now);
            }
        };
        if self.largest_at.is_none() || rx_pn > self.largest_recv {
            if self.largest_at.is_some() && rx_pn != self.largest_recv.wrapping_add(1) {
                maybe_gap_ack(&mut self.ack_now, &mut self.last_gap_ack);
                let missing = self.largest_recv.wrapping_add(1);
                if rx_pn < missing.wrapping_add(Self::PACKET_THRESH) {
                    self.gap_ack_at = missing.wrapping_add(Self::PACKET_THRESH);
                }
            } else if self.gap_ack_at != 0 && rx_pn >= self.gap_ack_at {
                maybe_gap_ack(&mut self.ack_now, &mut self.last_gap_ack);
                self.gap_ack_at = 0;
            }
            self.largest_recv = rx_pn;
            self.largest_at = Some(now);
        } else if eliciting {
            maybe_gap_ack(&mut self.ack_now, &mut self.last_gap_ack);
        }
        if eliciting {
            self.elicited_no_ack += 1;
            if self.elicited_no_ack >= self.ack_thresh {
                self.ack_now = true;
            } else if self.ack_due.is_none() {
                self.ack_due = Some(now + Duration::from_secs_f64(self.ack_delay.max(0.0)));
            }
        }
        if dup {
            return;
        }

        let mut notify_list: Vec<ObserverFn> = Vec::new();
        for f in frames {
            match f.frame_type {
                StreamFrameType::Ack => {
                    self.on_ack(&f, now, &mut notify_list);
                }
                StreamFrameType::Repair => {
                    if self.elicited_no_ack > 0 {
                        self.ack_now = true;
                    }
                    self.tail_on_repair(&f, now);
                }
                StreamFrameType::Rebuilt => {
                    self.on_rebuilt(f.off, f.max);
                }
                StreamFrameType::AckFreq => {
                    if f.id > self.peer_af_seq {
                        self.peer_af_seq = f.id;
                        self.ack_thresh =
                            (f.max.clamp(1, Self::ACK_EVERY as u64)) as usize;
                        self.ack_delay =
                            ((f.off as f64) / 1_000_000.0).min(self.cfg.max_ack_delay_s);
                    }
                }
                StreamFrameType::Stream => {
                    if let Some(s) = self.stream_for(f.id) {
                        let (delta_high, reset_code, notify) =
                            s.ingest_data(f.off, f.data, f.fin);
                        self.conn_recvd = self.conn_recvd.wrapping_add(delta_high);
                        if let Some(code) = reset_code {
                            self.reset_stream(&s, code);
                        }
                        if let Some(cb) = notify {
                            notify_list.push(cb);
                        }
                    }
                }
                StreamFrameType::MaxData => {
                    if f.id == 0 {
                        if f.max > self.conn_peer_max {
                            self.conn_peer_max = f.max;
                        }
                    } else if let Some(s) = self.stream_for(f.id) {
                        let mut st = s.inner.state.lock();
                        if f.max > st.peer_max {
                            st.peer_max = f.max;
                        }
                    }
                }
                StreamFrameType::Reset => {
                    if let Some(s) = self.stream_for(f.id) {
                        {
                            let mut st = s.inner.state.lock();
                            st.reset_recv = true;
                        }
                        s.fail(StreamError::Reset(f.code));
                    }
                }
                StreamFrameType::Open | StreamFrameType::Ping | StreamFrameType::Datagram => {}
            }
        }

        if !self.tail_sets.is_empty() {
            self.tail_on_data(rx_pn, now);
        }
        for cb in notify_list {
            cb();
        }
    }

    // MARK: - ACK, RTT & RFC 9002 Loss Detection

    fn on_ack(
        &mut self,
        f: &StreamWireFrame,
        now: Instant,
        notify_list: &mut Vec<ObserverFn>,
    ) {
        if f.ranges.is_empty() {
            return;
        }
        let largest = f.ranges[0].hi;
        let lowest = f.ranges[f.ranges.len() - 1].lo;
        let mut spurious: Vec<(u8, usize, bool)> = Vec::new();
        let _ = self.reo.acked_with(&f.ranges, now, |phase, size, copied| {
            spurious.push((phase, size, copied));
        });
        for (phase, size, copied) in spurious {
            self.cc.undo_lost(phase, size);
            if !copied {
                self.tail_undo_lost();
            }
            self.lost_count = self.lost_count.saturating_sub(1);
        }

        let mut newest_acked: Option<(u64, Instant, u64, Instant, Instant, bool)> = None;
        let mut acked_any = false;

        let mut acked_packets = Vec::new();
        for slot in self.unacked.iter_mut() {
            let Some(p) = slot.as_mut() else {
                continue;
            };
            if p.pn > largest {
                break;
            }
            if !StreamWireCodec::in_ranges(&f.ranges, p.pn) {
                if p.pn >= lowest {
                    p.gap_seen = true;
                }
                continue;
            }
            let pkt = slot.take().unwrap();
            acked_any = true;
            acked_packets.push(pkt);
        }

        if !acked_any {
            return;
        }

        for p in acked_packets {
            self.cc.fate_of(p.phase, p.size, false);
            if !p.copied {
                self.tail_on_fate((p.gap_seen && p.repaired_at.is_some()) || p.rebuilt);
            }
            self.inflight = self.inflight.saturating_sub(p.size);
            self.delivered = self.delivered.wrapping_add(p.size as u64);
            self.delivered_at = now;
            if newest_acked.is_none_or(|(npn, ..)| p.pn > npn) {
                newest_acked = Some((
                    p.pn,
                    p.at,
                    p.delivered,
                    p.delivered_at,
                    p.first_sent_at,
                    p.app_limited,
                ));
            }
            self.on_frames_acked(&p.frames, notify_list);
        }

        if !self.have_acked || largest > self.largest_acked {
            self.largest_acked = largest;
            self.have_acked = true;
        }

        let mut rs = RateSample::default();
        if let Some((npn, nat, ndel, ndel_at, nfirst_at, napp_lim)) = newest_acked {
            if npn == largest {
                let raw_sample = now.saturating_duration_since(nat).as_secs_f64();
                let sample = if raw_sample > 0.0 {
                    raw_sample
                } else {
                    0.000_001
                };
                self.update_rtt(sample, (f.ack_delay as f64) / 1_000_000.0);
                rs.rtt = self.latest_rtt;
            }
            self.first_sent_at = nat;
            let send_int = nat.saturating_duration_since(nfirst_at).as_secs_f64();
            let ack_int = now.saturating_duration_since(ndel_at).as_secs_f64();
            let interval = send_int.max(ack_int);
            let floor = if self.min_rtt > 0.0 {
                self.min_rtt
            } else {
                0.001
            };
            if interval >= floor / 2.0 && interval > 0.0 {
                rs.rate = (self.delivered.wrapping_sub(ndel) as f64) / interval;
            }
            rs.prior_delivered = ndel;
            rs.app_limited = napp_lim;
        }

        if self.app_limited_until > 0 && self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        self.pto_count = 0;
        self.detect_lost(now);
        self.cc.on_ack(now, self.delivered, rs, self.inflight);
        self.compact_unacked();
    }

    fn update_rtt(&mut self, sample: f64, raw_delay: f64) {
        if sample <= 0.0 {
            return;
        }
        self.latest_rtt = sample;
        if self.min_rtt == 0.0 || sample < self.min_rtt {
            self.min_rtt = sample;
        }
        let delay = raw_delay.min(self.cfg.max_ack_delay_s);
        let adj = if sample - delay >= self.min_rtt {
            sample - delay
        } else {
            sample
        };
        if self.srtt == 0.0 {
            self.srtt = adj;
            self.rttvar = adj / 2.0;
            return;
        }
        let diff = (self.srtt - adj).abs();
        self.rttvar = (3.0 * self.rttvar + diff) / 4.0;
        self.srtt = (7.0 * self.srtt + adj) / 8.0;
    }

    fn on_frames_acked(&self, frames: &[SentFrame], notify_list: &mut Vec<ObserverFn>) {
        for f in frames {
            match f.frame_type {
                StreamFrameType::Stream => {
                    if let Some(s) = self.stream_for(f.id) {
                        let obs = {
                            let mut st = s.inner.state.lock();
                            st.acked.add(f.off, f.off.wrapping_add(f.len));
                            st.retx.remove(f.off, f.off.wrapping_add(f.len));
                            if f.fin {
                                st.fin_acked = true;
                            }
                            s.release_acked_locked(&mut st)
                        };
                        if let Some(cb) = obs {
                            notify_list.push(cb);
                        }
                    }
                }
                StreamFrameType::Open => {
                    if let Some(s) = self.stream_for(f.id) {
                        s.inner.state.lock().open_acked = true;
                    }
                }
                StreamFrameType::Reset => {
                    if let Some(s) = self.stream_for(f.id) {
                        s.inner.state.lock().reset_acked = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn detect_lost(&mut self, now: Instant) {
        self.loss_time = None;
        if !self.have_acked {
            return;
        }
        let rtt = self.latest_rtt.max(self.srtt);
        let delay_sec = (0.001_f64).max(rtt * 9.0 / 8.0 + self.reo.extra_seconds(self.min_rtt));
        let delay_dur = Duration::from_secs_f64(delay_sec);
        self.reo.decay(now, self.srtt);

        let rebuilt_extra =
            Duration::from_secs_f64((Self::REBUILT_REPEAT as f64) * self.copy_gap_seconds());
        let count_rule_base = self.reo.count_rule();

        let mut lost_pkts = Vec::new();
        for slot in self.unacked.iter_mut() {
            let Some(p) = slot.as_ref() else {
                continue;
            };
            if p.pn > self.largest_acked {
                break;
            }
            let mut ref_t = p.at;
            let mut count_ok = count_rule_base;
            if let Some(rep_at) = p.repaired_at {
                ref_t = rep_at + rebuilt_extra;
                count_ok = false;
            }
            if let Some(lca) = p.last_copy_at {
                if lca > ref_t {
                    ref_t = lca;
                    count_ok = false;
                }
            }
            let timed_out = now >= ref_t && now.duration_since(ref_t).as_secs_f64() >= delay_sec;
            if (count_ok && self.largest_acked >= p.pn.wrapping_add(Self::PACKET_THRESH))
                || timed_out
            {
                let pkt = slot.take().unwrap();
                lost_pkts.push(pkt);
                continue;
            }
            let due = ref_t + delay_dur;
            if self.loss_time.is_none_or(|lt| due < lt) {
                self.loss_time = Some(due);
            }
            if ref_t == p.at {
                break;
            }
        }

        for p in lost_pkts {
            self.inflight = self.inflight.saturating_sub(p.size);
            self.cc.fate_of(p.phase, p.size, true);
            if !p.copied {
                self.tail_on_fate(true);
            }
            self.lost_count = self.lost_count.wrapping_add(1);
            self.reo
                .declared_meta(p.pn, p.repaired_at.is_some(), p.phase, p.size, p.copied);
            self.on_lost(&p.frames);
        }
    }

    fn on_lost(&mut self, frames: &[SentFrame]) {
        for f in frames {
            match f.frame_type {
                StreamFrameType::Stream => {
                    if let Some(s) = self.stream_for(f.id) {
                        let mut st = s.inner.state.lock();
                        if st.reset_sent || st.reset_recv {
                            continue;
                        }
                        st.retx.add(f.off, f.off.wrapping_add(f.len));
                        st.retx_tries
                            .insert(f.off, f.tries.wrapping_add(1).min(Self::MAX_COPIES));
                        let sb = st.send_base;
                        st.retx.trim_below(sb);
                        let overlaps = st.acked.overlapping(f.off, f.off.wrapping_add(f.len));
                        for a in overlaps {
                            st.retx.remove(a.start, a.end);
                        }
                        if f.fin && !st.fin_acked {
                            st.fin_sent = false;
                        }
                    }
                }
                StreamFrameType::Open => {
                    if let Some(s) = self.stream_for(f.id) {
                        let mut st = s.inner.state.lock();
                        if !st.open_acked {
                            st.open_sent = false;
                        }
                    }
                }
                StreamFrameType::MaxData | StreamFrameType::Reset => {
                    self.ctrl.push_back(CtrlFrame {
                        frame_type: f.frame_type,
                        id: f.id,
                        max: f.max,
                        off: 0,
                        code: f.code,
                    });
                }
                StreamFrameType::AckFreq => {
                    if f.id == self.af_seq {
                        self.ctrl.push_back(CtrlFrame {
                            frame_type: StreamFrameType::AckFreq,
                            id: f.id,
                            max: f.max,
                            off: f.off,
                            code: 0,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    fn compact_unacked(&mut self) {
        while matches!(self.unacked.front(), Some(None)) {
            self.unacked.pop_front();
        }
    }

    // MARK: - Timers & 0 Hz Deadline Scheduling

    fn pto_from(&self) -> Option<Instant> {
        let le = self.last_eliciting?;
        if let Some(ts) = self.tail_sent_at {
            if ts > le {
                return Some(ts);
            }
        }
        Some(le)
    }

    fn pto_seconds(&self) -> f64 {
        let s = if self.srtt > 0.0 {
            self.srtt
        } else {
            self.cfg.initial_rtt_s
        };
        let mut v = if self.srtt > 0.0 {
            self.rttvar
        } else {
            self.cfg.initial_rtt_s / 2.0
        };
        if 4.0 * v < 0.001 {
            v = 0.00025;
        }
        let scale = (1u64 << self.pto_count.min(10)) as f64;
        (s + 4.0 * v + self.cfg.max_ack_delay_s) * scale
    }

    fn keeps_alive(&self) -> bool {
        self.cfg.keepalive_s > 0.0 && self.inflight == 0 && self.open_stream_count() > 0
    }

    /// Returns `true` if connection was closed by idle timeout.
    fn on_timers(&mut self, now: Instant) -> bool {
        if self.cfg.idle_timeout_s > 0.0
            && now.saturating_duration_since(self.last_recv).as_secs_f64() > self.cfg.idle_timeout_s
        {
            if let Some(ref log) = self.cfg.log {
                log(format!(
                    "stream: idle for {}s -> closing",
                    self.cfg.idle_timeout_s as u64
                ));
            }
            self.close_conn();
            return true;
        }
        if self.keeps_alive()
            && !self.ping_due
            && now.saturating_duration_since(self.last_send_at).as_secs_f64()
                >= self.cfg.keepalive_s
        {
            self.ping_due = true;
        }
        if self.loss_time.is_some_and(|lt| now >= lt) {
            self.detect_lost(now);
            self.compact_unacked();
        }
        if self.inflight > 0 {
            if let Some(from) = self.pto_from() {
                if now.saturating_duration_since(from).as_secs_f64() >= self.pto_seconds() {
                    self.pto_count = (self.pto_count + 1).min(10);
                    self.pto_total = self.pto_total.wrapping_add(1);
                    self.probes_due = Self::MAX_PTO_PROBES;
                    self.last_eliciting = Some(now);
                }
            }
        }
        if self.ack_due.is_some_and(|ad| now >= ad) {
            self.ack_now = true;
        }
        let mp = (self.cfg.max_packet)();
        if mp >= Self::MIN_PACKET_BYTES {
            self.tail_on_timer(now, mp);
        }
        false
    }

    fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        let mut consider = |t: Option<Instant>| {
            if let Some(t) = t {
                if next.is_none_or(|n| t < n) {
                    next = Some(t);
                }
            }
        };

        consider(self.ack_due);
        consider(self.loss_time);
        if self.cfg.idle_timeout_s > 0.0 {
            consider(Some(
                self.last_recv + Duration::from_secs_f64(self.cfg.idle_timeout_s + 0.005),
            ));
        }
        if self.keeps_alive() {
            consider(Some(
                self.last_send_at + Duration::from_secs_f64(self.cfg.keepalive_s),
            ));
        }
        consider(self.tail_due);
        if let Some(first_copy) = self.later_copies.first() {
            consider(Some(first_copy.at));
        }
        if self.inflight > 0 {
            if let Some(from) = self.pto_from() {
                consider(Some(from + Duration::from_secs_f64(self.pto_seconds())));
            }
        }
        let mp = (self.cfg.max_packet)();
        if self.want_send() && self.inflight + mp <= self.cc.cwnd() {
            let pq = Duration::from_secs_f64(Self::PACING_QUANTUM_SEC);
            let target = self.next_send.checked_sub(pq).unwrap_or(self.next_send);
            consider(Some(target));
        }
        if let Some(target) = next {
            let d = target.saturating_duration_since(now);
            if mp < Self::MIN_PACKET_BYTES && d < Self::NO_PACKET_POLL {
                return Some(now + Self::NO_PACKET_POLL);
            }
        }
        next
    }

    // MARK: - Sending, Pacing & Dynamic ACKFREQ / MAXDATA

    fn has_unsent(&self) -> bool {
        for s in self.all_streams_snapshot() {
            let st = s.inner.state.lock();
            if !st.reset_sent
                && !st.reset_recv
                && (st.send_next < st.fin_off() || !st.retx.is_empty())
            {
                return true;
            }
        }
        false
    }

    fn want_send(&self) -> bool {
        if !self.ctrl.is_empty() || self.probes_due > 0 || self.ping_due {
            return true;
        }
        let conn_credit = self.conn_peer_max > self.conn_sent;
        for s in self.all_streams_snapshot() {
            let st = s.inner.state.lock();
            if st.has_sendable(s.inner.local, conn_credit) {
                return true;
            }
        }
        false
    }

    fn queue_ack_frequency(&mut self) {
        if self.srtt <= 0.0 {
            return;
        }
        let mp = Self::MIN_PACKET_BYTES.max((self.cfg.max_packet)());
        let every = (self.cc.cwnd() / (4 * mp)).clamp(1, Self::ACK_EVERY);
        let delay = (self.srtt / 4.0).clamp(0.001, self.cfg.max_ack_delay_s);
        if every == self.af_thresh && delay > self.af_delay * 0.75 && delay < self.af_delay * 1.25 {
            return;
        }
        self.af_seq = self.af_seq.wrapping_add(1);
        self.af_thresh = every;
        self.af_delay = delay;
        self.ctrl.push_back(CtrlFrame {
            frame_type: StreamFrameType::AckFreq,
            id: self.af_seq,
            max: every as u64,
            off: (delay * 1_000_000.0) as u64,
            code: 0,
        });
    }

    fn queue_window_updates(&mut self) {
        self.backlog = 0;
        let ss = self.all_streams_snapshot();
        let mut consumed_sum = 0u64;
        let mut resets: Vec<(TsubasaStream, u8)> = Vec::new();
        for s in &ss {
            let mut st = s.inner.state.lock();
            if st.want_reset && !st.reset_sent {
                resets.push((s.clone(), st.reset_code));
            }
            consumed_sum = consumed_sum.wrapping_add(st.consumed_total());
            if !st.reset_sent && !st.reset_recv {
                self.backlog = self
                    .backlog
                    .wrapping_add(st.fin_off().wrapping_sub(st.send_next))
                    .wrapping_add(st.retx.total_size());
            }
            if !st.fin_recv && !st.reset_recv && !st.reset_sent {
                let c = st.consumed_total();
                if st.recv_max.wrapping_sub(c) < self.cfg.stream_window / 2 {
                    st.recv_max = c.wrapping_add(self.cfg.stream_window);
                    self.ctrl.push_back(CtrlFrame {
                        frame_type: StreamFrameType::MaxData,
                        id: s.inner.id,
                        max: st.recv_max,
                        off: 0,
                        code: 0,
                    });
                }
            }
        }
        for (s, code) in resets {
            self.reset_stream(&s, code);
        }
        self.conn_consumed = self.conn_consumed_base.wrapping_add(consumed_sum);
        if self.conn_recv_max.wrapping_sub(self.conn_consumed) < self.cfg.conn_window / 2 {
            self.conn_recv_max = self.conn_consumed.wrapping_add(self.cfg.conn_window);
            self.ctrl.push_back(CtrlFrame {
                frame_type: StreamFrameType::MaxData,
                id: 0,
                max: self.conn_recv_max,
                off: 0,
                code: 0,
            });
        }
    }

    fn send_all(&mut self, initial_now: Instant) {
        let mut now = initial_now;
        self.send_copies(now);
        self.queue_window_updates();
        self.queue_ack_frequency();

        if self.backlog == 0 && self.inflight > 0 {
            self.tail_on_idle(now);
        }
        if self.inflight == 0
            && self.backlog > 0
            && self.backlog <= Self::MAX_SHORT_BURST
            && self.burst_left <= 0
        {
            let rtt = if self.srtt > 0.0 {
                self.srtt
            } else {
                self.cfg.initial_rtt_s
            };
            self.burst_left = self.backlog as isize;
            self.burst_rate = (self.backlog as f64) / (0.001_f64).max(rtt / 4.0);
        }
        let bdp = self.cc.bdp(1.0) as u64;
        if (self.cc.bandwidth() > 0.0
            && (self.inflight as u64).wrapping_add(self.backlog) < bdp)
            || (self.cc.bandwidth() == 0.0
                && self.backlog < (self.cfg.max_packet)() as u64
                && self.inflight < self.cc.cwnd())
        {
            let lim = self
                .delivered
                .wrapping_add(self.inflight as u64)
                .wrapping_add(self.backlog)
                .wrapping_add(1);
            if lim > self.app_limited_until {
                self.app_limited_until = lim;
            }
        }

        for _ in 0..1024 {
            let mp = (self.cfg.max_packet)();
            if mp < Self::MIN_PACKET_BYTES {
                return;
            }
            let probe = self.probes_due > 0;
            let cwnd_ok = self.inflight + mp <= self.cc.cwnd();
            let pacing_ok =
                self.next_send.saturating_duration_since(now).as_secs_f64() <= Self::PACING_QUANTUM_SEC;
            if !probe && !(cwnd_ok && pacing_ok) {
                if self.ack_now {
                    let _ = self.send_packet(now, mp, false);
                }
                if !self.want_send() {
                    self.tail_on_idle(now);
                }
                return;
            }
            let (sent, eliciting) = self.send_packet(now, mp, true);
            if !sent {
                if cwnd_ok && !self.has_unsent() {
                    self.app_limited_until = self
                        .delivered
                        .wrapping_add(self.inflight as u64)
                        .wrapping_add(1);
                    self.tail_on_idle(now);
                }
                return;
            }
            if probe && eliciting {
                self.probes_due -= 1;
            }
            if !eliciting {
                return;
            }
            now = Instant::now();
        }
    }

    fn send_packet(&mut self, now: Instant, max_packet: usize, with_data: bool) -> (bool, bool) {
        self.pn = self.pn.wrapping_add(1);
        let cur_pn = self.pn;
        self.new_data = false;

        let mut b = Vec::with_capacity(max_packet);
        StreamWireCodec::append_uvarint(&mut b, cur_pn);

        let mut has_ack = false;
        let ack_rides = !self.ack_now;
        if self.ack_now || (self.ack_due.is_some() && with_data) {
            let ranges = self.recvd.ack_ranges(Self::MAX_ACK_RANGES);
            if !ranges.is_empty() {
                // Rebuilt reports MUST precede ACK so peer marks packets rebuilt before processing ACK
                for r in &self.rebuilt_reports {
                    StreamWireCodec::append_rebuilt(&mut b, r.first, r.bitmap);
                }
                let delay_us = self
                    .largest_at
                    .map(|la| now.saturating_duration_since(la).as_micros() as u64)
                    .unwrap_or(0);
                StreamWireCodec::append_ack(&mut b, &ranges, delay_us);
                has_ack = true;
            }
        }

        let mut frames = Vec::new();
        if with_data {
            self.fill(&mut b, max_packet, &mut frames);
            if frames.is_empty() && self.ping_due && self.probes_due == 0 {
                b.push(StreamFrameType::Ping as u8);
                frames.push(SentFrame::new(StreamFrameType::Ping));
            }
            if frames.is_empty() && self.probes_due > 0 && !self.probe_data(&mut b, max_packet, &mut frames) {
                b.push(StreamFrameType::Ping as u8);
                frames.push(SentFrame::new(StreamFrameType::Ping));
            }
        }

        if frames.is_empty() && (!has_ack || ack_rides) {
            self.pn = self.pn.wrapping_sub(1);
            return (false, false);
        }

        if has_ack {
            self.ack_now = false;
            self.ack_due = None;
            self.elicited_no_ack = 0;
            self.last_gap_ack = Some(now);
            self.rebuilt_sent();
            if !self.rebuilt_reports.is_empty() {
                self.ack_due = Some(now + Duration::from_secs_f64(self.copy_gap_seconds()));
            }
        }

        let carries_data = frames
            .iter()
            .any(|f| f.frame_type == StreamFrameType::Stream || f.frame_type == StreamFrameType::Datagram);
        let pkt_len = b.len();
        let _ = (self.cfg.send)(&b);

        let copies = self.copies_for(&frames, pkt_len);
        if copies > 0 {
            let gap = self.copy_gap_seconds();
            for i in 1..=copies {
                let lc = LaterCopy {
                    at: now + Duration::from_secs_f64((i as f64) * gap),
                    bytes: b.clone(),
                };
                let idx = self
                    .later_copies
                    .iter()
                    .position(|x| x.at > lc.at)
                    .unwrap_or(self.later_copies.len());
                self.later_copies.insert(idx, lc);
            }
        }
        let fresh = self.new_data;
        self.tail_on_sent(cur_pn, b, carries_data, fresh, now);

        if frames.is_empty() {
            return (true, false);
        }

        self.ping_due = false;
        self.last_send_at = now;
        if self.inflight == 0 {
            self.first_sent_at = now;
            self.delivered_at = now;
        }
        let limited = self.app_limited_until > 0 || !carries_data || self.cc.mode == BbrMode::ProbeRtt;
        let phase = if copies > 0 {
            StreamBBR::PHASE_UNCOUNTED
        } else {
            self.cc.phase(limited)
        };
        let last_copy_at = if copies > 0 {
            Some(now + Duration::from_secs_f64((copies as f64) * self.copy_gap_seconds()))
        } else {
            None
        };
        self.unacked.push_back(Some(SentPacket {
            pn: cur_pn,
            at: now,
            size: pkt_len,
            frames,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent_at: self.first_sent_at,
            app_limited: limited,
            phase,
            gap_seen: false,
            rebuilt: false,
            copied: copies > 0,
            last_copy_at,
            repaired_at: None,
        }));
        self.inflight += pkt_len;
        self.last_eliciting = Some(now);

        let rtt = if self.srtt > 0.0 {
            self.srtt
        } else {
            self.cfg.initial_rtt_s
        };
        let mut rate = self.cc.pacing_rate(rtt);
        if self.burst_left > 0 {
            rate = rate.max(self.burst_rate);
            self.burst_left -= pkt_len as isize;
        }
        if rate > 0.0 {
            let gap = (pkt_len as f64) / rate;
            let floor = now.checked_sub(Duration::from_millis(2)).unwrap_or(now);
            if self.next_send < floor {
                self.next_send = floor;
            }
            self.next_send += Duration::from_secs_f64(gap);
        }
        (true, true)
    }

    fn fill(&mut self, b: &mut Vec<u8>, max_packet: usize, frames: &mut Vec<SentFrame>) {
        while let Some(&f) = self.ctrl.front() {
            let start_len = b.len();
            match f.frame_type {
                StreamFrameType::MaxData => StreamWireCodec::append_max_data(b, f.id, f.max),
                StreamFrameType::Reset => StreamWireCodec::append_reset(b, f.id, f.code),
                StreamFrameType::AckFreq => {
                    StreamWireCodec::append_ack_freq(b, f.id, f.max, f.off)
                }
                _ => {}
            }
            if b.len() > max_packet {
                b.truncate(start_len);
                break;
            }
            let mut sf = SentFrame::new(f.frame_type);
            sf.id = f.id;
            sf.off = f.off;
            sf.max = f.max;
            sf.code = f.code;
            frames.push(sf);
            self.ctrl.pop_front();
        }

        let ss = self.all_streams_snapshot();
        if ss.is_empty() {
            return;
        }
        let n = ss.len();
        for pass in 0..2 {
            let retx_pass = pass == 0;
            for k in 0..n {
                let s = &ss[((self.pn as usize).wrapping_add(k)) % n];
                if max_packet.saturating_sub(b.len()) <= STREAM_FRAME_OVERHEAD {
                    return;
                }
                self.fill_stream(s, b, max_packet, frames, retx_pass);
            }
        }
    }

    fn fill_stream(
        &mut self,
        s: &TsubasaStream,
        b: &mut Vec<u8>,
        max_packet: usize,
        frames: &mut Vec<SentFrame>,
        retx: bool,
    ) {
        let mut st = s.inner.state.lock();
        if st.reset_sent || st.reset_recv {
            return;
        }
        if s.inner.local && !st.open_sent {
            let start_len = b.len();
            StreamWireCodec::append_open(b, s.inner.id, &s.inner.addr);
            if b.len() + STREAM_FRAME_OVERHEAD < max_packet {
                let mut sf = SentFrame::new(StreamFrameType::Open);
                sf.id = s.inner.id;
                frames.push(sf);
                st.open_sent = true;
            } else {
                b.truncate(start_len);
                return;
            }
        }

        loop {
            let room = max_packet.saturating_sub(b.len() + STREAM_FRAME_OVERHEAD);
            if room == 0 {
                return;
            }
            let off: u64;
            let n: u64;
            let mut tries = 0u8;
            let mut fin = false;
            let fo = st.fin_off();

            if retx {
                if let Some(r) = st.retx.first() {
                    off = r.start;
                    let mut len = r.end - r.start;
                    tries = st.retx_tries.remove(&off).unwrap_or(0);
                    if len > room as u64 {
                        len = room as u64;
                        if tries > 0 {
                            st.retx_tries.insert(off.wrapping_add(len), tries);
                        }
                    }
                    n = len;
                    st.retx.remove(off, off.wrapping_add(n));
                } else if st.write_closed
                    && !st.fin_sent
                    && st.send_next == fo
                    && st.acked.covers(st.send_base, fo)
                {
                    off = fo;
                    n = 0;
                    fin = true;
                } else {
                    return;
                }
            } else {
                let mut end = fo;
                let mut limit = st.peer_max;
                if self.conn_peer_max > self.conn_sent {
                    let cl = st.send_next.wrapping_add(self.conn_peer_max - self.conn_sent);
                    if cl < limit {
                        limit = cl;
                    }
                } else {
                    limit = st.send_next;
                }
                if end > limit {
                    end = limit;
                }
                if st.send_next >= end {
                    if st.write_closed && !st.fin_sent && st.send_next == fo {
                        off = st.send_next;
                        n = 0;
                        fin = true;
                    } else {
                        return;
                    }
                } else {
                    off = st.send_next;
                    n = (end - st.send_next).min(room as u64);
                    st.send_next = st.send_next.wrapping_add(n);
                    self.conn_sent = self.conn_sent.wrapping_add(n);
                    self.new_data = true;
                }
            }

            if st.write_closed && off.wrapping_add(n) == fo && !st.fin_acked {
                fin = true;
            }
            if !st.has(off, n) {
                continue;
            }
            StreamWireCodec::append_stream_header(b, s.inner.id, off, n, fin);
            if n > 0 {
                let base = st.send_base;
                st.send_q.append_at(b, (off - base) as usize, n as usize);
            }
            let mut sf = SentFrame::new(StreamFrameType::Stream);
            sf.id = s.inner.id;
            sf.off = off;
            sf.len = n;
            sf.fin = fin;
            sf.tries = tries;
            frames.push(sf);
            if fin {
                st.fin_sent = true;
            }
            if n == 0 {
                return;
            }
        }
    }

    fn probe_data(&self, b: &mut Vec<u8>, max_packet: usize, frames: &mut Vec<SentFrame>) -> bool {
        for slot in &self.unacked {
            let Some(p) = slot.as_ref() else {
                continue;
            };
            let mut added = false;
            for &orig_f in &p.frames {
                if orig_f.frame_type != StreamFrameType::Stream {
                    continue;
                }
                let Some(s) = self.stream_for(orig_f.id) else {
                    continue;
                };
                let mut f = orig_f;
                let st = s.inner.state.lock();
                let mut ok = st.has(f.off, f.len)
                    && !st.acked.covers(f.off, f.off.wrapping_add(f.len));
                if !ok && f.fin && !st.fin_acked {
                    f.off = f.off.wrapping_add(f.len);
                    f.len = 0;
                    ok = true;
                }
                if ok
                    && !st.reset_sent
                    && !st.reset_recv
                    && b.len() + STREAM_FRAME_OVERHEAD + (f.len as usize) <= max_packet
                {
                    StreamWireCodec::append_stream_header(b, f.id, f.off, f.len, f.fin);
                    if f.len > 0 {
                        let base = st.send_base;
                        st.send_q
                            .append_at(b, (f.off - base) as usize, f.len as usize);
                    }
                    f.tries = f.tries.wrapping_add(1).min(Self::MAX_COPIES);
                    frames.push(f);
                    added = true;
                }
            }
            if added {
                return true;
            }
        }
        false
    }

    fn reset_stream(&mut self, s: &TsubasaStream, code: u8) {
        let already = {
            let mut st = s.inner.state.lock();
            let prev = st.reset_sent;
            st.reset_sent = true;
            prev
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

    fn reap(&mut self) {
        let reaped_consumed = {
            let mut shared = self.shared.lock();
            let mut delta = 0u64;
            let mut to_remove = Vec::new();
            for (&id, s) in &shared.streams {
                let st = s.inner.state.lock();
                if st.finished() {
                    delta = delta.wrapping_add(st.consumed_total());
                    to_remove.push(id);
                }
            }
            for id in to_remove {
                shared.streams.remove(&id);
            }
            delta
        };
        self.conn_consumed_base = self.conn_consumed_base.wrapping_add(reaped_consumed);
    }

    fn publish(&self) {
        let mut st = self.shared.lock();
        st.stats = StreamStats {
            srtt_ms: self.srtt * 1000.0,
            min_rtt_ms: self.min_rtt * 1000.0,
            bandwidth_bps: self.cc.bandwidth(),
            cwnd: self.cc.cwnd(),
            inflight: self.inflight,
            streams: st.streams.len(),
            tail_repairs: self.tail_repairs_sent,
            tail_rebuilt: self.tail_rebuilt,
            lost: self.lost_count,
            ptos: self.pto_total,
            loss_rate: if self.cc.fate_runs > 0 {
                self.cc.loss_down
            } else {
                -1.0
            },
        };
    }

    // MARK: - Multi-Copy Retransmit Helpers

    fn copy_gap_seconds(&self) -> f64 {
        let rtt = if self.srtt > 0.0 {
            self.srtt
        } else {
            self.cfg.initial_rtt_s
        };
        (rtt / 16.0).clamp(0.002, 0.020)
    }

    fn send_copies(&mut self, now: Instant) {
        let mut n = 0usize;
        for lc in &self.later_copies {
            if lc.at > now {
                break;
            }
            let _ = (self.cfg.send)(&lc.bytes);
            n += 1;
        }
        if n > 0 {
            self.later_copies.drain(0..n);
        }
    }

    fn copies_for(&mut self, frames: &[SentFrame], size: usize) -> usize {
        self.copy_credit = (self.copy_credit + size / Self::COPY_SHARE).min(Self::COPY_CREDIT_MAX);
        let want = Self::packet_copies(frames);
        let mut got = 0usize;
        while got < want && self.copy_credit >= size {
            self.copy_credit -= size;
            got += 1;
        }
        got
    }

    fn packet_copies(frames: &[SentFrame]) -> usize {
        let mut most = 0u8;
        for f in frames {
            if f.frame_type == StreamFrameType::Stream && f.tries > most {
                most = f.tries;
            }
        }
        (most as usize).saturating_sub(1)
    }

    // MARK: - Tail-FEC (bit-exact with `internal/stream/tail.go`)

    fn tail_on_sent(&mut self, pn: u64, bytes: Vec<u8>, data: bool, fresh: bool, now: Instant) {
        if !data {
            return;
        }
        let blen = bytes.len() as f64;
        self.tail_ring[(pn % (Self::TAIL_RING_SIZE as u64)) as usize] = SentRecord {
            pn,
            bytes: Some(bytes),
        };
        self.tail_pns.push_back(pn);
        while self.tail_pns.len() > Self::TAIL_MAX
            || self
                .tail_pns
                .front()
                .is_some_and(|&f| pn.wrapping_sub(f) >= Self::TAIL_SPAN)
        {
            self.tail_pns.pop_front();
        }
        self.tail_budget = (self.tail_budget + Self::TAIL_BUDGET_SHARE * blen).min(64.0 * blen);
        if !fresh {
            return;
        }
        self.tail_due = None;
        if let Some(sent_at) = self.tail_sent_at {
            let quarter = (self.srtt / 4.0).max(0.002);
            if now.saturating_duration_since(sent_at).as_secs_f64() < quarter {
                self.tail_tau = (2.0 * self.tail_tau).min(quarter);
            }
            self.tail_sent_at = None;
        }
    }

    fn tail_on_fate(&mut self, lost: bool) {
        let x = if lost { 1.0 } else { 0.0 };
        if self.tail_loss_seen < Self::LOSS_SPAN {
            self.tail_loss_seen += 1;
        }
        self.tail_loss_ewma += (x - self.tail_loss_ewma) / (self.tail_loss_seen as f64);
    }

    fn tail_undo_lost(&mut self) {
        if self.tail_loss_seen > 0 {
            self.tail_loss_ewma =
                (self.tail_loss_ewma - 1.0 / (self.tail_loss_seen as f64)).max(0.0);
        }
    }

    fn tail_on_idle(&mut self, now: Instant) {
        if self.cfg.tail_repair && !self.tail_pns.is_empty() && self.tail_due.is_none() {
            self.tail_due = Some(now + Duration::from_secs_f64(self.tail_tau));
        }
    }

    fn tail_on_timer(&mut self, now: Instant, max_packet: usize) {
        let Some(due) = self.tail_due else {
            return;
        };
        if now < due {
            return;
        }
        self.tail_due = None;
        if self.tail_sent_at.is_some() {
            self.tail_tau = (self.tail_tau / 2.0).max(Self::TAIL_TAU_MIN_SEC);
        }
        let mut pns: Vec<u64> = self.tail_pns.drain(..).collect();
        if self.tail_loss_ewma < Self::TAIL_MIN_LOSS || pns.is_empty() {
            return;
        }

        let p = self.tail_loss_ewma;
        let mut e = 0usize;
        for &num in &pns {
            let r = &self.tail_ring[(num % (Self::TAIL_RING_SIZE as u64)) as usize];
            let Some(ref b) = r.bytes else {
                return;
            };
            if r.pn != num {
                return;
            }
            e = e.max(b.len().div_ceil(2) + SYM_OVERHEAD);
        }

        self.tail_small = (self.tail_small
            + now.saturating_duration_since(self.tail_small_at).as_secs_f64() * Self::SMALL_PER_SEC)
            .min(Self::SMALL_PER_SEC);
        self.tail_small_at = now;

        let mut k = pns.len();
        let mut n = Self::tail_repairs_for(p, k);
        if k == 1 && 2 * e <= Self::SMALL_PACKET_BYTES && self.tail_small >= 1.0 {
            self.tail_small -= 1.0;
        } else {
            let denom = (2 * (e + REPAIR_HEADER)) as f64;
            let afford = if self.tail_budget > 0.0 && denom > 0.0 {
                (self.tail_budget / denom) as usize
            } else {
                0
            };
            if n > afford {
                let mut lo = 0usize;
                let mut hi = k - 1;
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    if Self::tail_repairs_for(p, mid) <= afford {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                k = lo;
            }
            if k == 0 {
                return;
            }
            if k < pns.len() {
                pns = pns[pns.len() - k..].to_vec();
            }
            n = Self::tail_repairs_for(p, k);
        }

        let first = pns[0];
        let mut bitmap = 0u64;
        let mut enc = FECEncoder::new();
        enc.mixed = true;
        for &num in &pns {
            let idx = (num % (Self::TAIL_RING_SIZE as u64)) as usize;
            let Some(ref b) = self.tail_ring[idx].bytes else {
                return;
            };
            self.reo.covered(num);
            bitmap |= 1u64 << num.wrapping_sub(first);
            let h = b.len().div_ceil(2);
            enc.add_source(b[..h].to_vec());
            enc.add_source(b[h..].to_vec());
        }
        for slot in self.unacked.iter_mut().rev() {
            let Some(p) = slot.as_mut() else {
                continue;
            };
            if p.pn < first {
                break;
            }
            if p.pn < first.wrapping_add(Self::TAIL_SPAN)
                && (bitmap & (1u64 << p.pn.wrapping_sub(first))) != 0
            {
                p.repaired_at = Some(now);
            }
        }
        let (metas, coded) = enc.seal(2 * n);
        for (m, c) in metas.into_iter().zip(coded.into_iter()) {
            self.pn = self.pn.wrapping_add(1);
            let mut buf = Vec::with_capacity(max_packet);
            StreamWireCodec::append_uvarint(&mut buf, self.pn);
            StreamWireCodec::append_repair(&mut buf, first, bitmap, m.seed, &c);
            if buf.len() > max_packet {
                continue;
            }
            self.tail_budget -= buf.len() as f64;
            self.tail_repairs_sent = self.tail_repairs_sent.wrapping_add(1);
            let _ = (self.cfg.send)(&buf);
        }
        self.tail_sent_at = Some(now);
    }

    fn tail_on_repair(&mut self, f: &StreamWireFrame, now: Instant) {
        let k = f.max.count_ones() as usize;
        if k == 0 || k > Self::TAIL_MAX || f.data.is_empty() || (f.max & 1) == 0 {
            return;
        }
        let uid = if let Some(existing) = self
            .tail_sets
            .iter_mut()
            .find(|s| s.first == f.off && s.bitmap == f.max)
        {
            if f.data.len() != existing.e || existing.repairs.len() >= 2 * k {
                return;
            }
            existing.repairs.push(TailRepair {
                seed: f.seed,
                coded: f.data.clone(),
            });
            existing.uid
        } else {
            if self.tail_sets.len() >= Self::MAX_TAIL_SETS {
                self.tail_sets.remove(0);
            }
            let uid = self.next_tail_uid;
            self.next_tail_uid = self.next_tail_uid.wrapping_add(1);
            let mut created = TailSet {
                uid,
                first: f.off,
                bitmap: f.max,
                e: f.data.len(),
                repairs: Vec::new(),
            };
            created.repairs.push(TailRepair {
                seed: f.seed,
                coded: f.data.clone(),
            });
            self.tail_sets.push(created);
            uid
        };
        self.tail_decode(uid, now);
    }

    fn tail_on_data(&mut self, pn: u64, now: Instant) {
        let matching_uids: Vec<u64> = self
            .tail_sets
            .iter()
            .filter(|s| {
                !s.repairs.is_empty()
                    && pn >= s.first
                    && pn < s.first.wrapping_add(Self::TAIL_SPAN)
                    && (s.bitmap & (1u64 << pn.wrapping_sub(s.first))) != 0
            })
            .map(|s| s.uid)
            .collect();
        for uid in matching_uids {
            self.tail_decode(uid, now);
        }
    }

    fn tail_decode(&mut self, uid: u64, now: Instant) {
        let Some(pos) = self.tail_sets.iter().position(|s| s.uid == uid) else {
            return;
        };
        let pns = self.tail_sets[pos].covered();
        let mut missing = 0usize;
        for &num in &pns {
            if !self.recvd.contains(num) {
                missing += 1;
            } else {
                let r = &self.recv_ring[(num % (Self::RECV_RING_SIZE as u64)) as usize];
                if r.pn != num || r.bytes.is_none() {
                    self.tail_sets.remove(pos);
                    return;
                }
            }
        }
        if missing == 0 {
            self.tail_sets.remove(pos);
            return;
        }
        if self.tail_sets[pos].repairs.len() < 2 * missing {
            return;
        }

        let set_e = self.tail_sets[pos].e;
        let mut dec = FECDecoder::new(1, 0);
        for (i, &num) in pns.iter().enumerate() {
            if !self.recvd.contains(num) {
                continue;
            }
            let Some(ref b) = self.recv_ring[(num % (Self::RECV_RING_SIZE as u64)) as usize].bytes
            else {
                continue;
            };
            let h = b.len().div_ceil(2);
            let _ = dec.add_source(0, 2 * i, &b[..h]);
            let _ = dec.add_source(0, 2 * i + 1, &b[h..]);
        }

        let mut halves: HashMap<usize, (Option<Vec<u8>>, Option<Vec<u8>>)> = HashMap::new();
        for r in &self.tail_sets[pos].repairs {
            let meta = RepairMeta {
                gen: 0,
                k: (2 * pns.len()) as u16,
                e: set_e as u16,
                seed: r.seed,
                mixed: true,
            };
            for got in dec.add_repair(meta, &r.coded) {
                if !got.reconstructed {
                    continue;
                }
                let pair = halves.entry(got.idx / 2).or_insert((None, None));
                if got.idx % 2 == 0 {
                    pair.0 = Some(got.payload);
                } else {
                    pair.1 = Some(got.payload);
                }
            }
        }

        let rebuilt_count = halves
            .values()
            .filter(|(a, b)| a.is_some() && b.is_some())
            .count();
        if rebuilt_count == missing {
            self.tail_sets.remove(pos);
        }
        for (i, (h0, h1)) in halves {
            let (Some(h0), Some(h1)) = (h0, h1) else {
                continue;
            };
            self.tail_rebuilt = self.tail_rebuilt.wrapping_add(1);
            self.add_rebuilt_report(pns[i]);
            let mut full = Vec::with_capacity(h0.len() + h1.len());
            full.extend_from_slice(&h0);
            full.extend_from_slice(&h1);
            self.on_packet(full, now);
        }
    }

    fn add_rebuilt_report(&mut self, pn: u64) {
        for r in &mut self.rebuilt_reports {
            if pn >= r.first && pn < r.first.wrapping_add(64) {
                r.bitmap |= 1u64 << pn.wrapping_sub(r.first);
                r.left = Self::REBUILT_REPEAT;
                return;
            }
        }
        if self.rebuilt_reports.len() >= Self::MAX_REBUILT_REPS {
            self.rebuilt_reports.remove(0);
        }
        self.rebuilt_reports.push(RebuiltReport {
            first: pn,
            bitmap: 1,
            left: Self::REBUILT_REPEAT,
        });
    }

    fn rebuilt_sent(&mut self) {
        for r in &mut self.rebuilt_reports {
            r.left = r.left.saturating_sub(1);
        }
        self.rebuilt_reports.retain(|r| r.left > 0);
    }

    fn on_rebuilt(&mut self, first: u64, bitmap: u64) {
        for slot in self.unacked.iter_mut() {
            let Some(p) = slot.as_mut() else {
                continue;
            };
            if p.pn < first {
                continue;
            }
            if p.pn >= first.wrapping_add(64) {
                break;
            }
            if (bitmap & (1u64 << p.pn.wrapping_sub(first))) != 0 {
                p.rebuilt = true;
            }
        }
    }

    fn tail_repairs_for(p: f64, k: usize) -> usize {
        if k <= 1 || p >= 1.0 {
            return k.max(1);
        }
        if p <= 0.0 {
            return 1;
        }
        let lost_of_k = Self::binom_row(k, p);
        let mut lo = 1usize;
        let mut hi = k;
        while lo < hi {
            let r = (lo + hi) / 2;
            if Self::round_fails_of(&lost_of_k, p, r) <= Self::TAIL_FAIL {
                hi = r;
            } else {
                lo = r + 1;
            }
        }
        lo
    }

    fn round_fails_of(lost_of_k: &[f64], p: f64, r: usize) -> f64 {
        let row = Self::binom_row(2 * r, p);
        let mut more = vec![0.0; 2 * r + 1];
        let mut sum = 0.0;
        for m in (0..=2 * r).rev() {
            more[m] = sum;
            sum += row[m];
        }
        let mut fail = 0.0;
        for (d, &pd) in lost_of_k.iter().enumerate().skip(1) {
            if pd < 1e-12 {
                continue;
            }
            let two_r = 2 * r;
            let two_d = 2 * d;
            if two_r < two_d {
                fail += pd;
            } else {
                fail += pd * more[two_r - two_d];
            }
        }
        fail
    }

    fn binom_row(n: usize, raw_p: f64) -> Vec<f64> {
        let p = raw_p.clamp(1e-12, 1.0 - 1e-12);
        let mut row = vec![0.0; n + 1];
        let step = p.ln() - (-p).ln_1p();
        let mut lg = (n as f64) * (-p).ln_1p();
        row[0] = lg.exp();
        for i in 0..n {
            lg += ((n - i) as f64 / (i + 1) as f64).ln() + step;
            row[i + 1] = lg.exp();
        }
        row
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::wire::StreamAckRange;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_test_loop(
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        max_pkt: Arc<AtomicUsize>,
    ) -> (StreamConnLoop, Arc<Mutex<SharedState>>) {
        let s_cb = Arc::clone(&sent);
        let mp_cb = Arc::clone(&max_pkt);
        let mut cfg = StreamConfig::new(
            Arc::new(move |p: &[u8]| {
                s_cb.lock().push(p.to_vec());
                true
            }),
            Arc::new(move || mp_cb.load(Ordering::Relaxed)),
        );
        cfg.idle_timeout_s = 0.0;
        cfg.keepalive_s = 0.0;
        let shared = Arc::new(Mutex::new(SharedState {
            streams: HashMap::new(),
            next_id: 1,
            closed: false,
            stats: StreamStats::default(),
            inbound: VecDeque::new(),
            ping_pending: false,
        }));
        let wake = Arc::new(Notify::new());
        let drv = StreamConnLoop::new(Arc::new(cfg), Arc::clone(&shared), wake);
        (drv, shared)
    }

    fn open_test_stream(shared: &Arc<Mutex<SharedState>>, wake: &Arc<Notify>) -> TsubasaStream {
        let mut st = shared.lock();
        let id = st.next_id;
        st.next_id += 2;
        let s = TsubasaStream::new(
            Arc::clone(wake),
            id,
            "example.org:443".to_string(),
            true,
            4 << 20,
            StreamConfig::PROTOCOL_INITIAL_STREAM_WINDOW,
        );
        st.streams.insert(id, s.clone());
        s
    }

    #[test]
    fn tail_repaired_at_tracks_beyond_128_packets() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mp = Arc::new(AtomicUsize::new(1280));
        let (mut drv, _shared) = make_test_loop(Arc::clone(&sent), mp);

        let t0 = Instant::now();
        drv.srtt = 0.040;
        drv.latest_rtt = 0.040;
        drv.min_rtt = 0.040;
        drv.tail_loss_ewma = 0.10;
        drv.tail_loss_seen = 100;

        // Enqueue 160 unacked data packets (> TAIL_RING_SIZE = 128), so pn=1 is evicted from tail_ring.
        for pn in 1..=160u64 {
            let mut raw = Vec::new();
            StreamWireCodec::append_uvarint(&mut raw, pn);
            StreamWireCodec::append_stream_header(&mut raw, 1, (pn - 1) * 100, 100, false);
            raw.extend_from_slice(&vec![0xAB; 100]);
            let pkt_len = raw.len();
            drv.tail_on_sent(pn, raw, true, true, t0);
            drv.unacked.push_back(Some(SentPacket {
                pn,
                at: t0,
                size: pkt_len,
                frames: vec![],
                delivered: 0,
                delivered_at: t0,
                first_sent_at: t0,
                app_limited: false,
                phase: 1,
                gap_seen: false,
                rebuilt: false,
                copied: false,
                last_copy_at: None,
                repaired_at: None,
            }));
            drv.inflight += pkt_len;
        }
        drv.pn = 160;

        // Verify pn=1 was evicted from the 128-slot tail_ring (slot now holds pn=129).
        assert_eq!(drv.tail_ring[1].pn, 129);

        // Pre-mark pn=159 as declared lost before tail_on_timer fires so we also test reo.covered().
        drv.reo.declared(159, false);

        // Fire tail_on_timer: covers the newest tail packets (e.g. up to pn=160), marking SentPacket.repaired_at.
        drv.tail_due = Some(t0);
        let repair_t = t0 + Duration::from_millis(5);
        drv.tail_on_timer(repair_t, 1280);
        assert!(drv.tail_repairs_sent > 0);

        // Check pn=1 still has repaired_at == None, while pn=160 has repaired_at == Some(repair_t).
        let p1 = drv.unacked.front().unwrap().as_ref().unwrap();
        assert_eq!(p1.pn, 1);
        assert!(p1.repaired_at.is_none());
        let p160 = drv.unacked.back().unwrap().as_ref().unwrap();
        assert_eq!(p160.pn, 160);
        assert_eq!(p160.repaired_at, Some(repair_t));

        // Because tail_on_timer called reo.covered(159), a late ACK for 159 must NOT widen reorder tolerance.
        assert_eq!(
            drv.reo.acked(&[StreamAckRange { lo: 159, hi: 159 }], repair_t),
            0
        );
        assert!(drv.reo.count_rule());

        // Now ACK pn=4 (3 packets ahead of pn=1): detect_lost declares pn=1 lost.
        // Crucially, because p1.repaired_at is None (not falsely true from tail_ring eviction!),
        // reo.declared(1, false) records pn=1 so a subsequent ACK for pn=1 DOES detect reordering!
        drv.have_acked = true;
        drv.largest_acked = 4;
        drv.detect_lost(repair_t);
        assert!(drv.unacked[0].is_none(), "pn=1 must be declared lost");

        // Late ACK for pn=1 arrives -> reorder tracker must catch it and disable count_rule!
        let spurious = drv.reo.acked(&[StreamAckRange { lo: 1, hi: 1 }], repair_t);
        assert_eq!(spurious, 1, "unrepaired packet >128 old must trigger reordering");
        assert!(!drv.reo.count_rule());

        // Meanwhile, pn=160 has repaired_at == Some(repair_t), so even with largest_acked = 165
        // right at repair_t, count rule must NOT prematurely declare pn=160 lost.
        drv.reo = StreamReorderTracker::new(repair_t); // reset count_rule = true
        drv.largest_acked = 165;
        drv.detect_lost(repair_t);
        let p160_still_there = drv
            .unacked
            .iter()
            .any(|slot| slot.as_ref().is_some_and(|p| p.pn == 160));
        assert!(
            p160_still_there,
            "tail-repaired packet must wait for repair RTT rather than count threshold"
        );
    }

    #[test]
    fn pto_probe_sends_lost_pure_fin_and_acked_data_fin() {
        let cases = [
            ("pure FIN (0 bytes)", 0u64, false, true),
            ("acked-data FIN (4 bytes)", 4u64, false, true),
            ("already-acked FIN", 0u64, true, false),
        ];
        for (name, bytes, fin_acked, want_fin_probe) in cases {
            let sent = Arc::new(Mutex::new(Vec::new()));
            let mp = Arc::new(AtomicUsize::new(1200));
            let (mut drv, shared) = make_test_loop(Arc::clone(&sent), mp);
            let s = open_test_stream(&shared, &drv.wake);
            let end = 100 + bytes;
            {
                let mut st = s.inner.state.lock();
                st.open_sent = true;
                st.open_acked = true;
                st.write_closed = true;
                st.fin_sent = true;
                st.fin_acked = fin_acked;
                st.send_base = end;
                st.send_next = end;
            }
            let now = Instant::now();
            let mut sf = SentFrame::new(StreamFrameType::Stream);
            sf.id = s.id();
            sf.off = 100;
            sf.len = bytes;
            sf.fin = true;
            drv.unacked.push_back(Some(SentPacket {
                pn: 5,
                at: now,
                size: 16,
                frames: vec![sf],
                delivered: 0,
                delivered_at: now,
                first_sent_at: now,
                app_limited: false,
                phase: StreamBBR::PHASE_UNCOUNTED,
                gap_seen: false,
                rebuilt: false,
                copied: false,
                last_copy_at: None,
                repaired_at: None,
            }));
            drv.inflight = 16;
            drv.probes_due = 1;

            let (did_send, eliciting) = drv.send_packet(now, 1200, true);
            assert!(did_send && eliciting, "{name}: probe must send");

            let pkts = sent.lock();
            assert_eq!(pkts.len(), 1);
            let (_, frames) = StreamWireCodec::parse_packet(&pkts[0]).expect("parse probe");
            let has_zero_len_fin = frames.iter().any(|f| {
                f.frame_type == StreamFrameType::Stream
                    && f.fin
                    && f.off == end
                    && f.data.is_empty()
            });
            assert_eq!(
                has_zero_len_fin, want_fin_probe,
                "{name}: expected zero-len FIN probe={want_fin_probe}, got frames={frames:?}"
            );
        }
    }

    #[test]
    fn tail_loss_cold_start_running_mean_and_ewma() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mp = Arc::new(AtomicUsize::new(1200));
        let (mut drv, _) = make_test_loop(Arc::clone(&sent), mp);

        // 50 packets with 10% loss -> running mean is exactly 0.10.
        for i in 0..50 {
            drv.tail_on_fate(i % 10 == 9);
        }
        assert!(
            (drv.tail_loss_ewma - 0.10).abs() < 1e-9,
            "expected ~0.10 after 50 packets, got {}",
            drv.tail_loss_ewma
        );

        // After 5000 clean packets (past LOSS_SPAN=512), 600 packets at 20% loss tracks the new regime.
        let (mut drv2, _) = make_test_loop(sent, Arc::new(AtomicUsize::new(1200)));
        for _ in 0..5000 {
            drv2.tail_on_fate(false);
        }
        for i in 0..600 {
            drv2.tail_on_fate(i % 5 == 4);
        }
        assert!(
            drv2.tail_loss_ewma > 0.12 && drv2.tail_loss_ewma < 0.20,
            "expected ~0.14 EWMA after regime shift, got {}",
            drv2.tail_loss_ewma
        );
    }

    #[test]
    fn copy_credit_bucket_caps_extra_copies() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mp = Arc::new(AtomicUsize::new(1200));
        let (mut drv, _) = make_test_loop(sent, mp);

        let fresh = [SentFrame::new(StreamFrameType::Stream)];
        for _ in 0..16 {
            assert_eq!(drv.copies_for(&fresh, 1200), 0);
        }
        // 16 * (1200 / 8) = 2400 bytes accrued.
        assert_eq!(drv.copy_credit, 2400);

        let mut retx3 = SentFrame::new(StreamFrameType::Stream);
        retx3.tries = 3; // wants 2 extra copies
        // Accrues +150 -> 2550, spends 2 * 1200 = 2400 -> 150 left.
        assert_eq!(drv.copies_for(&[retx3], 1200), 2);
        assert_eq!(drv.copy_credit, 150);

        // Next heavy retx immediately after: 150 + 150 = 300 < 1200 -> 0 extra copies!
        assert_eq!(drv.copies_for(&[retx3], 1200), 0);

        // Credit caps at COPY_CREDIT_MAX (65536).
        for _ in 0..1000 {
            drv.copies_for(&fresh, 1200);
        }
        assert_eq!(drv.copy_credit, StreamConnLoop::COPY_CREDIT_MAX);
    }

    #[test]
    fn idle_keeps_alive_and_no_packet_poll_clamp() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mp = Arc::new(AtomicUsize::new(1280));
        let s_cb = Arc::clone(&sent);
        let mp_cb = Arc::clone(&mp);
        let mut cfg = StreamConfig::new(
            Arc::new(move |p: &[u8]| {
                s_cb.lock().push(p.to_vec());
                true
            }),
            Arc::new(move || mp_cb.load(Ordering::Relaxed)),
        );
        cfg.idle_timeout_s = 0.0;
        cfg.keepalive_s = 0.020;

        let shared = Arc::new(Mutex::new(SharedState {
            streams: HashMap::new(),
            next_id: 1,
            closed: false,
            stats: StreamStats::default(),
            inbound: VecDeque::new(),
            ping_pending: false,
        }));
        let wake = Arc::new(Notify::new());
        let mut drv = StreamConnLoop::new(Arc::new(cfg), Arc::clone(&shared), wake);

        let now = drv.last_send_at + Duration::from_secs(1);
        // No open streams -> keeps_alive() is false, no ping scheduled, no deadline (0 Hz idle!).
        assert!(!drv.keeps_alive());
        assert!(!drv.on_timers(now));
        assert!(!drv.ping_due);
        assert!(drv.next_deadline(now).is_none());

        // Open a stream with mp == 0 (< MIN_PACKET_BYTES): must clamp deadline to now + 20ms,
        // preventing both 100% CPU busy-loop and permanent park.
        let _s = open_test_stream(&shared, &drv.wake);
        assert!(drv.keeps_alive());
        mp.store(0, Ordering::Relaxed);
        let dl = drv.next_deadline(now).expect("must schedule poll deadline");
        assert_eq!(dl.duration_since(now), StreamConnLoop::NO_PACKET_POLL);
    }

    #[test]
    fn ooo_cap_gap_ack_throttle_and_spurious_loss_rollback() {
        assert_eq!(crate::transport::TsubasaEngine::ENGINE_VERSION, "2.2.8-rust");

        // 1. ooo_cap >= max(PROTOCOL_INITIAL_STREAM_WINDOW, stream_window)
        let wake = Arc::new(Notify::new());
        let big_win = 12u64 << 20;
        let big_stream = TsubasaStream::new(
            Arc::clone(&wake),
            1,
            "window.test:443".to_string(),
            true,
            4 << 20,
            big_win,
        );
        assert!(
            big_stream.inner.ooo_cap as u64 >= big_win,
            "ooo_cap ({}) must be >= stream_window ({})",
            big_stream.inner.ooo_cap,
            big_win
        );

        // 2. Gap immediate ACK throttling under sub-millisecond jitter
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mp = Arc::new(AtomicUsize::new(1280));
        let (mut drv, _shared) = make_test_loop(Arc::clone(&sent), mp);

        let make_ping = |pn: u64| {
            let mut b = Vec::new();
            StreamWireCodec::append_uvarint(&mut b, pn);
            b.push(StreamFrameType::Ping as u8);
            b
        };
        let mut t = Instant::now();
        drv.on_packet(make_ping(1), t);
        assert!(!drv.ack_now, "in-order packet 1 must not trigger immediate ACK");

        let mut immediate_acks = 0usize;
        for pn in [3u64, 2, 5, 4, 7, 6] {
            t += Duration::from_micros(200);
            drv.ack_now = false;
            drv.on_packet(make_ping(pn), t);
            if drv.ack_now {
                immediate_acks += 1;
            }
        }
        assert_eq!(
            immediate_acks, 1,
            "jitter gap/late packets within 2ms cooldown must fire at most 1 immediate ACK"
        );

        // 3. Spurious loss rollback restores tail_loss_ewma and lost_count
        let t2 = t + Duration::from_millis(100);
        drv.srtt = 0.050;
        drv.min_rtt = 0.050;
        drv.have_acked = true;
        drv.unacked.clear();
        drv.tail_loss_ewma = 0.0;
        drv.tail_loss_seen = 0;
        drv.lost_count = 0;
        for pn in 1..=5u64 {
            drv.unacked.push_back(Some(SentPacket {
                pn,
                at: t2,
                size: 1200,
                frames: vec![],
                delivered: 0,
                delivered_at: t2,
                first_sent_at: t2,
                app_limited: false,
                phase: 1,
                gap_seen: false,
                rebuilt: false,
                copied: false,
                last_copy_at: None,
                repaired_at: None,
            }));
            drv.inflight += 1200;
        }
        drv.largest_acked = 4; // 1 + PACKET_THRESH(3) => declares pn=1 lost
        drv.detect_lost(t2 + Duration::from_millis(5));
        assert!(drv.tail_loss_ewma > 0.5);
        assert_eq!(drv.lost_count, 1);

        let mut ack_pkt = Vec::new();
        StreamWireCodec::append_uvarint(&mut ack_pkt, 100);
        StreamWireCodec::append_ack(&mut ack_pkt, &[StreamAckRange { lo: 1, hi: 1 }], 0);
        drv.on_packet(ack_pkt, t2 + Duration::from_millis(10));
        assert!(
            drv.tail_loss_ewma < 1e-9,
            "expected tail_loss_ewma rolled back to 0.0, got {}",
            drv.tail_loss_ewma
        );
        assert_eq!(drv.lost_count, 0, "expected lost_count decremented on spurious loss");
    }
}
