// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::stream::conn::{NonBlockingReadResult, StreamError, TsubasaStream};
use crate::stream::wire::StreamByteQueue;
use parking_lot::Mutex;
use rand::Rng;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_PSH: u8 = 0x08;
const FLAG_ACK: u8 = 0x10;

const OUR_WSCALE: u8 = 7; // 128x scale -> up to ~8 MiB window in 16-bit field
const MAX_CONNECTIONS: usize = 1024;
const LOCAL_RECV_WINDOW: usize = 512 * 1024;
const MAX_LOCAL_IN_FLIGHT: usize = 512 * 1024;
const MAX_OUT_OF_ORDER_SEGS: usize = 32;
const RETX_INTERVAL_SEC: f64 = 0.200;
const MAX_RETX_ATTEMPTS: usize = 12;
const TIME_WAIT_SEC: f64 = 2.0;
const IDLE_CONN_SEC: f64 = 300.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: u32,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    SynReceived,
    Established,
    CloseWait,
    FinWait1,
    Closing,
    LastAck,
    TimeWait,
}

struct TxSegment {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
    options: Vec<u8>,
    sent_at: Instant,
    retries: usize,
}

impl TxSegment {
    fn seq_len(&self) -> u32 {
        let mut n = self.payload.len() as u32;
        if (self.flags & FLAG_SYN) != 0 {
            n = n.wrapping_add(1);
        }
        if (self.flags & FLAG_FIN) != 0 {
            n = n.wrapping_add(1);
        }
        n
    }
}

struct TcpConn {
    stream: TsubasaStream,
    state: TcpState,
    peer_mss: usize,
    peer_wscale: u8,
    wscale_negotiated: bool,

    // Local -> OS (sending downstream bytes from TsubasaStream into local OS TCP stack)
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    tx_queue: VecDeque<TxSegment>,
    tx_bytes: usize,
    fin_queued_to_os: bool,
    pending_rst_to_os: Option<Instant>,

    // OS -> Local (receiving upstream bytes from local OS TCP stack into TsubasaStream)
    rcv_nxt: u32,
    rcv_fin_seen: bool,
    ooo: Vec<(u32, Vec<u8>, bool)>,
    pending_to_stream: StreamByteQueue,
    pending_fin_to_stream: bool,
    last_advertised_wnd: usize,

    last_activity: Instant,
    closed_at: Option<Instant>,
}

impl TcpConn {
    #[allow(clippy::too_many_arguments)]
    fn new(
        stream: TsubasaStream,
        iss: u32,
        client_isn: u32,
        peer_mss: usize,
        peer_wscale: u8,
        wscale_negotiated: bool,
        initial_peer_wnd: u32,
    ) -> Self {
        Self {
            stream,
            state: TcpState::SynReceived,
            peer_mss,
            peer_wscale,
            wscale_negotiated,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_wnd: initial_peer_wnd,
            tx_queue: VecDeque::new(),
            tx_bytes: 0,
            fin_queued_to_os: false,
            pending_rst_to_os: None,
            rcv_nxt: client_isn.wrapping_add(1),
            rcv_fin_seen: false,
            ooo: Vec::new(),
            pending_to_stream: StreamByteQueue::new(),
            pending_fin_to_stream: false,
            last_advertised_wnd: 0,
            last_activity: Instant::now(),
            closed_at: None,
        }
    }
}

enum BridgeCmd {
    FromOs(Vec<Vec<u8>>),
    StreamEvent(FlowKey),
    Stop,
}

type OpenStreamFn = Arc<dyn Fn(&str) -> Result<TsubasaStream, StreamError> + Send + Sync>;
type DeliverTunFn = Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>;
type ByteCountFn = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// Event-driven, zero-thread-per-connection local-TUN IPv4 TCP terminator that bridges
/// OS TCP sockets directly into `TsubasaStream` (BBR + Tail-FEC) over UDP `CAP_STREAM`.
pub struct LocalTCPBridge {
    active_keys: Arc<Mutex<HashSet<FlowKey>>>,
    virtual_dns_ip: Arc<AtomicU32>,
    cmd_tx: mpsc::UnboundedSender<BridgeCmd>,
    stopped: Arc<AtomicBool>,
}

impl LocalTCPBridge {
    pub fn new(
        tun_mtu: usize,
        virtual_dns_ip: u32,
        remote_dns_ip: u32,
        open_stream: OpenStreamFn,
        deliver_to_tun: DeliverTunFn,
        on_byte_count: Option<ByteCountFn>,
        rt: &tokio::runtime::Handle,
    ) -> Arc<Self> {
        let clamped_mtu = tun_mtu.clamp(576, 1500);
        let our_mss = clamped_mtu.saturating_sub(40).max(536);
        let active_keys = Arc::new(Mutex::new(HashSet::new()));
        let vdns = Arc::new(AtomicU32::new(virtual_dns_ip));
        let stopped = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

        let driver = BridgeDriver {
            our_mss,
            virtual_dns_ip: Arc::clone(&vdns),
            remote_dns_ip,
            open_stream,
            deliver_to_tun,
            on_byte_count,
            active_keys: Arc::clone(&active_keys),
            cmd_tx: cmd_tx.clone(),
            stopped: Arc::clone(&stopped),
            conns: HashMap::new(),
            ip_id_counter: rand::thread_rng().gen_range(1..=u16::MAX),
        };
        rt.spawn(async move {
            driver.run(cmd_rx).await;
        });

        Arc::new(Self {
            active_keys,
            virtual_dns_ip: vdns,
            cmd_tx,
            stopped,
        })
    }

    /// Live-updates the intercepted virtual DNS IPv4 address (0 disables TCP:53 DNAT in Global Mode).
    pub fn set_virtual_dns_ip(&self, ip: u32) {
        self.virtual_dns_ip.store(ip, Ordering::Release);
    }

    pub fn virtual_dns_ip(&self) -> u32 {
        self.virtual_dns_ip.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.active_keys.lock().clear();
            let _ = self.cmd_tx.send(BridgeCmd::Stop);
        }
    }

    /// Synchronously filters a burst of outbound IPv4 packets from TUN.
    /// Returns packets that should continue through the classic FEC datagram tunnel
    /// (UDP/ICMP/non-intercepted TCP). Intercepted TCP packets are dispatched asynchronously
    /// to the single bridge task without blocking the TUN read loop.
    pub fn intercept_outbound(
        &self,
        packets: &[Vec<u8>],
        allow_new_streams: bool,
    ) -> Vec<Vec<u8>> {
        if self.stopped.load(Ordering::Acquire) {
            return packets.to_vec();
        }
        let mut passthrough = Vec::with_capacity(packets.len());
        let mut captured = Vec::new();

        for pkt in packets {
            let Some(hdr) = quick_parse_ipv4_tcp_header(pkt) else {
                passthrough.push(pkt.clone());
                continue;
            };
            let key = FlowKey {
                src_ip: hdr.src_ip,
                src_port: hdr.src_port,
                dst_ip: hdr.dst_ip,
                dst_port: hdr.dst_port,
            };
            let is_syn_only = (hdr.flags & (FLAG_SYN | FLAG_ACK | FLAG_RST)) == FLAG_SYN;
            let known = self.active_keys.lock().contains(&key);

            if known {
                captured.push(pkt.clone());
            } else if is_syn_only && allow_new_streams {
                let under_cap = {
                    let mut keys = self.active_keys.lock();
                    if keys.len() < MAX_CONNECTIONS {
                        keys.insert(key);
                        true
                    } else {
                        false
                    }
                };
                if under_cap {
                    captured.push(pkt.clone());
                } else {
                    passthrough.push(pkt.clone());
                }
            } else {
                passthrough.push(pkt.clone());
            }
        }

        if !captured.is_empty() {
            let _ = self.cmd_tx.send(BridgeCmd::FromOs(captured));
        }
        passthrough
    }
}

struct BridgeDriver {
    our_mss: usize,
    virtual_dns_ip: Arc<AtomicU32>,
    remote_dns_ip: u32,
    open_stream: OpenStreamFn,
    deliver_to_tun: DeliverTunFn,
    on_byte_count: Option<ByteCountFn>,
    active_keys: Arc<Mutex<HashSet<FlowKey>>>,
    cmd_tx: mpsc::UnboundedSender<BridgeCmd>,
    stopped: Arc<AtomicBool>,
    conns: HashMap<FlowKey, TcpConn>,
    ip_id_counter: u16,
}

impl BridgeDriver {
    async fn run(mut self, mut cmd_rx: mpsc::UnboundedReceiver<BridgeCmd>) {
        loop {
            let next_wait = self.next_maintenance_delay();
            let cmd = match next_wait {
                None => cmd_rx.recv().await,
                Some(dur) => tokio::select! {
                    biased;
                    c = cmd_rx.recv() => c,
                    _ = tokio::time::sleep(dur) => {
                        self.on_maintenance_tick();
                        continue;
                    }
                },
            };

            let Some(first) = cmd else {
                self.shutdown_all();
                return;
            };
            if self.handle_cmd(first) {
                self.shutdown_all();
                return;
            }
            // Drain any additional queued commands in one pass.
            while let Ok(more) = cmd_rx.try_recv() {
                if self.handle_cmd(more) {
                    self.shutdown_all();
                    return;
                }
            }
        }
    }

    fn handle_cmd(&mut self, cmd: BridgeCmd) -> bool {
        match cmd {
            BridgeCmd::Stop => true,
            BridgeCmd::FromOs(batch) => {
                self.process_inbound_from_os(batch);
                false
            }
            BridgeCmd::StreamEvent(key) => {
                self.on_stream_event(key);
                false
            }
        }
    }

    fn shutdown_all(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.active_keys.lock().clear();
        for (_, c) in self.conns.drain() {
            c.stream.set_event_observer(None);
            c.stream.close();
        }
    }

    fn next_maintenance_delay(&self) -> Option<Duration> {
        if self.conns.is_empty() {
            // Truly 0 Hz when no TCP flows are active
            return None;
        }
        let need_fast = self.conns.values().any(|c| {
            !c.tx_queue.is_empty()
                || c.state == TcpState::TimeWait
                || c.state == TcpState::SynReceived
        });
        if need_fast {
            Some(Duration::from_millis(200))
        } else {
            Some(Duration::from_secs(30))
        }
    }

    fn process_inbound_from_os(&mut self, packets: Vec<Vec<u8>>) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let mut to_deliver = Vec::with_capacity(packets.len());
        for pkt in packets {
            let Some(seg) = parse_ipv4_tcp(&pkt) else {
                continue;
            };
            let key = FlowKey {
                src_ip: seg.src_ip,
                src_port: seg.src_port,
                dst_ip: seg.dst_ip,
                dst_port: seg.dst_port,
            };
            let is_syn_only = (seg.flags & (FLAG_SYN | FLAG_ACK | FLAG_RST)) == FLAG_SYN;
            if is_syn_only {
                self.handle_syn(key, &seg, &mut to_deliver);
                continue;
            }
            if !self.conns.contains_key(&key) {
                self.active_keys.lock().remove(&key);
                continue;
            }
            self.handle_segment(key, seg, &mut to_deliver);
        }
        if !to_deliver.is_empty() {
            (self.deliver_to_tun)(to_deliver);
        }
    }

    fn handle_syn(&mut self, key: FlowKey, seg: &ParsedTcp, out: &mut Vec<Vec<u8>>) {
        if let Some(existing) = self.conns.get(&key) {
            if existing.state == TcpState::SynReceived
                && existing.rcv_nxt == seg.seq.wrapping_add(1)
            {
                if let Some(syn_ack) = existing.tx_queue.front() {
                    let seq = syn_ack.seq;
                    let flags = syn_ack.flags;
                    let opts = syn_ack.options.clone();
                    let pkt = self.build_segment_for(key, seq, flags, &opts, &[]);
                    if let Some(p) = pkt {
                        out.push(p);
                    }
                }
                return;
            }
            self.tear_down(key, true);
        }

        let vdns = self.virtual_dns_ip.load(Ordering::Acquire);
        let target_ip = if vdns != 0 && key.dst_ip == vdns && key.dst_port == 53 {
            self.remote_dns_ip
        } else {
            key.dst_ip
        };
        let target_addr = format!("{}:{}", ipv4_string(target_ip), key.dst_port);
        let stream = match (self.open_stream)(&target_addr) {
            Ok(s) => s,
            Err(_) => {
                self.active_keys.lock().remove(&key);
                out.push(self.build_raw_rst(
                    key.dst_ip,
                    key.dst_port,
                    key.src_ip,
                    key.src_port,
                    0,
                    seg.seq.wrapping_add(1),
                    true,
                ));
                return;
            }
        };

        let peer_mss = seg.mss.unwrap_or(self.our_mss).clamp(536, self.our_mss);
        let wscale_neg = seg.wscale.is_some();
        let peer_ws = seg.wscale.unwrap_or(0).min(14);
        let iss = rand::thread_rng().gen_range(1..=0x7FFF_FFFFu32);

        let mut conn = TcpConn::new(
            stream.clone(),
            iss,
            seg.seq,
            peer_mss,
            peer_ws,
            wscale_neg,
            seg.window as u32,
        );

        let mut syn_opts = vec![
            2,
            4,
            ((self.our_mss >> 8) & 0xFF) as u8,
            (self.our_mss & 0xFF) as u8,
        ];
        if wscale_neg {
            syn_opts.extend_from_slice(&[1, 3, 3, OUR_WSCALE]);
        }
        let tx = TxSegment {
            seq: iss,
            flags: FLAG_SYN | FLAG_ACK,
            payload: Vec::new(),
            options: syn_opts.clone(),
            sent_at: Instant::now(),
            retries: 0,
        };
        conn.tx_queue.push_back(tx);
        self.conns.insert(key, conn);

        if let Some(pkt) = self.build_segment_for(key, iss, FLAG_SYN | FLAG_ACK, &syn_opts, &[]) {
            out.push(pkt);
        }

        let tx_obs = self.cmd_tx.clone();
        stream.set_event_observer(Some(Arc::new(move || {
            let _ = tx_obs.send(BridgeCmd::StreamEvent(key));
        })));
    }

    fn handle_segment(&mut self, key: FlowKey, seg: ParsedTcp, out: &mut Vec<Vec<u8>>) {
        let now = Instant::now();
        if (seg.flags & FLAG_RST) != 0 {
            self.tear_down(key, true);
            return;
        }

        let mut finished_action: Option<bool> = None; // Some(reset_stream) -> tear_down
        let mut return_early = false;
        let mut need_ack = false;

        if let Some(conn) = self.conns.get_mut(&key) {
            conn.last_activity = now;
            if (seg.flags & FLAG_ACK) != 0 {
                let scaled_wnd = if conn.wscale_negotiated {
                    (seg.window as u32) << (conn.peer_wscale as u32)
                } else {
                    seg.window as u32
                };
                conn.snd_wnd = scaled_wnd;

                if seq_gt(seg.ack, conn.snd_una) && seq_le(seg.ack, conn.snd_nxt) {
                    conn.snd_una = seg.ack;
                    while let Some(first) = conn.tx_queue.front() {
                        let end = first.seq.wrapping_add(first.seq_len());
                        if seq_le(end, conn.snd_una) {
                            conn.tx_bytes = conn.tx_bytes.saturating_sub(first.payload.len());
                            conn.tx_queue.pop_front();
                        } else {
                            break;
                        }
                    }
                    if conn.state == TcpState::SynReceived && seq_ge(conn.snd_una, conn.snd_nxt) {
                        conn.state = TcpState::Established;
                    } else if conn.state == TcpState::FinWait1
                        && conn.fin_queued_to_os
                        && conn.tx_queue.is_empty()
                    {
                        conn.state = TcpState::TimeWait;
                        conn.closed_at = Some(now);
                        return_early = true;
                    } else if conn.state == TcpState::Closing && conn.tx_queue.is_empty() {
                        conn.state = TcpState::TimeWait;
                        conn.closed_at = Some(now);
                        return_early = true;
                    } else if conn.state == TcpState::LastAck && conn.tx_queue.is_empty() {
                        finished_action = Some(false);
                        return_early = true;
                    } else if conn.pending_rst_to_os.is_some() && conn.tx_queue.is_empty() {
                        // All prior reply segments have now been ACKed by the OS; emit deferred RST cleanly.
                        let (snd_nxt, rcv_nxt) = (conn.snd_nxt, conn.rcv_nxt);
                        let _ = conn;
                        out.push(self.build_raw_rst(
                            key.dst_ip,
                            key.dst_port,
                            key.src_ip,
                            key.src_port,
                            snd_nxt,
                            rcv_nxt,
                            true,
                        ));
                        self.tear_down(key, false);
                        return;
                    }
                }
            }

            if !return_early {
                let has_fin = (seg.flags & FLAG_FIN) != 0;
                if !seg.payload.is_empty() || has_fin {
                    let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                    if seq_le(seg.seq, conn.rcv_nxt) {
                        if seq_gt(seg_end, conn.rcv_nxt) {
                            let skip = conn.rcv_nxt.wrapping_sub(seg.seq) as usize;
                            let fresh = if skip == 0 {
                                seg.payload
                            } else {
                                seg.payload[skip..].to_vec()
                            };
                            Self::accept_upstream_bytes(conn, fresh, self.on_byte_count.as_ref());
                        }
                        if has_fin && seg_end == conn.rcv_nxt && !conn.rcv_fin_seen {
                            conn.rcv_fin_seen = true;
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                            conn.pending_fin_to_stream = true;
                        }
                        Self::drain_out_of_order(conn, self.on_byte_count.as_ref());
                        Self::flush_pending_to_stream(conn);
                        need_ack = true;
                    } else {
                        if conn.ooo.len() < MAX_OUT_OF_ORDER_SEGS {
                            Self::insert_ooo(conn, seg.seq, seg.payload, has_fin);
                        }
                        need_ack = true;
                    }
                }
            }
        }

        if let Some(reset_s) = finished_action {
            self.tear_down(key, reset_s);
            return;
        }
        if return_early {
            return;
        }

        let sent_down = self.pump_stream_to_os(key, out);
        if need_ack && !sent_down {
            if let Some(snd_nxt) = self.conns.get(&key).map(|c| c.snd_nxt) {
                if let Some(pkt) = self.build_segment_for(key, snd_nxt, FLAG_ACK, &[], &[]) {
                    out.push(pkt);
                }
            }
        }
    }

    fn on_stream_event(&mut self, key: FlowKey) {
        if self.stopped.load(Ordering::Acquire) || !self.conns.contains_key(&key) {
            return;
        }
        let mut out = Vec::new();
        let send_win_update = {
            let conn = self.conns.get_mut(&key).unwrap();
            let prev_wnd = conn.last_advertised_wnd;
            Self::flush_pending_to_stream(conn);
            let cur_wnd = Self::advertised_recv_window(conn);
            if prev_wnd < self.our_mss && cur_wnd >= LOCAL_RECV_WINDOW / 2 {
                Some(conn.snd_nxt)
            } else {
                None
            }
        };
        if let Some(snd_nxt) = send_win_update {
            if let Some(pkt) = self.build_segment_for(key, snd_nxt, FLAG_ACK, &[], &[]) {
                out.push(pkt);
            }
        }
        let _ = self.pump_stream_to_os(key, &mut out);
        if !out.is_empty() {
            (self.deliver_to_tun)(out);
        }
    }

    fn accept_upstream_bytes(conn: &mut TcpConn, data: Vec<u8>, on_byte_count: Option<&ByteCountFn>) {
        if data.is_empty() {
            return;
        }
        conn.rcv_nxt = conn.rcv_nxt.wrapping_add(data.len() as u32);
        if let Some(cb) = on_byte_count {
            cb(data.len() as u64, 0);
        }
        if conn.pending_to_stream.is_empty() {
            let written = conn.stream.write_non_blocking(&data);
            if written < 0 {
                return;
            }
            let w = written as usize;
            if w < data.len() {
                conn.pending_to_stream.push(data[w..].to_vec());
            }
        } else {
            conn.pending_to_stream.push(data);
        }
    }

    fn flush_pending_to_stream(conn: &mut TcpConn) {
        while !conn.pending_to_stream.is_empty() {
            let cap = conn.stream.available_write_capacity();
            if cap == 0 {
                break;
            }
            let chunk = conn.pending_to_stream.read(cap.min(65536));
            let written = conn.stream.write_non_blocking(&chunk);
            if written < 0 {
                conn.pending_to_stream.reset();
                break;
            }
            let w = written as usize;
            if w < chunk.len() {
                conn.pending_to_stream.push_front(chunk[w..].to_vec());
                break;
            }
        }
        if conn.pending_fin_to_stream && conn.pending_to_stream.is_empty() {
            conn.pending_fin_to_stream = false;
            conn.stream.close_write();
            if conn.state == TcpState::Established {
                conn.state = TcpState::CloseWait;
            } else if conn.state == TcpState::FinWait1 {
                conn.state = TcpState::Closing;
            }
        }
    }

    fn insert_ooo(conn: &mut TcpConn, seq: u32, data: Vec<u8>, fin: bool) {
        let mut idx = 0usize;
        while idx < conn.ooo.len() && seq_lt(conn.ooo[idx].0, seq) {
            idx += 1;
        }
        conn.ooo.insert(idx, (seq, data, fin));
    }

    fn drain_out_of_order(conn: &mut TcpConn, on_byte_count: Option<&ByteCountFn>) {
        while let Some(&(first_seq, _, _)) = conn.ooo.first() {
            if seq_gt(first_seq, conn.rcv_nxt) {
                break;
            }
            let (seq, data, fin) = conn.ooo.remove(0);
            let seg_end = seq.wrapping_add(data.len() as u32);
            if seq_gt(seg_end, conn.rcv_nxt) {
                let skip = conn.rcv_nxt.wrapping_sub(seq) as usize;
                let fresh = if skip == 0 {
                    data
                } else {
                    data[skip..].to_vec()
                };
                Self::accept_upstream_bytes(conn, fresh, on_byte_count);
            }
            if fin && seg_end == conn.rcv_nxt && !conn.rcv_fin_seen {
                conn.rcv_fin_seen = true;
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                conn.pending_fin_to_stream = true;
            }
        }
    }

    fn pump_stream_to_os(&mut self, key: FlowKey, out: &mut Vec<Vec<u8>>) -> bool {
        let (state_ok, pending_rst, tx_empty, snd_nxt, rcv_nxt) = match self.conns.get(&key) {
            Some(c) => (
                c.state == TcpState::Established || c.state == TcpState::CloseWait,
                c.pending_rst_to_os.is_some(),
                c.tx_queue.is_empty(),
                c.snd_nxt,
                c.rcv_nxt,
            ),
            None => return false,
        };
        if !state_ok {
            return false;
        }
        if pending_rst {
            if tx_empty {
                out.push(self.build_raw_rst(
                    key.dst_ip,
                    key.dst_port,
                    key.src_ip,
                    key.src_port,
                    snd_nxt,
                    rcv_nxt,
                    true,
                ));
                self.tear_down(key, false);
                return true;
            }
            return false;
        }

        let mut emitted_any = false;
        let mut segs_this_turn = 0usize;
        let max_segs_per_turn = 32usize;

        while segs_this_turn < max_segs_per_turn {
            let (want, stream) = {
                let Some(conn) = self.conns.get(&key) else {
                    break;
                };
                let max_win = (conn.snd_wnd as usize).min(MAX_LOCAL_IN_FLIGHT);
                let room = max_win.saturating_sub(conn.tx_bytes);
                if room == 0 {
                    break;
                }
                (conn.peer_mss.min(room), conn.stream.clone())
            };

            match stream.read_non_blocking(want) {
                NonBlockingReadResult::Data(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if let Some(ref cb) = self.on_byte_count {
                        cb(0, chunk.len() as u64);
                    }
                    let (seq, flags) = {
                        let Some(conn) = self.conns.get_mut(&key) else {
                            break;
                        };
                        conn.last_activity = Instant::now();
                        let seq = conn.snd_nxt;
                        conn.snd_nxt = conn.snd_nxt.wrapping_add(chunk.len() as u32);
                        let flags = if conn.stream.buffered_read_bytes() == 0 {
                            FLAG_ACK | FLAG_PSH
                        } else {
                            FLAG_ACK
                        };
                        conn.tx_bytes += chunk.len();
                        conn.tx_queue.push_back(TxSegment {
                            seq,
                            flags,
                            payload: chunk.clone(),
                            options: Vec::new(),
                            sent_at: Instant::now(),
                            retries: 0,
                        });
                        (seq, flags)
                    };
                    if let Some(pkt) = self.build_segment_for(key, seq, flags, &[], &chunk) {
                        out.push(pkt);
                    }
                    emitted_any = true;
                    segs_this_turn += 1;
                }
                NonBlockingReadResult::Eof => {
                    let emit_fin = {
                        let Some(conn) = self.conns.get_mut(&key) else {
                            return emitted_any;
                        };
                        if !conn.fin_queued_to_os {
                            conn.fin_queued_to_os = true;
                            let seq = conn.snd_nxt;
                            conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                            conn.tx_queue.push_back(TxSegment {
                                seq,
                                flags: FLAG_FIN | FLAG_ACK,
                                payload: Vec::new(),
                                options: Vec::new(),
                                sent_at: Instant::now(),
                                retries: 0,
                            });
                            if conn.state == TcpState::CloseWait {
                                conn.state = TcpState::LastAck;
                            } else {
                                conn.state = TcpState::FinWait1;
                            }
                            Some(seq)
                        } else {
                            None
                        }
                    };
                    if let Some(seq) = emit_fin {
                        if let Some(pkt) =
                            self.build_segment_for(key, seq, FLAG_FIN | FLAG_ACK, &[], &[])
                        {
                            out.push(pkt);
                        }
                        emitted_any = true;
                    }
                    return emitted_any;
                }
                NonBlockingReadResult::Error(_) => {
                    let deferred = if let Some(conn) = self.conns.get_mut(&key) {
                        if !conn.tx_queue.is_empty() {
                            conn.pending_rst_to_os.get_or_insert_with(Instant::now);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if deferred {
                        return emitted_any;
                    }
                    if let Some((snd_nxt, rcv_nxt)) =
                        self.conns.get(&key).map(|c| (c.snd_nxt, c.rcv_nxt))
                    {
                        out.push(self.build_raw_rst(
                            key.dst_ip,
                            key.dst_port,
                            key.src_ip,
                            key.src_port,
                            snd_nxt,
                            rcv_nxt,
                            true,
                        ));
                    }
                    self.tear_down(key, false);
                    return true;
                }
                NonBlockingReadResult::WouldBlock => {
                    return emitted_any;
                }
            }
        }

        // If we hit the per-turn burst cap while more buffered data & window space remain, re-schedule immediately.
        if segs_this_turn == max_segs_per_turn {
            if let Some(conn) = self.conns.get(&key) {
                let max_win = (conn.snd_wnd as usize).min(MAX_LOCAL_IN_FLIGHT);
                if max_win > conn.tx_bytes && conn.stream.buffered_read_bytes() > 0 {
                    let _ = self.cmd_tx.send(BridgeCmd::StreamEvent(key));
                }
            }
        }
        emitted_any
    }

    fn tear_down(&mut self, key: FlowKey, reset_stream: bool) {
        if let Some(conn) = self.conns.remove(&key) {
            conn.stream.set_event_observer(None);
            if reset_stream {
                conn.stream.reset(4);
            } else {
                conn.stream.close();
            }
        }
        self.active_keys.lock().remove(&key);
    }

    fn on_maintenance_tick(&mut self) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        let mut out = Vec::new();
        let mut to_drop: Vec<(FlowKey, bool)> = Vec::new();
        let mut to_rst: Vec<(FlowKey, u32, u32)> = Vec::new();
        let mut to_retx: Vec<(FlowKey, u32, u8, Vec<u8>, Vec<u8>)> = Vec::new();

        for (&key, conn) in self.conns.iter_mut() {
            if let Some(rst_at) = conn.pending_rst_to_os {
                if conn.tx_queue.is_empty()
                    || now.saturating_duration_since(rst_at) >= Duration::from_millis(200)
                {
                    to_rst.push((key, conn.snd_nxt, conn.rcv_nxt));
                    continue;
                }
            }
            if conn.state == TcpState::TimeWait {
                if conn
                    .closed_at
                    .is_some_and(|at| now.saturating_duration_since(at).as_secs_f64() >= TIME_WAIT_SEC)
                {
                    to_drop.push((key, false));
                }
                continue;
            }
            if now.saturating_duration_since(conn.last_activity).as_secs_f64() >= IDLE_CONN_SEC {
                to_drop.push((key, true));
                continue;
            }
            if let Some(first) = conn.tx_queue.front_mut() {
                if now.saturating_duration_since(first.sent_at).as_secs_f64() >= RETX_INTERVAL_SEC {
                    if first.retries >= MAX_RETX_ATTEMPTS {
                        to_drop.push((key, true));
                        continue;
                    }
                    first.retries += 1;
                    first.sent_at = now;
                    to_retx.push((
                        key,
                        first.seq,
                        first.flags,
                        first.options.clone(),
                        first.payload.clone(),
                    ));
                }
            }
        }

        for (key, seq, flags, opts, payload) in to_retx {
            if let Some(pkt) = self.build_segment_for(key, seq, flags, &opts, &payload) {
                out.push(pkt);
            }
        }
        for (key, snd_nxt, rcv_nxt) in to_rst {
            out.push(self.build_raw_rst(
                key.dst_ip,
                key.dst_port,
                key.src_ip,
                key.src_port,
                snd_nxt,
                rcv_nxt,
                true,
            ));
            self.tear_down(key, false);
        }
        for (key, reset_s) in to_drop {
            self.tear_down(key, reset_s);
        }
        if !out.is_empty() {
            (self.deliver_to_tun)(out);
        }
    }

    // MARK: - IPv4 + TCP Packet Codec

    fn advertised_recv_window(conn: &mut TcpConn) -> usize {
        let stream_room = conn.stream.available_write_capacity();
        let pending = conn.pending_to_stream.len();
        let avail = LOCAL_RECV_WINDOW.min(stream_room.saturating_sub(pending));
        conn.last_advertised_wnd = avail;
        avail
    }

    fn build_segment_for(
        &mut self,
        key: FlowKey,
        seq: u32,
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let (rcv_nxt, scaled) = {
            let conn = self.conns.get_mut(&key)?;
            let raw_wnd = Self::advertised_recv_window(conn);
            let sc = if (flags & FLAG_SYN) != 0 || !conn.wscale_negotiated {
                raw_wnd.min(65535) as u16
            } else {
                (raw_wnd >> (OUR_WSCALE as usize)).min(65535) as u16
            };
            (conn.rcv_nxt, sc)
        };
        Some(self.build_ipv4_tcp(
            key.dst_ip,
            key.dst_port,
            key.src_ip,
            key.src_port,
            seq,
            rcv_nxt,
            flags,
            scaled,
            options,
            payload,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_raw_rst(
        &mut self,
        src_ip: u32,
        src_port: u16,
        dst_ip: u32,
        dst_port: u16,
        seq: u32,
        ack: u32,
        ack_flag: bool,
    ) -> Vec<u8> {
        self.build_ipv4_tcp(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            seq,
            ack,
            FLAG_RST | if ack_flag { FLAG_ACK } else { 0 },
            0,
            &[],
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp(
        &mut self,
        src_ip: u32,
        src_port: u16,
        dst_ip: u32,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let opt_padded_len = (options.len() + 3) & !3;
        let tcp_hdr_len = 20 + opt_padded_len;
        let tcp_len = tcp_hdr_len + payload.len();
        let total_len = 20 + tcp_len;
        let mut buf = vec![0u8; total_len];

        // IPv4 Header (20 B)
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        self.ip_id_counter = self.ip_id_counter.wrapping_add(1);
        buf[4..6].copy_from_slice(&self.ip_id_counter.to_be_bytes());
        buf[6] = 0x40; // DF
        buf[8] = 64; // TTL
        buf[9] = 6; // TCP
        buf[12..16].copy_from_slice(&src_ip.to_be_bytes());
        buf[16..20].copy_from_slice(&dst_ip.to_be_bytes());
        let ip_cs = ones_complement_checksum(&buf[0..20], 0);
        buf[10..12].copy_from_slice(&ip_cs.to_be_bytes());

        // TCP Header
        buf[20..22].copy_from_slice(&src_port.to_be_bytes());
        buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
        buf[24..28].copy_from_slice(&seq.to_be_bytes());
        buf[28..32].copy_from_slice(&ack.to_be_bytes());
        buf[32] = ((tcp_hdr_len / 4) as u8) << 4;
        buf[33] = flags;
        buf[34..36].copy_from_slice(&window.to_be_bytes());
        if !options.is_empty() {
            buf[40..40 + options.len()].copy_from_slice(options);
        }
        if !payload.is_empty() {
            buf[20 + tcp_hdr_len..20 + tcp_hdr_len + payload.len()].copy_from_slice(payload);
        }

        let mut pseudo = 0u32;
        pseudo = pseudo.wrapping_add((src_ip >> 16) & 0xFFFF);
        pseudo = pseudo.wrapping_add(src_ip & 0xFFFF);
        pseudo = pseudo.wrapping_add((dst_ip >> 16) & 0xFFFF);
        pseudo = pseudo.wrapping_add(dst_ip & 0xFFFF);
        pseudo = pseudo.wrapping_add(6);
        pseudo = pseudo.wrapping_add(tcp_len as u32);
        let tcp_cs = ones_complement_checksum(&buf[20..20 + tcp_len], pseudo);
        buf[36..38].copy_from_slice(&tcp_cs.to_be_bytes());
        buf
    }
}

struct QuickTcpHeader {
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    flags: u8,
}

struct ParsedTcp {
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<usize>,
    wscale: Option<u8>,
    payload: Vec<u8>,
}

fn quick_parse_ipv4_tcp_header(pkt: &[u8]) -> Option<QuickTcpHeader> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let frag_off = (((pkt[6] & 0x1F) as u16) << 8) | (pkt[7] as u16);
    let mf = (pkt[6] & 0x20) != 0;
    if frag_off != 0 || mf {
        return None;
    }
    let src_ip = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    let dst_ip = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let flags = pkt[ihl + 13];
    Some(QuickTcpHeader {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
    })
}

fn parse_ipv4_tcp(pkt: &[u8]) -> Option<ParsedTcp> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    let ip_total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || ip_total > pkt.len() || ip_total < ihl + 20 {
        return None;
    }
    let tcp_hdr_len = (((pkt[ihl + 12] >> 4) & 0x0F) as usize) * 4;
    if tcp_hdr_len < 20 || ihl + tcp_hdr_len > ip_total {
        return None;
    }

    let src_ip = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    let dst_ip = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
    let ack = u32::from_be_bytes([pkt[ihl + 8], pkt[ihl + 9], pkt[ihl + 10], pkt[ihl + 11]]);
    let flags = pkt[ihl + 13];
    let window = u16::from_be_bytes([pkt[ihl + 14], pkt[ihl + 15]]);

    let mut mss = None;
    let mut wscale = None;
    let mut oi = ihl + 20;
    let opt_end = ihl + tcp_hdr_len;
    while oi < opt_end {
        let kind = pkt[oi];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            oi += 1;
            continue;
        }
        if oi + 1 >= opt_end {
            break;
        }
        let len = pkt[oi + 1] as usize;
        if len < 2 || oi + len > opt_end {
            break;
        }
        if kind == 2 && len == 4 {
            mss = Some(u16::from_be_bytes([pkt[oi + 2], pkt[oi + 3]]) as usize);
        } else if kind == 3 && len == 3 {
            wscale = Some(pkt[oi + 2]);
        }
        oi += len;
    }

    let payload_off = ihl + tcp_hdr_len;
    let payload = if ip_total > payload_off {
        pkt[payload_off..ip_total].to_vec()
    } else {
        Vec::new()
    };
    Some(ParsedTcp {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        mss,
        wscale,
        payload,
    })
}

fn ones_complement_checksum(buf: &[u8], initial_sum: u32) -> u16 {
    let mut sum = initial_sum;
    let mut i = 0usize;
    while i + 1 < buf.len() {
        sum = sum.wrapping_add(((buf[i] as u32) << 8) | (buf[i + 1] as u32));
        i += 2;
    }
    if i < buf.len() {
        sum = sum.wrapping_add((buf[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    (!sum & 0xFFFF) as u16
}

#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

fn ipv4_string(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xFF,
        (ip >> 16) & 0xFF,
        (ip >> 8) & 0xFF,
        ip & 0xFF
    )
}
