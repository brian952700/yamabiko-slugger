use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Notify};

/// In-memory Layer-3 IPv4 virtual NIC feeding `smoltcp` <-> `TsubasaEngine`.
struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_out: Vec<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_out: Vec::with_capacity(64),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut Vec<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_out)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

enum StackCmd {
    ConnectTcp {
        dst_ip: Ipv4Addr,
        dst_port: u16,
        reply: oneshot::Sender<Result<TunnelTcpStream, String>>,
    },
    QueryDns {
        dns_server: Ipv4Addr,
        query: Vec<u8>,
        reply: oneshot::Sender<Option<Vec<u8>>>,
    },
    InboundPackets(Vec<Vec<u8>>),
    Shutdown,
}

struct TcpBridge {
    /// Bytes waiting to be written into smoltcp socket
    from_app_rx: mpsc::Receiver<Vec<u8>>,
    pending_write: VecDeque<u8>,
    app_write_closed: bool,
    /// Bytes read from smoltcp socket to forward to app
    to_app_tx: mpsc::Sender<Vec<u8>>,
    /// Signals when TCP handshake succeeds or fails
    connect_reply: Option<oneshot::Sender<Result<TunnelTcpStream, String>>>,
    pending_stream: Option<TunnelTcpStream>,
    created_at: Instant,
    half_closed_at: Option<Instant>,
}

struct UdpDnsPending {
    handle: SocketHandle,
    tx_id: u16,
    reply: Option<oneshot::Sender<Option<Vec<u8>>>>,
    expires_at: Instant,
}

/// Async bidirectional byte stream backed by a `smoltcp` TCP socket over `TsubasaEngine`.
pub struct TunnelTcpStream {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub wake: Arc<Notify>,
}

/// Pure-Rust userspace IPv4/TCP/UDP stack (`smoltcp` with TCP CUBIC) attached directly
/// to `TsubasaEngine` — powers Zero-Admin Proxy Mode identically on Windows and macOS.
pub struct UserspaceNetStack {
    cmd_tx: mpsc::UnboundedSender<StackCmd>,
    wake: Arc<Notify>,
    stopped: Arc<AtomicBool>,
}

impl UserspaceNetStack {
    pub fn start(
        tun_addr_cidr: &str,
        mtu: usize,
        rt: &tokio::runtime::Handle,
        send_to_tunnel: Arc<dyn Fn(&[Vec<u8>]) + Send + Sync>,
    ) -> Arc<Self> {
        let (local_ip, prefix) = parse_cidr(tun_addr_cidr);
        let gateway_ip = gateway_for(local_ip, prefix);
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<StackCmd>();
        let wake = Arc::new(Notify::new());
        let stopped = Arc::new(AtomicBool::new(false));

        let wake_loop = Arc::clone(&wake);
        let stopped_loop = Arc::clone(&stopped);
        let start_epoch = Instant::now();

        rt.spawn(async move {
            let mut device = VirtualIpDevice::new(mtu.clamp(576, 1500));
            let cfg = Config::new(HardwareAddress::Ip);
            let now_smol = || {
                let us = start_epoch.elapsed().as_micros() as i64;
                SmolInstant::from_micros(us)
            };
            let mut iface = Interface::new(cfg, &mut device, now_smol());
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_ip), prefix));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(gateway_ip);

            let mut sockets = SocketSet::new(vec![]);
            let mut tcp_bridges: HashMap<SocketHandle, TcpBridge> = HashMap::new();
            let mut udp_dns: Vec<UdpDnsPending> = Vec::new();
            let mut next_ephemeral: u16 = 32768 + (rand::random::<u16>() % 16000);

            let alloc_port = |cursor: &mut u16| -> u16 {
                let p = *cursor;
                *cursor = if *cursor >= 61000 { 32768 } else { *cursor + 1 };
                p
            };

            let mut tick = tokio::time::interval(Duration::from_millis(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            while !stopped_loop.load(Ordering::Acquire) {
                // Drain all pending control & inbound commands.
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        StackCmd::Shutdown => {
                            stopped_loop.store(true, Ordering::Release);
                            break;
                        }
                        StackCmd::InboundPackets(pkts) => {
                            for p in pkts {
                                if device.rx_queue.len() < 4096 {
                                    device.rx_queue.push_back(p);
                                }
                            }
                        }
                        StackCmd::ConnectTcp {
                            dst_ip,
                            dst_port,
                            reply,
                        } => {
                            if tcp_bridges.len() >= 256 {
                                let _ = reply.send(Err("并发连接数已达上限".into()));
                                continue;
                            }
                            let rx_buf = tcp::SocketBuffer::new(vec![0u8; 512 * 1024]);
                            let tx_buf = tcp::SocketBuffer::new(vec![0u8; 256 * 1024]);
                            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                            sock.set_nagle_enabled(false);
                            sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(5)));
                            sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(20)));
                            sock.set_timeout(Some(smoltcp::time::Duration::from_secs(45)));
                            sock.set_congestion_control(tcp::CongestionControl::Cubic);
                            let lport = alloc_port(&mut next_ephemeral);
                            let remote = IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port);
                            if let Err(e) = sock.connect(iface.context(), remote, lport) {
                                let _ = reply.send(Err(format!("smoltcp connect: {e:?}")));
                                continue;
                            }
                            let handle = sockets.add(sock);
                            let (to_app_tx, to_app_rx) = mpsc::channel::<Vec<u8>>(128);
                            let (from_app_tx, from_app_rx) = mpsc::channel::<Vec<u8>>(128);
                            let stream = TunnelTcpStream {
                                rx: to_app_rx,
                                tx: from_app_tx,
                                wake: Arc::clone(&wake_loop),
                            };
                            tcp_bridges.insert(
                                handle,
                                TcpBridge {
                                    from_app_rx,
                                    pending_write: VecDeque::new(),
                                    app_write_closed: false,
                                    to_app_tx,
                                    connect_reply: Some(reply),
                                    pending_stream: Some(stream),
                                    created_at: Instant::now(),
                                    half_closed_at: None,
                                },
                            );
                        }
                        StackCmd::QueryDns {
                            dns_server,
                            query,
                            reply,
                        } => {
                            if query.len() < 12 || udp_dns.len() >= 128 {
                                let _ = reply.send(None);
                                continue;
                            }
                            let tx_id = u16::from_be_bytes([query[0], query[1]]);
                            let rx_buf = udp::PacketBuffer::new(
                                vec![udp::PacketMetadata::EMPTY; 4],
                                vec![0u8; 4096],
                            );
                            let tx_buf = udp::PacketBuffer::new(
                                vec![udp::PacketMetadata::EMPTY; 4],
                                vec![0u8; 2048],
                            );
                            let mut sock = udp::Socket::new(rx_buf, tx_buf);
                            let lport = alloc_port(&mut next_ephemeral);
                            if sock.bind(lport).is_err() {
                                let _ = reply.send(None);
                                continue;
                            }
                            let ep = IpEndpoint::new(IpAddress::Ipv4(dns_server), 53);
                            if sock.send_slice(&query, ep).is_err() {
                                let _ = reply.send(None);
                                continue;
                            }
                            let handle = sockets.add(sock);
                            udp_dns.push(UdpDnsPending {
                                handle,
                                tx_id,
                                reply: Some(reply),
                                expires_at: Instant::now() + Duration::from_secs(3),
                            });
                        }
                    }
                }
                if stopped_loop.load(Ordering::Acquire) {
                    break;
                }

                // Poll smoltcp interface
                let ts = now_smol();
                iface.poll(ts, &mut device, &mut sockets);

                // Pump TCP sockets <-> async channels
                let mut dead_handles = Vec::new();
                for (&handle, br) in tcp_bridges.iter_mut() {
                    let sock = sockets.get_mut::<tcp::Socket>(handle);
                    let state = sock.state();

                    // Check handshake completion or timeout
                    if br.connect_reply.is_some() {
                        if state == tcp::State::Established || sock.may_send() {
                            if let (Some(rep), Some(st)) =
                                (br.connect_reply.take(), br.pending_stream.take())
                            {
                                let _ = rep.send(Ok(st));
                            }
                        } else if state == tcp::State::Closed
                            || br.created_at.elapsed() > Duration::from_secs(12)
                        {
                            if let Some(rep) = br.connect_reply.take() {
                                let _ = rep.send(Err("远端 TCP 连接超时或被拒绝".into()));
                            }
                            sock.abort();
                            dead_handles.push(handle);
                            continue;
                        }
                    }

                    // Drain app -> smoltcp writes
                    if !br.app_write_closed && br.pending_write.len() < 256 * 1024 {
                        loop {
                            match br.from_app_rx.try_recv() {
                                Ok(chunk) => {
                                    if !chunk.is_empty() {
                                        br.pending_write.extend(chunk);
                                        if br.pending_write.len() >= 256 * 1024 {
                                            break;
                                        }
                                    }
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    br.app_write_closed = true;
                                    break;
                                }
                            }
                        }
                    }
                    while sock.can_send() && !br.pending_write.is_empty() {
                        let (s1, _) = br.pending_write.as_slices();
                        if s1.is_empty() {
                            break;
                        }
                        match sock.send_slice(s1) {
                            Ok(n) if n > 0 => {
                                br.pending_write.drain(..n);
                            }
                            _ => break,
                        }
                    }
                    if br.app_write_closed && br.pending_write.is_empty() && sock.may_send() {
                        sock.close();
                    }

                    // Drain smoltcp -> app reads (respecting channel backpressure!)
                    if sock.can_recv() {
                        while let Ok(permit) = br.to_app_tx.try_reserve() {
                            let mut chunk = vec![0u8; 16384];
                            match sock.recv_slice(&mut chunk) {
                                Ok(n) if n > 0 => {
                                    chunk.truncate(n);
                                    permit.send(chunk);
                                }
                                _ => break,
                            }
                            if !sock.can_recv() {
                                break;
                            }
                        }
                    }

                    // Tear down finished/closed sockets cleanly
                    if br.to_app_tx.is_closed() && br.app_write_closed {
                        sock.abort();
                        dead_handles.push(handle);
                    } else if state == tcp::State::Closed || state == tcp::State::TimeWait {
                        dead_handles.push(handle);
                    } else if !sock.may_recv() && !sock.may_send() {
                        let hc = *br.half_closed_at.get_or_insert_with(Instant::now);
                        if hc.elapsed() > Duration::from_secs(2) {
                            sock.abort();
                            dead_handles.push(handle);
                        }
                    }
                }
                for h in dead_handles {
                    tcp_bridges.remove(&h);
                    sockets.remove(h);
                }

                // Pump UDP DNS sockets
                let now = Instant::now();
                let mut i = 0;
                while i < udp_dns.len() {
                    let mut remove = false;
                    {
                        let sock = sockets.get_mut::<udp::Socket>(udp_dns[i].handle);
                        if let Ok((data, _)) = sock.recv() {
                            if data.len() >= 12
                                && u16::from_be_bytes([data[0], data[1]]) == udp_dns[i].tx_id
                            {
                                if let Some(rep) = udp_dns[i].reply.take() {
                                    let _ = rep.send(Some(data.to_vec()));
                                }
                                remove = true;
                            }
                        }
                    }
                    if !remove && now >= udp_dns[i].expires_at {
                        if let Some(rep) = udp_dns[i].reply.take() {
                            let _ = rep.send(None);
                        }
                        remove = true;
                    }
                    if remove {
                        let item = udp_dns.swap_remove(i);
                        sockets.remove(item.handle);
                    } else {
                        i += 1;
                    }
                }

                // Poll once more to emit newly queued TCP/UDP segments immediately.
                iface.poll(now_smol(), &mut device, &mut sockets);
                if !device.tx_out.is_empty() {
                    let batch = std::mem::take(&mut device.tx_out);
                    send_to_tunnel(&batch);
                }

                // Wait for next packet, app write, command, or 5ms timer.
                tokio::select! {
                    biased;
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(StackCmd::Shutdown) | None => {
                                stopped_loop.store(true, Ordering::Release);
                                break;
                            }
                            Some(StackCmd::InboundPackets(pkts)) => {
                                for p in pkts {
                                    if device.rx_queue.len() < 4096 {
                                        device.rx_queue.push_back(p);
                                    }
                                }
                            }
                            Some(other) => {
                                // Re-enqueue via non-blocking path handled next iteration
                                let _ = &other;
                                // Handle immediately by matching inline:
                                Self::handle_cmd_inline(
                                    other,
                                    &mut iface,
                                    &mut sockets,
                                    &mut tcp_bridges,
                                    &mut udp_dns,
                                    &mut next_ephemeral,
                                    &wake_loop,
                                );
                            }
                        }
                    }
                    _ = wake_loop.notified() => {}
                    _ = tick.tick() => {}
                }
            }
        });

        Arc::new(Self {
            cmd_tx,
            wake,
            stopped,
        })
    }

    fn handle_cmd_inline(
        cmd: StackCmd,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        tcp_bridges: &mut HashMap<SocketHandle, TcpBridge>,
        udp_dns: &mut Vec<UdpDnsPending>,
        next_ephemeral: &mut u16,
        wake_loop: &Arc<Notify>,
    ) {
        let mut alloc_port = || -> u16 {
            let p = *next_ephemeral;
            *next_ephemeral = if *next_ephemeral >= 61000 { 32768 } else { *next_ephemeral + 1 };
            p
        };
        match cmd {
            StackCmd::ConnectTcp {
                dst_ip,
                dst_port,
                reply,
            } => {
                if tcp_bridges.len() >= 256 {
                    let _ = reply.send(Err("并发连接数已达上限".into()));
                    return;
                }
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; 512 * 1024]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; 256 * 1024]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(5)));
                sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(20)));
                sock.set_timeout(Some(smoltcp::time::Duration::from_secs(45)));
                sock.set_congestion_control(tcp::CongestionControl::Cubic);
                let lport = alloc_port();
                let remote = IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port);
                if let Err(e) = sock.connect(iface.context(), remote, lport) {
                    let _ = reply.send(Err(format!("smoltcp connect: {e:?}")));
                    return;
                }
                let handle = sockets.add(sock);
                let (to_app_tx, to_app_rx) = mpsc::channel::<Vec<u8>>(128);
                let (from_app_tx, from_app_rx) = mpsc::channel::<Vec<u8>>(128);
                let stream = TunnelTcpStream {
                    rx: to_app_rx,
                    tx: from_app_tx,
                    wake: Arc::clone(wake_loop),
                };
                tcp_bridges.insert(
                    handle,
                    TcpBridge {
                        from_app_rx,
                        pending_write: VecDeque::new(),
                        app_write_closed: false,
                        to_app_tx,
                        connect_reply: Some(reply),
                        pending_stream: Some(stream),
                        created_at: Instant::now(),
                        half_closed_at: None,
                    },
                );
            }
            StackCmd::QueryDns {
                dns_server,
                query,
                reply,
            } => {
                if query.len() < 12 || udp_dns.len() >= 128 {
                    let _ = reply.send(None);
                    return;
                }
                let tx_id = u16::from_be_bytes([query[0], query[1]]);
                let rx_buf = udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; 4],
                    vec![0u8; 4096],
                );
                let tx_buf = udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; 4],
                    vec![0u8; 2048],
                );
                let mut sock = udp::Socket::new(rx_buf, tx_buf);
                let lport = alloc_port();
                if sock.bind(lport).is_err() {
                    let _ = reply.send(None);
                    return;
                }
                let ep = IpEndpoint::new(IpAddress::Ipv4(dns_server), 53);
                if sock.send_slice(&query, ep).is_err() {
                    let _ = reply.send(None);
                    return;
                }
                let handle = sockets.add(sock);
                udp_dns.push(UdpDnsPending {
                    handle,
                    tx_id,
                    reply: Some(reply),
                    expires_at: Instant::now() + Duration::from_secs(3),
                });
            }
            _ => {}
        }
    }

    pub fn inject_inbound(&self, packets: Vec<Vec<u8>>) {
        if self.stopped.load(Ordering::Relaxed) || packets.is_empty() {
            return;
        }
        let _ = self.cmd_tx.send(StackCmd::InboundPackets(packets));
        self.wake.notify_one();
    }

    pub async fn connect_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> Result<TunnelTcpStream, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::ConnectTcp {
                dst_ip,
                dst_port,
                reply: tx,
            })
            .map_err(|_| "网络栈已停止".to_string())?;
        self.wake.notify_one();
        tokio::time::timeout(Duration::from_secs(12), rx)
            .await
            .map_err(|_| "连接超时".to_string())?
            .map_err(|_| "网络栈已关闭".to_string())?
    }

    pub async fn query_dns(&self, dns_server: Ipv4Addr, query: Vec<u8>) -> Option<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::QueryDns {
                dns_server,
                query,
                reply: tx,
            })
            .ok()?;
        self.wake.notify_one();
        tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .ok()?
            .ok()?
    }

    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            let _ = self.cmd_tx.send(StackCmd::Shutdown);
            self.wake.notify_one();
        }
    }
}

fn parse_cidr(cidr: &str) -> (Ipv4Addr, u8) {
    let mut parts = cidr.split('/');
    let ip = parts
        .next()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 9, 0, 42));
    let pref = parts
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(24)
        .clamp(8, 30);
    (ip, pref)
}

fn gateway_for(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = !0u32 << (32 - prefix);
    let net = u32::from(ip) & mask;
    let gw = net | 1;
    if gw == u32::from(ip) {
        Ipv4Addr::from(net | 2)
    } else {
        Ipv4Addr::from(gw)
    }
}
