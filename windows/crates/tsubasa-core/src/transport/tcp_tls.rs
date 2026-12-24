// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::crypto::{TsubasaCryptoError, TsubasaInitiator, TsubasaSession, CAP_PQ};
use crate::link::{jittered_duration, LinkEvent, TsubasaLink};
use crate::mimic::{MimicError, MimicTlsStream};
use crate::transport::{ServerEndpoint, TsubasaEngineError};
use crate::wire::{DropWindow, SizingParams, SizingPolicy};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct InsecureVerifier;

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Length-delimited TCP / TLS stream transport matching `tsubasa/streamconn` (`[u16_be len][msg]`),
/// lossless `CapPQ` two-step upgrade (`14+13` + confirm), Chrome 158 `-look tls` raw TCP mimicry
/// (`MimicTlsStream`), and Wire v2 `relay/stream.go` `streamPulse`.
pub struct TCPTLSStream {
    tx: mpsc::Sender<Vec<u8>>,
    ka_tx: mpsc::UnboundedSender<Vec<u8>>,
    closed: Arc<AtomicBool>,
    say: Arc<tokio::sync::Notify>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl TCPTLSStream {
    pub const STREAM_BEAT: Duration = Duration::from_secs(5);
    const PATH_TICK: Duration = Duration::from_millis(10);
    const PATH_ACK_INTERVAL: Duration = Duration::from_millis(250);
    const HS_TIMEOUT: Duration = Duration::from_secs(10);
    const DATA_QUEUE_CAP: usize = 2048;
    const WRITE_BATCH_MAX: usize = 48;
    const WRITE_BATCH_BYTES: usize = 60 * 1024;

    #[allow(clippy::too_many_arguments)]
    pub async fn dial_and_handshake(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        sni: &str,
        insecure: bool,
        enable_pq: bool,
        look: &str,
        look_name: &str,
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(Arc<TsubasaLink>, Arc<Self>, Duration), TsubasaEngineError> {
        if !look.trim().is_empty() {
            let eff_name = if !look_name.trim().is_empty() {
                look_name.trim()
            } else {
                sni.trim()
            };
            if eff_name.is_empty() {
                return Err(TsubasaEngineError::InvalidConfig(
                    "TLS 拟态模式需要配置伪装域名 (sni / look_name)".into(),
                ));
            }
            return Self::dial_look_tls(
                endpoint,
                psk,
                eff_name,
                rt,
                on_message,
                on_disconnect,
            )
            .await;
        }

        let trimmed_sni = sni.trim();
        if !trimmed_sni.is_empty() {
            return Self::dial_once(
                endpoint,
                psk,
                true,
                trimmed_sni,
                insecure,
                enable_pq,
                rt,
                on_message,
                on_disconnect,
            )
            .await;
        }
        // Empty SNI: try certificate-agnostic TLS first (matches dual-stack tsubasa-tun),
        // falling back to plaintext TCP only if the server does not speak TLS.
        match Self::dial_once(
            endpoint,
            psk,
            true,
            endpoint.host.as_str(),
            true,
            enable_pq,
            rt,
            Arc::clone(&on_message),
            Arc::clone(&on_disconnect),
        )
        .await
        {
            Ok(res) => Ok(res),
            Err(TsubasaEngineError::HandshakeTimeout) => Err(TsubasaEngineError::HandshakeTimeout),
            Err(e @ TsubasaEngineError::UnsupportedVersion { .. }) => Err(e),
            Err(_) => {
                Self::dial_once(
                    endpoint,
                    psk,
                    false,
                    "",
                    false,
                    enable_pq,
                    rt,
                    on_message,
                    on_disconnect,
                )
                .await
            }
        }
    }

    async fn dial_look_tls(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        look_name: &str,
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(Arc<TsubasaLink>, Arc<Self>, Duration), TsubasaEngineError> {
        let tcp = tokio::time::timeout(
            Self::HS_TIMEOUT,
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
        .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TCP connect: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let hs_start = Instant::now();
        let (mimic_io, session) = tokio::time::timeout(
            Self::HS_TIMEOUT,
            MimicTlsStream::client_handshake(tcp, psk, look_name, 0),
        )
        .await
        .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
        .map_err(|e| match e {
            MimicError::Crypto(TsubasaCryptoError::UnsupportedVersion { peer_min, peer_max }) => {
                TsubasaEngineError::UnsupportedVersion { peer_min, peer_max }
            }
            other => TsubasaEngineError::HandshakeFailed(other.to_string()),
        })?;
        let hs_rtt = hs_start.elapsed();

        let link = Arc::new(
            TsubasaLink::new(
                session,
                DropWindow::default(),
                SizingParams::MAX_UDP_PAYLOAD,
                SizingPolicy::Auto,
            )
            .map_err(|e| TsubasaEngineError::InvalidConfig(e.to_string()))?,
        );
        link.set_lossless(Self::STREAM_BEAT);
        let stream = Self::spawn_io(mimic_io, rt, on_message, on_disconnect);
        Ok((link, stream, hs_rtt))
    }

    #[allow(clippy::too_many_arguments)]
    async fn dial_once(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        use_tls: bool,
        sni: &str,
        insecure: bool,
        enable_pq: bool,
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(Arc<TsubasaLink>, Arc<Self>, Duration), TsubasaEngineError> {
        let tcp = tokio::time::timeout(
            Self::HS_TIMEOUT,
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
        .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TCP connect: {e}")))?;
        let _ = tcp.set_nodelay(true);

        if use_tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = if insecure {
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TLS init: {e}")))?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
                    .with_no_client_auth()
            } else {
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TLS init: {e}")))?
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            };
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let server_name = ServerName::try_from(sni.to_string())
                .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("invalid SNI: {e}")))?;
            let connector = TlsConnector::from(Arc::new(cfg));
            let tls_stream = tokio::time::timeout(Self::HS_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
                .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TLS handshake: {e}")))?;
            Self::finish_over_io(tls_stream, psk, enable_pq, rt, on_message, on_disconnect).await
        } else {
            Self::finish_over_io(tcp, psk, enable_pq, rt, on_message, on_disconnect).await
        }
    }

    async fn finish_over_io<S>(
        mut io: S,
        psk: &[u8],
        enable_pq: bool,
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(Arc<TsubasaLink>, Arc<Self>, Duration), TsubasaEngineError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let caps = if enable_pq { CAP_PQ } else { 0 };
        let initiator = TsubasaInitiator::new(psk, caps)
            .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
        let hello = initiator
            .make_hello()
            .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;

        let hs_start = Instant::now();
        tokio::time::timeout(Self::HS_TIMEOUT, Self::write_framed(&mut io, &hello))
            .await
            .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
            .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("stream write: {e}")))?;

        let resp = tokio::time::timeout(Self::HS_TIMEOUT, Self::read_framed(&mut io))
            .await
            .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
            .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("stream read: {e}")))?;
        let hs_rtt = hs_start.elapsed();

        let session: TsubasaSession = initiator.finish(&resp).map_err(|e| match e {
            TsubasaCryptoError::UnsupportedVersion { peer_min, peer_max } => {
                TsubasaEngineError::UnsupportedVersion { peer_min, peer_max }
            }
            other => TsubasaEngineError::HandshakeFailed(other.to_string()),
        })?;

        let link = Arc::new(
            TsubasaLink::new(
                session,
                DropWindow::default(),
                SizingParams::MAX_UDP_PAYLOAD,
                SizingPolicy::Auto,
            )
            .map_err(|e| TsubasaEngineError::InvalidConfig(e.to_string()))?,
        );
        // Set lossless BEFORE pq_initiate so flight() sends exactly 14 sources -> 13 sources + 1 confirm.
        link.set_lossless(Self::STREAM_BEAT);
        if link.pq_pending() {
            Self::upgrade_link_stream(&mut io, &link).await?;
        }

        let stream = Self::spawn_io(io, rt, on_message, on_disconnect);
        Ok((link, stream, hs_rtt))
    }

    async fn upgrade_link_stream<S>(
        io: &mut S,
        link: &TsubasaLink,
    ) -> Result<(), TsubasaEngineError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let first = link
            .pq_initiate()
            .map_err(TsubasaEngineError::HandshakeFailed)?;
        if !link.pq_pending() {
            return Ok(());
        }
        let deadline = Instant::now() + Self::HS_TIMEOUT;
        for w in first {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(TsubasaEngineError::HandshakeTimeout);
            }
            tokio::time::timeout(rem, Self::write_framed(io, &w))
                .await
                .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
                .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("PQ write: {e}")))?;
        }

        while link.pq_pending() {
            if let Some(err) = link.pq_err() {
                return Err(TsubasaEngineError::HandshakeFailed(format!(
                    "post-quantum exchange: {err}"
                )));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(TsubasaEngineError::HandshakeTimeout);
            }
            let msg = tokio::time::timeout(rem, Self::read_framed(io))
                .await
                .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
                .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("PQ read: {e}")))?;
            if let Ok(evs) = link.decode(&msg) {
                for ev in evs {
                    if let LinkEvent::Reply { datagrams } = ev {
                        for w in datagrams {
                            let rem2 = deadline.saturating_duration_since(Instant::now());
                            if rem2.is_zero() {
                                return Err(TsubasaEngineError::HandshakeTimeout);
                            }
                            tokio::time::timeout(rem2, Self::write_framed(io, &w))
                                .await
                                .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
                                .map_err(|e| {
                                    TsubasaEngineError::HandshakeFailed(format!("PQ reply: {e}"))
                                })?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn spawn_io<S>(
        io: S,
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(io);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(Self::DATA_QUEUE_CAP);
        let (ka_tx, mut ka_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let closed = Arc::new(AtomicBool::new(false));
        let say = Arc::new(tokio::sync::Notify::new());
        let stop_notify = Arc::new(tokio::sync::Notify::new());

        let closed_w = Arc::clone(&closed);
        let stop_w = Arc::clone(&stop_notify);
        let on_disc_w = Arc::clone(&on_disconnect);
        rt.spawn(async move {
            let mut batch_buf = Vec::with_capacity(Self::WRITE_BATCH_BYTES);
            loop {
                let first = tokio::select! {
                    biased;
                    _ = stop_w.notified() => break,
                    ka = ka_rx.recv() => match ka {
                        Some(m) => m,
                        None => break,
                    },
                    msg = rx.recv() => match msg {
                        Some(m) => m,
                        None => break,
                    },
                };
                if closed_w.load(Ordering::Acquire) {
                    break;
                }
                batch_buf.clear();
                let mut count = 1usize;
                let len = first.len() as u16;
                batch_buf.extend_from_slice(&len.to_be_bytes());
                batch_buf.extend_from_slice(&first);
                while count < Self::WRITE_BATCH_MAX && batch_buf.len() < Self::WRITE_BATCH_BYTES {
                    let next = ka_rx.try_recv().ok().or_else(|| rx.try_recv().ok());
                    let Some(m) = next else { break; };
                    let n = m.len() as u16;
                    batch_buf.extend_from_slice(&n.to_be_bytes());
                    batch_buf.extend_from_slice(&m);
                    count += 1;
                }
                let write_res = tokio::select! {
                    biased;
                    _ = stop_w.notified() => break,
                    res = async {
                        wr.write_all(&batch_buf).await?;
                        wr.flush().await
                    } => res,
                };
                if let Err(e) = write_res {
                    if !closed_w.swap(true, Ordering::AcqRel) {
                        stop_w.notify_waiters();
                        on_disc_w(format!("stream write: {e}"));
                    }
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let closed_r = Arc::clone(&closed);
        let stop_r = Arc::clone(&stop_notify);
        let on_disc_r = Arc::clone(&on_disconnect);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_r.notified() => break,
                    res = Self::read_framed(&mut rd) => {
                        match res {
                            Ok(m) => {
                                if closed_r.load(Ordering::Acquire) { break; }
                                if !m.is_empty() {
                                    on_message(m);
                                }
                            }
                            Err(e) => {
                                if !closed_r.swap(true, Ordering::AcqRel) {
                                    stop_r.notify_waiters();
                                    on_disc_r(format!("stream read: {e}"));
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        Arc::new(Self {
            tx,
            ka_tx,
            closed,
            say,
            stop_notify,
        })
    }

    async fn write_framed<W: AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> std::io::Result<()> {
        let len = msg.len() as u16;
        let mut frame = Vec::with_capacity(2 + msg.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(msg);
        w.write_all(&frame).await?;
        w.flush().await
    }

    async fn read_framed<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
        loop {
            let mut hdr = [0u8; 2];
            r.read_exact(&mut hdr).await?;
            let n = u16::from_be_bytes(hdr) as usize;
            if n == 0 {
                // `relay/stream.go:streamJunk` may emit 0-byte filler messages after a TLS look
                // handshake; skip cleanly instead of terminating the connection.
                continue;
            }
            let mut buf = vec![0u8; n];
            r.read_exact(&mut buf).await?;
            return Ok(buf);
        }
    }

    /// Async Wire v2 `streamPulse` (`relay/stream.go:93-171`).
    pub fn start_pulse(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        link: Arc<TsubasaLink>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) {
        let me = Arc::clone(self);
        rt.spawn(async move {
            let began = Instant::now();
            let mut keep = jittered_duration(Self::STREAM_BEAT);
            let mut next_wait = Self::PATH_TICK;
            loop {
                tokio::select! {
                    biased;
                    _ = me.stop_notify.notified() => return,
                    _ = me.say.notified() => {},
                    _ = tokio::time::sleep(next_wait) => {},
                }
                if me.closed.load(Ordering::Acquire) {
                    return;
                }
                let now = Instant::now();
                let sent = link.sent_at().unwrap_or(began);
                let mut ws = link.tell();
                ws.extend(link.path_probes());
                if !link.is_asking() && now.saturating_duration_since(sent) >= keep {
                    keep = jittered_duration(Self::STREAM_BEAT);
                    ws.extend(link.ask());
                }
                for w in ws {
                    if !w.is_empty() && w.len() <= 0xFFFF {
                        let _ = me.ka_tx.send(w);
                    }
                }
                if link.silent() {
                    if !me.closed.swap(true, Ordering::AcqRel) {
                        me.stop_notify.notify_waiters();
                        let (late, answers) = link.lateness();
                        on_disconnect(format!(
                            "stream silent ({late}/{answers} late answers)"
                        ));
                    }
                    return;
                }
                let elapsed = now.saturating_duration_since(sent);
                next_wait = if link.is_asking() || link.is_due() {
                    Self::PATH_TICK
                } else {
                    let until_keep = keep.saturating_sub(elapsed).max(Self::PATH_TICK);
                    Self::PATH_ACK_INTERVAL.min(until_keep)
                };
            }
        });
    }

    pub fn notify_say(&self) {
        if !self.closed.load(Ordering::Acquire) {
            self.say.notify_one();
        }
    }

    pub fn send(&self, msg: Vec<u8>) {
        if self.closed.load(Ordering::Acquire) || msg.is_empty() || msg.len() > 0xFFFF {
            return;
        }
        let _ = self.tx.try_send(msg);
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.stop_notify.notify_waiters();
        }
    }
}
