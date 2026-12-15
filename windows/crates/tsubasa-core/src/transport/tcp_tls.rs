use crate::crypto::{TsubasaInitiator, TsubasaSession};
use crate::transport::{ServerEndpoint, TsubasaEngineError};
use parking_lot::Mutex;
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

struct PulseState {
    last_rx: Instant,
    peer_armed: bool,
}

/// Length-delimited TCP / TLS stream transport matching `tsubasa/streamconn` (`[u16_be len][msg]`).
pub struct TCPTLSStream {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    closed: Arc<AtomicBool>,
    pulse: Arc<Mutex<PulseState>>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl TCPTLSStream {
    const STREAM_BEAT: Duration = Duration::from_secs(5);
    const STREAM_DEAD: Duration = Duration::from_secs(20);
    const HS_TIMEOUT: Duration = Duration::from_secs(10);

    #[allow(clippy::too_many_arguments)]
    pub async fn dial_and_handshake(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        sni: &str,
        insecure: bool,
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(TsubasaSession, Arc<Self>), TsubasaEngineError> {
        let tcp = tokio::time::timeout(
            Self::HS_TIMEOUT,
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
        .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TCP connect: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let trimmed_sni = sni.trim();
        if !trimmed_sni.is_empty() {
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
            let server_name = ServerName::try_from(trimmed_sni.to_string())
                .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("invalid SNI: {e}")))?;
            let connector = TlsConnector::from(Arc::new(cfg));
            let tls_stream = tokio::time::timeout(Self::HS_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
                .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("TLS handshake: {e}")))?;
            Self::finish_over_io(tls_stream, psk, rt, on_message, on_disconnect).await
        } else {
            Self::finish_over_io(tcp, psk, rt, on_message, on_disconnect).await
        }
    }

    async fn finish_over_io<S>(
        mut io: S,
        psk: &[u8],
        rt: &tokio::runtime::Handle,
        on_message: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(TsubasaSession, Arc<Self>), TsubasaEngineError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let initiator = TsubasaInitiator::new(psk, 0)
            .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
        let hello = initiator
            .make_hello()
            .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;

        tokio::time::timeout(Self::HS_TIMEOUT, Self::write_framed(&mut io, &hello))
            .await
            .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
            .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("stream write: {e}")))?;

        let resp = tokio::time::timeout(Self::HS_TIMEOUT, Self::read_framed(&mut io))
            .await
            .map_err(|_| TsubasaEngineError::HandshakeTimeout)?
            .map_err(|e| TsubasaEngineError::HandshakeFailed(format!("stream read: {e}")))?;

        let session = initiator
            .finish(&resp)
            .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;

        let (mut rd, mut wr) = tokio::io::split(io);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let closed = Arc::new(AtomicBool::new(false));
        let pulse = Arc::new(Mutex::new(PulseState {
            last_rx: Instant::now(),
            peer_armed: false,
        }));
        let stop_notify = Arc::new(tokio::sync::Notify::new());

        let closed_w = Arc::clone(&closed);
        let stop_w = Arc::clone(&stop_notify);
        let on_disc_w = Arc::clone(&on_disconnect);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        let Some(m) = msg else { break; };
                        if closed_w.load(Ordering::Acquire) { break; }
                        if let Err(e) = Self::write_framed(&mut wr, &m).await {
                            if !closed_w.swap(true, Ordering::AcqRel) {
                                stop_w.notify_waiters();
                                on_disc_w(format!("stream write: {e}"));
                            }
                            break;
                        }
                    }
                    _ = stop_w.notified() => break,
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
                    res = Self::read_framed(&mut rd) => {
                        match res {
                            Ok(m) => {
                                if closed_r.load(Ordering::Acquire) { break; }
                                on_message(m);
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
                    _ = stop_r.notified() => break,
                }
            }
        });

        Ok((
            session,
            Arc::new(Self {
                tx,
                closed,
                pulse,
                stop_notify,
            }),
        ))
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
        let mut hdr = [0u8; 2];
        r.read_exact(&mut hdr).await?;
        let n = u16::from_be_bytes(hdr) as usize;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "zero-length frame",
            ));
        }
        let mut buf = vec![0u8; n];
        r.read_exact(&mut buf).await?;
        Ok(buf)
    }

    pub fn start_pulse(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        make_ka: Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync>,
    ) {
        let me = Arc::clone(self);
        rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Self::STREAM_BEAT) => {},
                    _ = me.stop_notify.notified() => return,
                }
                if me.closed.load(Ordering::Acquire) {
                    return;
                }
                let silent_dead = {
                    let st = me.pulse.lock();
                    st.peer_armed && st.last_rx.elapsed() > Self::STREAM_DEAD
                };
                if silent_dead {
                    if !me.closed.swap(true, Ordering::AcqRel) {
                        me.stop_notify.notify_waiters();
                        on_disconnect("stream silent > 20s".to_string());
                    }
                    return;
                }
                let ka = make_ka();
                if !ka.is_empty() {
                    me.send(ka);
                }
            }
        });
    }

    pub fn note_authenticated(&self, saw_keepalive: bool) {
        let mut st = self.pulse.lock();
        st.last_rx = Instant::now();
        if saw_keepalive {
            st.peer_armed = true;
        }
    }

    pub fn send(&self, msg: Vec<u8>) {
        if self.closed.load(Ordering::Acquire) || msg.len() > 0xFFFF {
            return;
        }
        let _ = self.tx.send(msg);
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.stop_notify.notify_waiters();
        }
    }
}
