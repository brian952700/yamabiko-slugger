// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Browser mimicry (`-look quic` & `-look tls`) matching Go `internal/mimic/`.
//!
//! - Chrome 158 QUIC Initial + 1-RTT X25519+ML-KEM-768 hybrid handshake
//! - RFC 9001 QUIC v1 Initial packet protection
//! - Asymmetric `MimicDataShaper` (9B C->S, 1B S->C)
//! - Chrome 158 TLS 1.3 TCP mimicry (`MimicTlsStream`, AES-256-CTR record framing)

pub mod chrome_templates;
pub mod data_shaper;
pub mod handshake;
pub mod quic_initial;

pub use chrome_templates::{
    build_server_hello, check_server_hello, choose_group, choose_suite, chrome_quic_template,
    chrome_tls_template, chrome_transport_params, ech_body, is_ech_payload_len, is_grease,
    parse_client_hello, parse_ech_body, parse_server_hello, tls_finished_len, ClientHello,
    Extension, Fill, KeyShare, ServerHello, ServerHelloFill, Template, ECH_NONCE_LEN,
    ECH_PAYLOAD_LENS, EXT_ALPN, EXT_ENCRYPTED_CLIENT_HELLO, EXT_KEY_SHARE,
    EXT_QUIC_TRANSPORT_PARAMS, EXT_SERVER_NAME, EXT_SIGNATURE_ALGORITHMS, EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS, GROUP_X25519, GROUP_X25519_MLKEM768, HYBRID_CLIENT_SHARE_LEN,
    HYBRID_SERVER_SHARE_LEN, SUITE_AES128_GCM_SHA256, SUITE_AES256_GCM_SHA384,
    SUITE_CHACHA20_POLY1305_SHA256,
};
pub use data_shaper::{
    conn_id, is_early, MimicDataShaper, CONN_ID_LEN, DATA_OVERHEAD_CLIENT, DATA_OVERHEAD_SERVER,
    EARLY_HEADER, EARLY_OVERHEAD,
};
pub use handshake::{
    MimicClientHandshake, MimicServer, MimicShape, MimicTlsStream, DEFAULT_SHAPE, HELLO_TAIL,
};
pub use quic_initial::{
    append_crypto_frame, append_varint, assemble_client_initial, build_initial_header,
    chaff_payload, chaff_share, decode_packet_number, derive_initial_secrets,
    initial_header_overhead, initial_packet, open_initial, parse_frames, parse_initial_header,
    read_client_initial, read_varint, varint_len, CryptoStream, FlightParams, InitialHeader,
    InitialKeys, InitialSecrets, QuicFrame, FRAME_ACK, FRAME_ACK_ECN, FRAME_CONNECTION_CLOSE,
    FRAME_CRYPTO, FRAME_PADDING, FRAME_PING,
};

use crate::crypto::TsubasaCryptoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MimicError {
    #[error("mimic: packet too short")]
    ShortPacket,
    #[error("mimic: not a QUIC version 1 Initial packet")]
    NotInitial,
    #[error("mimic: not a version 1 long-header packet of the expected type")]
    NotLong,
    #[error("mimic: packet protection does not verify")]
    Protection,
    #[error("mimic: malformed or unexpected QUIC frame")]
    BadFrame,
    #[error("mimic: malformed ClientHello or ServerHello")]
    BadHello,
    #[error("mimic: HelloRetryRequest not supported")]
    HelloRetryRequest,
    #[error("mimic: not a hybrid handshake of this build")]
    NotOurs,
    #[error("mimic: ClientHello incomplete")]
    Incomplete,
    #[error("mimic: not a short-header data packet of this build")]
    NotData,
    #[error("mimic: invalid template: {0}")]
    InvalidTemplate(String),
    #[error("mimic: {0}")]
    InvalidArg(String),
    #[error("mimic: {0}")]
    Crypto(#[from] TsubasaCryptoError),
    #[error("mimic: io error: {0}")]
    Io(String),
}

/// Polymorphic wire-packet shaper shared by legacy `Obfuscator` (17B),
/// `-look quic` `MimicDataShaper` (9B C->S / 1B S->C), and Fake-TCP `RecordShaper` (5B).
pub trait WireShaper: Send + Sync {
    fn overhead(&self) -> usize;
    fn wrap(&self, pkt: &[u8]) -> Vec<u8>;
    fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>, MimicError>;
    fn peek_sid(&self, pkt: &[u8]) -> Option<u32>;
}
