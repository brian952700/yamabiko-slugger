// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod crypto;
pub mod faketcp;
pub mod fec;
pub mod link;
pub mod mimic;
pub mod node;
pub mod obfs;
pub mod routing;
pub mod stream;
pub mod transport;
pub mod wire;

pub use crypto::{
    derive_psk, derive_psk_hex, packet_path, sha256_hex, DecapsulationKey768, EncapsulationKey768,
    HybridInit, HybridInitiator, HybridReply, MlkemError, PathJoin, ReplayVerdict, ReplayWindow,
    TsubasaCryptoError, TsubasaInitiator, TsubasaPacketHeader, TsubasaResponder, TsubasaSession,
    CAPABILITIES, CAP_310, CAP_312, CAP_BACK, CAP_CARRY, CAP_DATAGRAM, CAP_HOPS, CAP_PQ,
    CAP_STREAM, CIPHERTEXT_SIZE_768, ENCAPSULATION_KEY_SIZE_768, HEADER_SIZE, HYBRID_INIT_MIN,
    HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE, HYBRID_REPLY_MIN, MIN_PROTOCOL_VERSION,
    PROTOCOL_VERSION, PSK_SIZE, SHORT_HEADER_SIZE, SHORT_OVERHEAD,
};
pub use faketcp::{
    AutoAct, AutoIn, AutoPhase, AutoTick, AutoWire, FakeTcpEndpoint, FakeTcpError, FakeTcpSegment,
    LinuxLook, RecordShaper, SegClient, SynGate,
};
pub use fec::{
    fec_rebuild, gf_add_mul_scalar, gf_coeffs_for, gf_gen_coeffs, gf_gen_coeffs_mixed,
    gf_kernel_name, gf_scale_scalar, BlockRepair, FECBlock, FECDecoder, FECEncoder, FECMath,
    FECShortfall, RecoveredSymbol, RepairMeta,
};
pub use link::{
    pq_wait, HARQConfig, LinkEvent, PathStat, ReorderBuffer, SizeWindowCalibrator, TsubasaLink,
    PQ_TIMEOUT, REPORT_EVERY,
};
pub use mimic::{
    MimicClientHandshake, MimicDataShaper, MimicError, MimicServer, MimicShape, MimicTlsStream,
    WireShaper, DATA_OVERHEAD_CLIENT, DATA_OVERHEAD_SERVER, DEFAULT_SHAPE,
};
pub use node::{
    parse_also_endpoints, AppConfig, AppearancePreference, NodeConfig, RoutingPolicy, Scorecard,
    ScorecardEvaluator, ShinkansenLine,
};
pub use obfs::{ObfsError, ObfsMode, Obfuscator, ShortObfuscator};
pub use routing::{no_http3, IPv4CIDR, LinkOnlyFilter, PacketDNSInterceptor, Refuser6, SplitRules};
pub use stream::{
    LocalTCPBridge, MaxPacketFn, NonBlockingReadResult, PathEstimator, PathProviderFn, PathView,
    ReportingFn, SendBatchFn, SendPacketFn, StreamConfig, StreamConn, StreamError, StreamResume,
    StreamStats, TsubasaStream,
};
pub use transport::{
    decode_hex, encode_hex, parse_duration_seconds, parse_port_range, LogsSnapshot, RingLogger,
    ServerEndpoint, TelemetrySnapshot, TsubasaEngine, TsubasaEngineError, TunnelConfig,
    TunnelStatsSnapshot,
};
pub use wire::{
    AckPayload, DropWindow, FrameCodec, FrameError, FrameType, HopStatus, KemKind, NackEntry,
    ParsedFrame, ProbeSpec, SizingChunk, SizingError, SizingParams, SizingPolicy, FLAG_FIELDS,
    FLAG_WANT, KEM_CIPHER_REPAIR, KEM_CIPHER_SOURCE, KEM_HAVE, KEM_KEY_REPAIR, KEM_KEY_SOURCE,
};
