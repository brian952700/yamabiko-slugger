// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod crypto;
pub mod fec;
pub mod link;
pub mod node;
pub mod obfs;
pub mod routing;
pub mod stream;
pub mod transport;
pub mod wire;

pub use crypto::{
    derive_psk, derive_psk_hex, sha256_hex, ReplayVerdict, ReplayWindow, TsubasaCryptoError,
    TsubasaInitiator, TsubasaPacketHeader, TsubasaResponder, TsubasaSession, CAP_CARRY,
    CAP_DATAGRAM, CAP_HOPS, CAP_PQ, CAP_STREAM, MIN_PROTOCOL_VERSION, PROTOCOL_VERSION, PSK_SIZE,
};
pub use fec::{
    fec_rebuild, gf_add_mul_scalar, gf_coeffs_for, gf_gen_coeffs, gf_gen_coeffs_mixed,
    gf_kernel_name, gf_scale_scalar, BlockRepair, FECBlock, FECDecoder, FECEncoder, FECMath,
    FECShortfall, RecoveredSymbol, RepairMeta,
};
pub use link::{
    HARQConfig, LinkEvent, PathStat, ReorderBuffer, SizeWindowCalibrator, TsubasaLink,
    REPORT_EVERY,
};
pub use node::{
    AppConfig, AppearancePreference, NodeConfig, RoutingPolicy, Scorecard, ScorecardEvaluator,
    ShinkansenLine,
};
pub use obfs::{ObfsError, ObfsMode, Obfuscator};
pub use routing::{IPv4CIDR, PacketDNSInterceptor, Refuser6, SplitRules};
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
    AckPayload, DropWindow, FrameCodec, FrameError, FrameType, HopStatus, NackEntry, ParsedFrame,
    ProbeSpec, SizingChunk, SizingError, SizingParams, SizingPolicy, FLAG_FIELDS, FLAG_WANT,
};
