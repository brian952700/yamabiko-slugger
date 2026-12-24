// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Portable Fake-TCP core matching Go `internal/faketcp/`, `relay/syntoken.go`,
//! `internal/mimic/tlsseg.go`, and `relay/autowire.go`.

pub mod autowire;
pub mod syntoken;
pub mod tlsseg;
pub mod wire;

pub use autowire::{
    AutoAct, AutoIn, AutoPhase, AutoTick, AutoWire, AUTO_BACK, AUTO_EVERY, AUTO_FIRST, AUTO_MOST,
    AUTO_PAST, AUTO_PROBE, AUTO_TICKS,
};
pub use syntoken::{syn_isn, syn_key, syn_token, SynGate, SYN_MINUTE, SYN_SKEW};
pub use tlsseg::{RecordShaper, SegClient, RECORD_OVERHEAD, TLS_SEGMENT};
pub use wire::{
    build_packet, internet_checksum, parse_packet, tcp_checksum, FakeTcpEndpoint, FakeTcpError,
    FakeTcpSegment, LinuxLook, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN, HDR_OVERHEAD,
    IPV4_HDR_LEN, MAX_PAYLOAD, TCP_HDR_LEN,
};
