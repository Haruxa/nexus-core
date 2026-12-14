//! 100% safe-Rust (`#![forbid(unsafe_code)]`) native DPI-bypass packet engine for Nexus. Core.
//!
//! Architecture:
//! - `packet`: IPv4/IPv6 + TCP/UDP parsing, rebuilding, and RFC 1071/2460 checksum codec.
//! - `inspect`: TLS ClientHello SNI, HTTP Host, and QUIC Initial inspectors.
//! - `desync`: Multisplit, Multidisorder, FakeTls, FakeSeqMultisplit, HostFakeSplit, FakeQuic.
//! - `conntrack`: Bounded 5-tuple flow tracker with idle eviction.
//! - `pipeline`: Atomic hot-reloadable rule + per-app (`PROCESS-NAME`) + desync pipeline.
//! - `adapter`: `BackendAdapter` implementation (`BackendId::NexusEngine`, `ReloadScope::Atomic`).

pub mod adapter;
pub mod conntrack;
pub mod desync;
pub mod inspect;
pub mod packet;
pub mod pipeline;
pub mod quic;

pub use adapter::{
    CaptureSession, CapturedPacket, DEFAULT_CAPTURE_FILTER, NexusEngineAdapter, PacketAddress,
    PacketTransport,
};
pub use conntrack::{
    Conntrack, FLOW_IDLE_TTL, FlowKey, FlowState, MAX_TRACKED_FLOWS, TrackedFlowSnapshot,
};
pub use desync::{
    DesyncOutput, DesyncStrategy, FoolingMode, NativeQuicMethod, NativeTlsMethod,
    NativeVoiceMethod, apply_desync, apply_desync_with_ttl,
};
pub use inspect::{
    HttpHostInfo, L7Inspect, QuicInitialInfo, TlsHelloInfo, build_dtls_client_hello_payload,
    build_padded_tls_client_hello, build_quic_initial_payload, build_tls_client_hello,
    inspect_tcp_payload, inspect_udp_payload,
};
pub use packet::{
    IPPROTO_TCP, IPPROTO_UDP, ParsedPacket, TransportProto, build_ipv4_tcp_packet,
    build_ipv4_udp_packet, build_ipv6_tcp_packet, internet_checksum, parse_packet,
    rebuild_tcp_segment, rebuild_udp_datagram, recompute_checksums, tcp_flags, verify_checksums,
};
pub use pipeline::{
    ActiveConnectionSnapshot, EnginePolicy, EngineStats, EngineStatsSnapshot, NoopProcessResolver,
    PacketPipeline, PacketVerdict, ProcessResolver,
};
pub use quic::{
    QuicInitialKeys, build_valid_quic_initial, cached_quic_4pda_1250, cached_quic_5ka_1250,
    cached_quic_for_sni, cached_quic_google_1200, cached_quic_google_1280, cached_quic_grease_1200,
    cached_quic_rutube_1357, cached_quic_steam_1200, cached_quic_vkplay_1250,
    decrypt_quic_v1_initial, derive_client_initial_keys,
};
