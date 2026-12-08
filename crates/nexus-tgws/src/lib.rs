//! Native loopback Telegram MTProto-over-WebSocket bridge proxy (`nexus-tgws`).
//!
//! Protocol design references pinned `Flowseal/tg-ws-proxy` (`v1.12.0`, `MIT`, commit `3fc8b9ee`),
//! implemented cleanly in pure safe Rust (`unsafe_code = "forbid"`, `GPL-3.0-only`).

pub mod cfproxy;
pub mod mtproto;
pub mod service;
pub mod ws;

pub use mtproto::{ClientHandshake, MsgSplitter, MtProtoTransport};
pub use service::{
    DEFAULT_TGWS_PORT, TgWsConfig, TgWsLogSink, TgWsService, TgWsStartOptions, TgWsStatus,
};
