//! Zapret2 / Flowseal 2.0.0 integration: read-only static importer and normalized IR.
//!
//! Security invariant: NEVER executes `.bat`, `.cmd`, `.ps1`, or untrusted Lua scripts.

pub mod adapter;
pub mod generator;
pub mod importer;
pub mod ir;
pub mod studio;

pub use adapter::{ZAPRET2_READINESS_MARKER, Zapret2Adapter, Zapret2AdapterConfig};
pub use generator::{
    GeneratedStrategy, GeneratorPreset, QuicDesyncMethod, StrategyGeneratorSpec, TlsDesyncMethod,
    generate_smart_pack, generate_strategy, slugify_name,
};
pub use importer::{MAX_BAT_BYTES, import_bat_str, import_profile_from_dir};
pub use ir::{
    FlowsealImportOptions, GameFilterPortRange, ImportedFlowsealProfile, ReferencedFile,
    ReferencedFileKind, YoutubeWsMode,
};
pub use studio::{MAX_LUA_STUDIO_BYTES, StrategyDiff, diff_strategies, validate_lua_source_static};
