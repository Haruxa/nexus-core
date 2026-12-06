//! Strategy Studio (`F13-01`): validated static inspection, diffing, and safe export of
//! Zapret2/Flowseal strategies without executing arbitrary Lua code.

use nexus_types::NexusError;
use serde::{Deserialize, Serialize};

use crate::ir::ImportedFlowsealProfile;

/// Maximum Lua script size accepted by Strategy Studio static validator (128 KiB).
pub const MAX_LUA_STUDIO_BYTES: usize = 128 * 1024;

/// Dangerous Lua APIs rejected in user-authored Strategy Studio scripts (fail-closed).
const FORBIDDEN_LUA_TOKENS: &[&str] = &[
    "os.execute",
    "io.popen",
    "loadfile",
    "dofile",
    "package.loadlib",
    "ffi.",
    "debug.setmetatable",
    "debug.setfenv",
];

/// Deterministic diff between two imported Flowseal/Zapret2 strategy profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyDiff {
    pub from_name: String,
    pub to_name: String,
    pub added_args: Vec<String>,
    pub removed_args: Vec<String>,
    pub added_files: Vec<String>,
    pub removed_files: Vec<String>,
}

/// Computes a deterministic argument and referenced-file diff between two profiles.
#[must_use]
pub fn diff_strategies(
    base: &ImportedFlowsealProfile,
    target: &ImportedFlowsealProfile,
) -> StrategyDiff {
    let added_args = target
        .args
        .iter()
        .filter(|a| !base.args.contains(a))
        .cloned()
        .collect();
    let removed_args = base
        .args
        .iter()
        .filter(|a| !target.args.contains(a))
        .cloned()
        .collect();

    let base_files: Vec<&str> = base
        .referenced_files
        .iter()
        .map(|f| f.relative_path.as_str())
        .collect();
    let target_files: Vec<&str> = target
        .referenced_files
        .iter()
        .map(|f| f.relative_path.as_str())
        .collect();

    let added_files = target_files
        .iter()
        .filter(|f| !base_files.contains(f))
        .map(|s| (*s).to_string())
        .collect();
    let removed_files = base_files
        .iter()
        .filter(|f| !target_files.contains(f))
        .map(|s| (*s).to_string())
        .collect();

    StrategyDiff {
        from_name: base.name.clone(),
        to_name: target.name.clone(),
        added_args,
        removed_args,
        added_files,
        removed_files,
    }
}

/// Statically validates a user-edited Lua script without executing it.
pub fn validate_lua_source_static(source: &str) -> Result<(), NexusError> {
    if source.len() > MAX_LUA_STUDIO_BYTES {
        return Err(NexusError::validation(format!(
            "Lua script exceeds maximum allowed size of {MAX_LUA_STUDIO_BYTES} bytes"
        )));
    }
    if source.contains('\0') {
        return Err(NexusError::validation(
            "Lua script contains disallowed NUL byte",
        ));
    }

    for token in FORBIDDEN_LUA_TOKENS {
        if source.contains(token) {
            return Err(NexusError::validation(format!(
                "Lua script uses disallowed privileged primitive '{token}'"
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{FlowsealImportOptions, YoutubeWsMode, import_bat_str};

    use super::*;

    #[test]
    fn computes_deterministic_diff_and_rejects_dangerous_lua_primitives() {
        let bat = include_str!("../../../tests/fixtures/flowseal-2.0.0/general.bat");
        let base = match import_bat_str(
            "general.bat",
            bat,
            &FlowsealImportOptions {
                youtube_ws: YoutubeWsMode::Disabled,
                ..FlowsealImportOptions::default()
            },
        ) {
            Ok(p) => p,
            Err(e) => panic!("base import failed: {e}"),
        };
        let target = match import_bat_str(
            "general.bat",
            bat,
            &FlowsealImportOptions {
                youtube_ws: YoutubeWsMode::WsDisorder,
                ..FlowsealImportOptions::default()
            },
        ) {
            Ok(p) => p,
            Err(e) => panic!("target import failed: {e}"),
        };

        let diff = diff_strategies(&base, &target);
        assert!(
            diff.added_files
                .contains(&"lua/wssize-compensate.lua".to_string())
        );
        assert!(diff.removed_files.is_empty());

        assert!(validate_lua_source_static("function desync(ctx) return VERDICT_PASS end").is_ok());
        assert!(validate_lua_source_static("os.execute('calc.exe')").is_err());
        assert!(validate_lua_source_static("io.popen('whoami')").is_err());
    }
}
