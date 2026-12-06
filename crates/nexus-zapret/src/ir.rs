use nexus_types::NexusError;
use serde::{Deserialize, Serialize};

/// Validated port range for Flowseal `GameFilterTCP` / `GameFilterUDP` variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameFilterPortRange {
    /// Disabled sentinel used by Flowseal `2.0.0` (`"12"`).
    Disabled,
    /// Explicit validated port or inclusive range (`1..=65535`).
    Range { start: u16, end: u16 },
}

impl GameFilterPortRange {
    pub fn try_range(start: u16, end: u16) -> Result<Self, NexusError> {
        if start == 0 || end == 0 || start > end {
            return Err(NexusError::validation(format!(
                "invalid game filter port range {start}-{end}"
            )));
        }
        Ok(Self::Range { start, end })
    }

    #[must_use]
    pub fn as_zapret_arg(&self) -> String {
        match self {
            Self::Disabled => "12".to_string(),
            Self::Range { start, end } if start == end => start.to_string(),
            Self::Range { start, end } => format!("{start}-{end}"),
        }
    }
}

/// Flowseal `2.0.0` `Youtube WS` mode (from `service.bat` L892–903).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum YoutubeWsMode {
    Disabled,
    WsFake,
    #[default]
    WsDisorder,
    WsDisorder2,
}

/// Explicit, literal expansion options for importing a Flowseal `2.0.0` `.bat` profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowsealImportOptions {
    pub game_filter_tcp: GameFilterPortRange,
    pub game_filter_udp: GameFilterPortRange,
    pub youtube_ws: YoutubeWsMode,
}

impl Default for FlowsealImportOptions {
    fn default() -> Self {
        Self {
            game_filter_tcp: GameFilterPortRange::Disabled,
            game_filter_udp: GameFilterPortRange::Disabled,
            youtube_ws: YoutubeWsMode::WsDisorder,
        }
    }
}

/// Category of a file referenced by an imported Flowseal profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferencedFileKind {
    LuaInit,
    Hostlist,
    HostlistExclude,
    Ipset,
    IpsetExclude,
}

/// Normalized relative path of a file referenced by the imported profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferencedFile {
    pub kind: ReferencedFileKind,
    /// Normalized forward-slash path confined inside the imported root (e.g. `lua/blobs.lua`).
    pub relative_path: String,
    /// True for Flowseal optional user override files (`*-user.txt`).
    pub optional_user_list: bool,
    /// Populated when imported from a directory on disk.
    pub exists_on_disk: Option<bool>,
}

/// Normalized, read-only intermediate representation (IR) of a Flowseal `2.0.0` strategy.
///
/// Separate from activation: importing a profile does not trust or execute it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedFlowsealProfile {
    pub name: String,
    pub source_relative_path: String,
    pub source_sha256: String,
    /// Always confined relative path (`bin/winws2.exe`).
    pub executable: String,
    /// Working directory expected by Flowseal's `blobs.lua` (`bin`).
    pub working_dir: String,
    /// Fully tokenized, normalized `winws2.exe` CLI arguments.
    pub args: Vec<String>,
    /// All Lua scripts and list files referenced by `args`, confined inside root.
    pub referenced_files: Vec<ReferencedFile>,
    /// Non-fatal diagnostics (e.g. missing optional `*-user.txt`).
    pub warnings: Vec<String>,
}
