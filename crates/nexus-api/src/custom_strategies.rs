//! Safe local storage for user-generated Zapret2 strategies (`%LOCALAPPDATA%\NexusCore\custom-strategies`).
//!
//! Security invariants:
//! - Stores only validated `GeneratedStrategy` JSON documents (never `.bat` or executable scripts).
//! - Enforces safe ASCII slug filenames with zero path traversal.

use std::path::{Path, PathBuf};

use nexus_types::NexusError;
use nexus_zapret::{GeneratedStrategy, slugify_name};

/// Default directory for saved custom strategies.
#[must_use]
pub fn default_custom_strategies_dir() -> PathBuf {
    if cfg!(test) {
        return std::env::temp_dir()
            .join("NexusCore-test")
            .join(format!("custom-strategies-{}", std::process::id()));
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data)
            .join("NexusCore")
            .join("custom-strategies");
    }
    std::env::temp_dir()
        .join("NexusCore")
        .join("custom-strategies")
}

/// Lists all saved custom strategies from `dir` sorted by name.
pub fn list_custom_strategies(dir: &Path) -> Result<Vec<GeneratedStrategy>, NexusError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(dir).map_err(|err| {
        NexusError::Internal(format!(
            "cannot read custom strategies dir '{}': {err}",
            dir.display()
        ))
    })?;

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(parsed) = serde_json::from_str::<GeneratedStrategy>(&raw)
        {
            out.push(parsed);
        }
    }
    out.sort_by(|a, b| a.profile.name.cmp(&b.profile.name));
    Ok(out)
}

/// Saves a generated strategy to `dir/<slug>.json`.
pub fn save_custom_strategy(
    dir: &Path,
    strategy: &GeneratedStrategy,
) -> Result<String, NexusError> {
    std::fs::create_dir_all(dir).map_err(|err| {
        NexusError::Internal(format!(
            "cannot create custom strategies dir '{}': {err}",
            dir.display()
        ))
    })?;
    let slug = slugify_name(&strategy.profile.name);
    let path = dir.join(format!("{slug}.json"));
    let json = serde_json::to_string_pretty(strategy).map_err(|err| {
        NexusError::Internal(format!("failed to serialize custom strategy: {err}"))
    })?;
    std::fs::write(&path, json).map_err(|err| {
        NexusError::Internal(format!(
            "failed to write custom strategy '{}': {err}",
            path.display()
        ))
    })?;
    Ok(slug)
}

/// Loads a saved custom strategy by exact display name or slug.
pub fn find_custom_strategy(
    dir: &Path,
    name_or_slug: &str,
) -> Result<Option<GeneratedStrategy>, NexusError> {
    let target = name_or_slug.trim();
    let target_slug = slugify_name(target);
    let all = list_custom_strategies(dir)?;
    Ok(all.into_iter().find(|s| {
        s.profile.name.eq_ignore_ascii_case(target) || slugify_name(&s.profile.name) == target_slug
    }))
}

/// Deletes a saved custom strategy by display name or slug.
pub fn delete_custom_strategy(dir: &Path, name_or_slug: &str) -> Result<bool, NexusError> {
    let Some(found) = find_custom_strategy(dir, name_or_slug)? else {
        return Ok(false);
    };
    let slug = slugify_name(&found.profile.name);
    let path = dir.join(format!("{slug}.json"));
    if path.exists() {
        std::fs::remove_file(&path).map_err(|err| {
            NexusError::Internal(format!(
                "failed to remove custom strategy '{}': {err}",
                path.display()
            ))
        })?;
        return Ok(true);
    }
    Ok(false)
}
