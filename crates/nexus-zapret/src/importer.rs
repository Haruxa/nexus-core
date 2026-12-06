use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use nexus_types::NexusError;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::ir::{
    FlowsealImportOptions, ImportedFlowsealProfile, ReferencedFile, ReferencedFileKind,
    YoutubeWsMode,
};

/// Maximum accepted `.bat` file size (256 KiB) to prevent memory exhaustion.
pub const MAX_BAT_BYTES: usize = 256 * 1024;

/// Maximum number of CLI arguments extracted from a single strategy file.
pub const MAX_EXTRACTED_ARGS: usize = 512;

const ALLOWED_SERVICE_SUBCOMMANDS: &[&str] = &[
    "status_zapret",
    "check_updates",
    "load_game_filter",
    "load_youtube_ws",
    "load_user_lists",
];

/// Read-only import of a Flowseal `2.0.0` `.bat` profile from a directory on disk.
///
/// Never modifies the directory and never executes any script.
pub fn import_profile_from_dir(
    root_dir: &Path,
    bat_relative_path: &str,
    options: &FlowsealImportOptions,
) -> Result<ImportedFlowsealProfile, NexusError> {
    let canonical_root = std::fs::canonicalize(root_dir).map_err(|err| {
        NexusError::validation(format!(
            "cannot canonicalize Flowseal root directory '{}': {err}",
            root_dir.display()
        ))
    })?;

    let confined_bat = confine_relative_path(bat_relative_path, "")?;
    let bat_path = canonical_root.join(&confined_bat);
    let canonical_bat = std::fs::canonicalize(&bat_path).map_err(|err| {
        NexusError::validation(format!("cannot open strategy file '{confined_bat}': {err}"))
    })?;
    if !canonical_bat.starts_with(&canonical_root) {
        return Err(NexusError::validation(format!(
            "strategy file '{confined_bat}' escapes approved root via symlink or reparse point"
        )));
    }

    let bytes = std::fs::read(&canonical_bat).map_err(|err| {
        NexusError::validation(format!(
            "failed to read strategy file '{confined_bat}': {err}"
        ))
    })?;
    if bytes.len() > MAX_BAT_BYTES {
        return Err(NexusError::validation(format!(
            "strategy file '{confined_bat}' exceeds maximum size of {MAX_BAT_BYTES} bytes"
        )));
    }
    let content = String::from_utf8(bytes).map_err(|err| {
        NexusError::validation(format!(
            "strategy file '{confined_bat}' is not valid UTF-8: {err}"
        ))
    })?;

    let mut profile = import_bat_str(&confined_bat, &content, options)?;

    for rf in &mut profile.referenced_files {
        let full = canonical_root.join(&rf.relative_path);
        match std::fs::canonicalize(&full) {
            Ok(canon) => {
                if !canon.starts_with(&canonical_root) {
                    return Err(NexusError::validation(format!(
                        "referenced file '{}' escapes approved root via symlink or reparse point",
                        rf.relative_path
                    )));
                }
                rf.exists_on_disk = Some(true);
            }
            Err(_) => {
                rf.exists_on_disk = Some(false);
                if rf.optional_user_list {
                    profile.warnings.push(format!(
                        "optional user list '{}' is absent; staging will provide an empty placeholder without modifying source folder",
                        rf.relative_path
                    ));
                } else {
                    profile.warnings.push(format!(
                        "referenced file '{}' is missing on disk; activation will fail until present and verified",
                        rf.relative_path
                    ));
                }
            }
        }
    }

    Ok(profile)
}

/// Pure static parser for a Flowseal `2.0.0` `general*.bat` file content.
///
/// Rejects arbitrary shell constructs, unknown variables, non-`winws2.exe` targets, and path traversal.
pub fn import_bat_str(
    source_relative_path: &str,
    raw_content: &str,
    options: &FlowsealImportOptions,
) -> Result<ImportedFlowsealProfile, NexusError> {
    if raw_content.len() > MAX_BAT_BYTES {
        return Err(NexusError::validation(format!(
            "strategy file exceeds maximum size of {MAX_BAT_BYTES} bytes"
        )));
    }

    let confined_source = confine_relative_path(source_relative_path, "")?;
    let source_sha256 = sha256_hex(raw_content.as_bytes());
    let content = raw_content.strip_prefix('\u{feff}').unwrap_or(raw_content);

    let profile_name = Path::new(&confined_source)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| NexusError::validation("invalid strategy filename"))?
        .to_string();

    let mut dir_vars: HashMap<String, String> = HashMap::new();
    let mut working_dir = String::new();
    let mut start_line_no: Option<usize> = None;
    let mut start_cmd = String::new();
    let mut collecting_start = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if collecting_start {
            if trimmed.is_empty() {
                continue;
            }
            if let Some(without_caret) = trimmed.strip_suffix('^') {
                start_cmd.push(' ');
                start_cmd.push_str(without_caret.trim_end());
            } else {
                start_cmd.push(' ');
                start_cmd.push_str(trimmed);
                collecting_start = false;
            }
            continue;
        }

        if trimmed.is_empty()
            || trimmed.starts_with("::")
            || trimmed.to_ascii_lowercase().starts_with("rem ")
            || trimmed.eq_ignore_ascii_case("rem")
        {
            continue;
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower == "@echo off" || lower == "chcp 65001 > nul" || lower == "echo:" {
            continue;
        }

        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "call ") {
            validate_service_call(rest.trim(), line_no)?;
            continue;
        }

        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "set ") {
            parse_set_directive(rest.trim(), line_no, &mut dir_vars)?;
            continue;
        }

        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "cd /d ") {
            working_dir = parse_cd_directive(rest.trim(), line_no, &dir_vars)?;
            continue;
        }

        if strip_prefix_ignore_ascii_case(trimmed, "start ").is_some() {
            if start_line_no.is_some() {
                return Err(line_err(
                    line_no,
                    "multiple 'start' commands in a single strategy file are unsupported",
                ));
            }
            start_line_no = Some(line_no);
            if let Some(without_caret) = trimmed.strip_suffix('^') {
                start_cmd.push_str(without_caret.trim_end());
                collecting_start = true;
            } else {
                start_cmd.push_str(trimmed);
            }
            continue;
        }

        return Err(line_err(
            line_no,
            &format!("unsupported or disallowed batch construct: '{trimmed}'"),
        ));
    }

    if collecting_start {
        return Err(NexusError::validation(
            "unterminated caret '^' line continuation in 'start' command",
        ));
    }
    let start_line = start_line_no
        .ok_or_else(|| NexusError::validation("no 'start' winws2.exe launch command found"))?;

    // Reject shell metacharacters and delayed expansion before tokenizing.
    reject_shell_metacharacters(&start_cmd, start_line)?;

    // Expand strictly allowlisted Flowseal 2.0.0 variables.
    let expanded =
        expand_allowlisted_vars(&start_cmd, &profile_name, &dir_vars, options, start_line)?;

    // Tokenize command line respecting double quotes.
    let tokens = tokenize_cmd_line(&expanded, start_line)?;
    let (executable, raw_args) = extract_start_target_and_args(&tokens, &working_dir, start_line)?;

    if raw_args.len() > MAX_EXTRACTED_ARGS {
        return Err(NexusError::validation(format!(
            "extracted argument count exceeds maximum of {MAX_EXTRACTED_ARGS}"
        )));
    }

    let mut normalized_args = Vec::with_capacity(raw_args.len());
    let mut referenced_files = Vec::new();

    for arg in raw_args {
        let (norm_arg, maybe_ref) = normalize_arg_and_extract_ref(&arg, &working_dir, start_line)?;
        normalized_args.push(norm_arg);
        if let Some(rf) = maybe_ref {
            referenced_files.push(rf);
        }
    }

    Ok(ImportedFlowsealProfile {
        name: profile_name,
        source_relative_path: confined_source,
        source_sha256,
        executable,
        working_dir: if working_dir.is_empty() {
            "bin".to_string()
        } else {
            working_dir
        },
        args: normalized_args,
        referenced_files,
        warnings: vec![
            "imported profile is read-only IR; activation requires verified binary/Lua manifest"
                .to_string(),
        ],
    })
}

fn validate_service_call(rest: &str, line_no: usize) -> Result<(), NexusError> {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() == 2
        && parts[0].eq_ignore_ascii_case("service.bat")
        && ALLOWED_SERVICE_SUBCOMMANDS
            .iter()
            .any(|sub| parts[1].eq_ignore_ascii_case(sub))
    {
        return Ok(());
    }
    Err(line_err(
        line_no,
        &format!("disallowed 'call' target: '{rest}'"),
    ))
}

fn parse_set_directive(
    rest: &str,
    line_no: usize,
    dir_vars: &mut HashMap<String, String>,
) -> Result<(), NexusError> {
    reject_shell_metacharacters(rest, line_no)?;
    let inner = rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(rest);
    let Some((key, val)) = inner.split_once('=') else {
        return Err(line_err(line_no, "malformed 'set' directive"));
    };
    let key_upper = key.trim().to_ascii_uppercase();
    if !matches!(key_upper.as_str(), "BIN" | "LISTS" | "LUA") {
        return Err(line_err(
            line_no,
            &format!("unsupported variable assignment '{key_upper}'"),
        ));
    }

    let stripped = val
        .strip_prefix("%~dp0")
        .or_else(|| val.strip_prefix("%~DP0"))
        .ok_or_else(|| {
            line_err(
                line_no,
                &format!("variable '{key_upper}' must be anchored to '%~dp0'"),
            )
        })?;
    let confined = confine_relative_path(stripped, "")?;
    dir_vars.insert(key_upper, confined);
    Ok(())
}

fn parse_cd_directive(
    rest: &str,
    line_no: usize,
    dir_vars: &HashMap<String, String>,
) -> Result<String, NexusError> {
    reject_shell_metacharacters(rest, line_no)?;
    let unquoted = rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(rest);
    if unquoted.eq_ignore_ascii_case("%~dp0") {
        return Ok(String::new());
    }
    if unquoted.eq_ignore_ascii_case("%BIN%") {
        return Ok(dir_vars
            .get("BIN")
            .cloned()
            .unwrap_or_else(|| "bin".to_string()));
    }
    Err(line_err(
        line_no,
        &format!("unsupported 'cd /d' target: '{unquoted}'"),
    ))
}

fn reject_shell_metacharacters(input: &str, line_no: usize) -> Result<(), NexusError> {
    for ch in input.chars() {
        if matches!(ch, '&' | '|' | '<' | '>' | '`' | '!' | '\0') {
            return Err(line_err(
                line_no,
                &format!("disallowed shell metacharacter '{ch}'"),
            ));
        }
    }
    if input.contains("$(") {
        return Err(line_err(line_no, "disallowed subshell construct '$('"));
    }
    Ok(())
}

fn expand_allowlisted_vars(
    cmd: &str,
    profile_name: &str,
    dir_vars: &HashMap<String, String>,
    options: &FlowsealImportOptions,
    line_no: usize,
) -> Result<String, NexusError> {
    let bin_prefix = format!("{}/", dir_vars.get("BIN").map_or("bin", String::as_str));
    let lists_prefix = format!("{}/", dir_vars.get("LISTS").map_or("lists", String::as_str));
    let lua_prefix = format!("{}/", dir_vars.get("LUA").map_or("lua", String::as_str));

    let (yt_opts, yt_profile) = youtube_ws_expansion(options.youtube_ws);

    let mut out = cmd.to_string();
    let replacements: [(&str, String); 9] = [
        ("%~n0", profile_name.to_string()),
        ("%~dp0", String::new()),
        ("%BIN%", bin_prefix),
        ("%LISTS%", lists_prefix),
        ("%LUA%", lua_prefix),
        ("%GameFilterTCP%", options.game_filter_tcp.as_zapret_arg()),
        ("%GameFilterUDP%", options.game_filter_udp.as_zapret_arg()),
        ("%YoutubeWSOptions%", yt_opts),
        ("%YoutubeWSProfile%", yt_profile),
    ];

    for (needle, value) in &replacements {
        out = replace_case_insensitive(&out, needle, value);
    }

    if out.contains('%') {
        return Err(line_err(
            line_no,
            "unknown or unexpanded '%' variable in command line",
        ));
    }

    Ok(out)
}

fn youtube_ws_expansion(mode: YoutubeWsMode) -> (String, String) {
    let (actions, extra) = match mode {
        YoutubeWsMode::Disabled => return (String::new(), String::new()),
        YoutubeWsMode::WsFake => (
            "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
            " --blob=gz:0x00000000",
        ),
        YoutubeWsMode::WsDisorder => ("--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero", ""),
        YoutubeWsMode::WsDisorder2 => (
            "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
            "",
        ),
    };

    let opts = format!(
        r#"--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua"{extra}"#
    );
    let profile = format!(
        "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello {actions} --new"
    );
    (opts, profile)
}

fn tokenize_cmd_line(input: &str, line_no: usize) -> Result<Vec<String>, NexusError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;

    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }

    if in_quotes {
        return Err(line_err(line_no, "unclosed double quote in command line"));
    }
    if has_token {
        tokens.push(current);
    }

    Ok(tokens)
}

fn extract_start_target_and_args(
    tokens: &[String],
    working_dir: &str,
    line_no: usize,
) -> Result<(String, Vec<String>), NexusError> {
    if tokens
        .first()
        .is_none_or(|t| !t.eq_ignore_ascii_case("start"))
    {
        return Err(line_err(line_no, "expected 'start' command"));
    }

    let mut idx = 1;
    // Skip optional window title (e.g. "zapret: general") and /min or /b switches.
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok.eq_ignore_ascii_case("/min") || tok.eq_ignore_ascii_case("/b") {
            idx += 1;
            continue;
        }
        if tok.to_ascii_lowercase().starts_with("zapret:") {
            idx += 1;
            continue;
        }
        break;
    }

    let raw_exe = tokens
        .get(idx)
        .ok_or_else(|| line_err(line_no, "missing executable target after 'start'"))?;

    let confined_exe = confine_relative_path(raw_exe, "")?;
    if !confined_exe.eq_ignore_ascii_case("bin/winws2.exe") {
        return Err(line_err(
            line_no,
            &format!(
                "disallowed executable '{raw_exe}' (resolved '{confined_exe}'); only 'bin/winws2.exe' is permitted"
            ),
        ));
    }

    // Also validate working_dir itself stays confined.
    if !working_dir.is_empty() {
        let _ = confine_relative_path(working_dir, "")?;
    }

    Ok((confined_exe, tokens[idx + 1..].to_vec()))
}

fn normalize_arg_and_extract_ref(
    arg: &str,
    working_dir: &str,
    line_no: usize,
) -> Result<(String, Option<ReferencedFile>), NexusError> {
    let path_flags: [(&str, ReferencedFileKind, bool); 5] = [
        ("--lua-init=@", ReferencedFileKind::LuaInit, true),
        ("--hostlist=", ReferencedFileKind::Hostlist, false),
        (
            "--hostlist-exclude=",
            ReferencedFileKind::HostlistExclude,
            false,
        ),
        ("--ipset=", ReferencedFileKind::Ipset, false),
        ("--ipset-exclude=", ReferencedFileKind::IpsetExclude, false),
    ];

    for (prefix, kind, relative_to_cwd_if_dotdot) in path_flags {
        if let Some(raw_path) = arg.strip_prefix(prefix) {
            let base = if relative_to_cwd_if_dotdot
                && (raw_path.starts_with("..")
                    || raw_path.starts_with(".\\")
                    || raw_path.starts_with("./"))
            {
                working_dir
            } else {
                ""
            };
            let confined = confine_relative_path(raw_path, base)
                .map_err(|err| line_err(line_no, &format!("invalid path in '{prefix}': {err}")))?;
            let optional_user_list = confined.ends_with("-user.txt");
            let rf = ReferencedFile {
                kind,
                relative_path: confined.clone(),
                optional_user_list,
                exists_on_disk: None,
            };
            return Ok((format!("{prefix}{confined}"), Some(rf)));
        }
    }

    Ok((arg.to_string(), None))
}

/// Normalizes a Windows/POSIX relative path against `base_rel` and rejects any escape
/// outside the root, absolute path, drive prefix, or UNC/device path.
pub(crate) fn confine_relative_path(raw: &str, base_rel: &str) -> Result<String, NexusError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NexusError::validation("empty path"));
    }
    if trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return Err(NexusError::validation(format!(
            "absolute or UNC path is not permitted: '{trimmed}'"
        )));
    }
    if trimmed.as_bytes().get(1) == Some(&b':') {
        return Err(NexusError::validation(format!(
            "drive-qualified path is not permitted: '{trimmed}'"
        )));
    }

    let mut stack: Vec<String> = Vec::new();
    for seg in base_rel.replace('\\', "/").split('/') {
        if !seg.is_empty() && seg != "." {
            stack.push(seg.to_string());
        }
    }

    let normalized_input = trimmed.replace('\\', "/");
    let path = PathBuf::from(&normalized_input);
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(NexusError::validation(format!(
                        "path traversal outside approved root: '{trimmed}'"
                    )));
                }
            }
            Component::Normal(os_seg) => {
                let s = os_seg.to_str().ok_or_else(|| {
                    NexusError::validation(format!("non-UTF-8 path segment in '{trimmed}'"))
                })?;
                if !s.is_empty() {
                    stack.push(s.to_string());
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(NexusError::validation(format!(
                    "rooted path is not permitted: '{trimmed}'"
                )));
            }
        }
    }

    if stack.is_empty() {
        return Err(NexusError::validation(format!(
            "path resolves to empty root: '{trimmed}'"
        )));
    }

    Ok(stack.join("/"))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_haystack = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut result = String::with_capacity(haystack.len());
    let mut start = 0;
    while let Some(pos) = lower_haystack[start..].find(&lower_needle) {
        let abs = start + pos;
        result.push_str(&haystack[start..abs]);
        result.push_str(replacement);
        start = abs + needle.len();
    }
    result.push_str(&haystack[start..]);
    result
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn line_err(line: usize, message: &str) -> NexusError {
    NexusError::validation_with_details(format!("line {line}: {message}"), json!({ "line": line }))
}

#[cfg(test)]
mod tests {
    use nexus_types::ErrorCode;

    use crate::GameFilterPortRange;

    use super::*;

    const PINNED_GENERAL_BAT: &str =
        include_str!("../../../tests/fixtures/flowseal-2.0.0/general.bat");

    #[test]
    fn imports_pinned_flowseal_2_0_0_general_bat_with_youtube_ws() {
        let opts = FlowsealImportOptions {
            game_filter_tcp: match GameFilterPortRange::try_range(1024, 65535) {
                Ok(r) => r,
                Err(e) => panic!("valid range: {e}"),
            },
            game_filter_udp: GameFilterPortRange::Disabled,
            youtube_ws: YoutubeWsMode::WsDisorder,
        };

        let profile = match import_bat_str("general.bat", PINNED_GENERAL_BAT, &opts) {
            Ok(p) => p,
            Err(e) => panic!("pinned general.bat must import cleanly, got: {e}"),
        };

        assert_eq!(profile.name, "general");
        assert_eq!(profile.executable, "bin/winws2.exe");
        assert_eq!(profile.working_dir, "bin");
        assert_eq!(profile.source_sha256.len(), 64);

        // Verify GameFilterTCP & GameFilterUDP expansion.
        assert!(
            profile
                .args
                .iter()
                .any(|a| a == "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,1024-65535")
        );
        assert!(
            profile
                .args
                .iter()
                .any(|a| a == "--wf-udp-out=443,19294-19344,50000-50100,12")
        );

        // Verify relative `..\lua\wssize-compensate.lua` resolved safely inside `lua/`.
        assert!(
            profile
                .referenced_files
                .iter()
                .any(|f| f.kind == ReferencedFileKind::LuaInit
                    && f.relative_path == "lua/wssize-compensate.lua")
        );
        assert!(
            profile.referenced_files.iter().any(
                |f| f.kind == ReferencedFileKind::LuaInit && f.relative_path == "lua/blobs.lua"
            )
        );
        assert!(
            profile
                .referenced_files
                .iter()
                .any(|f| f.relative_path == "lists/list-general-user.txt" && f.optional_user_list)
        );
    }

    #[test]
    fn imports_pinned_general_bat_with_youtube_ws_disabled() {
        let opts = FlowsealImportOptions {
            youtube_ws: YoutubeWsMode::Disabled,
            ..FlowsealImportOptions::default()
        };
        let profile = match import_bat_str("general.bat", PINNED_GENERAL_BAT, &opts) {
            Ok(p) => p,
            Err(e) => panic!("must import cleanly: {e}"),
        };
        assert!(!profile.args.iter().any(|a| a.contains("GooglevideoWS")));
    }

    #[test]
    fn rejects_shell_injection_in_bat() {
        let malicious = r#"@echo off
set "BIN=%~dp0bin\"
start "zapret: evil" /min "%BIN%winws2.exe" --wf-tcp-out=443 & calc.exe
"#;
        let err = import_bat_str("evil.bat", malicious, &FlowsealImportOptions::default());
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn rejects_non_winws2_executable() {
        let malicious = r#"@echo off
set "BIN=%~dp0bin\"
start "zapret: evil" /min "%BIN%powershell.exe" -NoProfile
"#;
        let err = import_bat_str("evil.bat", malicious, &FlowsealImportOptions::default());
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn rejects_unknown_variable_and_delayed_expansion() {
        let unknown_var = r#"@echo off
set "BIN=%~dp0bin\"
start "zapret: x" /min "%BIN%winws2.exe" --filter-tcp=%UNKNOWN_VAR%
"#;
        assert!(import_bat_str("x.bat", unknown_var, &FlowsealImportOptions::default()).is_err());

        let delayed = r#"@echo off
set "BIN=%~dp0bin\"
start "zapret: x" /min "%BIN%winws2.exe" --filter-tcp=!DELAYED!
"#;
        assert!(import_bat_str("x.bat", delayed, &FlowsealImportOptions::default()).is_err());
    }

    #[test]
    fn rejects_path_traversal_and_unc_paths() {
        let traversal = r#"@echo off
set "BIN=%~dp0bin\"
cd /d %BIN%
start "zapret: x" /min "%BIN%winws2.exe" --lua-init=@"..\..\..\Windows\evil.lua"
"#;
        assert!(import_bat_str("x.bat", traversal, &FlowsealImportOptions::default()).is_err());

        let unc = r#"@echo off
set "BIN=%~dp0bin\"
start "zapret: x" /min "%BIN%winws2.exe" --hostlist="\\evil\share\list.txt"
"#;
        assert!(import_bat_str("x.bat", unc, &FlowsealImportOptions::default()).is_err());

        let drive = r#"@echo off
set "BIN=%~dp0bin\"
start "zapret: x" /min "%BIN%winws2.exe" --hostlist="C:\evil\list.txt"
"#;
        assert!(import_bat_str("x.bat", drive, &FlowsealImportOptions::default()).is_err());
    }

    #[test]
    fn rejects_arbitrary_batch_commands() {
        let malicious = r#"@echo off
for /f %%i in ('whoami') do echo %%i
set "BIN=%~dp0bin\"
start "zapret: x" /min "%BIN%winws2.exe" --wf-tcp-out=443
"#;
        assert!(import_bat_str("x.bat", malicious, &FlowsealImportOptions::default()).is_err());
    }

    #[test]
    fn rejects_oversized_bat() {
        let huge = " ".repeat(MAX_BAT_BYTES + 1);
        assert!(import_bat_str("huge.bat", &huge, &FlowsealImportOptions::default()).is_err());
    }
}
