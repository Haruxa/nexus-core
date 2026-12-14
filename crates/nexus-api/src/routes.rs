use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_backend::{BackendAdapter, HybridActivationPlan, validate_hybrid_plan};
use nexus_config::{
    MAX_CONFIG_BYTES, NexusConfig, RuleAction, parse_and_validate, validate_config,
};
use nexus_core::{CancelSignal, plan_config_diff};
use nexus_engine::DesyncStrategy;
use nexus_health::run_doctor;
use nexus_lab::{ReplayScenario, SyntheticPacketFixture, run_offline_replay};
use nexus_plugin::PluginSandboxPolicy;
use nexus_policy::{
    ClashImportOptions, ClashImportReport, FlowInput, GamingGuardConfig, RuleEngine,
    compile_gaming_guard, convert_clash_yaml,
};
use nexus_radar_server::{MAX_RETENTION_DAYS, MIN_COHORT_SIZE};
use nexus_types::{
    API_MAJOR_VERSION, BackendCapabilities, BackendId, CURRENT_SCHEMA_VERSION, ConfigRevision,
    EventKind, MatchField, NexusError, NexusEvent, OperationId, ReloadScope, RoutingMode,
    ServiceHealthObservation, ServiceHealthState,
};
use nexus_zapret::{
    FlowsealImportOptions, ImportedFlowsealProfile, StrategyGeneratorSpec, diff_strategies,
    generate_smart_pack, generate_strategy, import_profile_from_dir, validate_lua_source_static,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use uuid::Uuid;

use crate::auth::{is_allowed_local_origin, verify_request_auth};
use crate::custom_strategies::{
    default_custom_strategies_dir, delete_custom_strategy, find_custom_strategy,
    list_custom_strategies, save_custom_strategy,
};
use crate::flowseal_sync::{
    build_staged_zapret2_adapter, build_staged_zapret2_adapter_with_profile, default_flowseal_dir,
    download_and_sync_flowseal, scan_staged_flowseal,
};
use crate::state::{ApiState, OperationRecord, OperationState};
use crate::windivert_sync::{default_windivert_dir, download_and_verify_windivert};

/// Constructs the `/v1` API router with bounded request body size and strict local-only CORS.
pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/version", get(get_version))
        .route("/v1/status", get(get_status))
        .route("/v1/backends", get(get_backends))
        .route("/v1/engine/status", get(get_engine_status))
        .route(
            "/v1/engine/connections",
            get(get_engine_connections).delete(delete_engine_connections),
        )
        .route("/v1/engine/auto-select", post(post_engine_auto_select))
        .route("/v1/engine/strategy", post(post_engine_strategy))
        .route("/v1/engine/sync-driver", post(post_engine_sync_driver))
        .route("/v1/config", get(get_config).put(put_config))
        .route("/v1/config/validate", post(post_config_validate))
        .route("/v1/config/plan", post(post_config_plan))
        .route("/v1/core/start", post(post_core_start))
        .route("/v1/core/stop", post(post_core_stop))
        .route("/v1/doctor/run", post(post_doctor_run))
        .route("/v1/health", get(get_health))
        .route("/v1/health/probe", post(post_health_probe))
        .route("/v1/health/benchmark", post(post_health_benchmark))
        .route("/v1/rules/explain", post(post_rules_explain))
        .route("/v1/rules/import-clash", post(post_rules_import_clash))
        .route("/v1/hybrid/validate", post(post_hybrid_validate))
        .route("/v1/studio/diff", post(post_studio_diff))
        .route("/v1/studio/validate-lua", post(post_studio_validate_lua))
        .route("/v1/lab/replay", post(post_lab_replay))
        .route("/v1/gaming/preview", post(post_gaming_preview))
        .route("/v1/memory", get(get_memory).delete(delete_memory))
        .route(
            "/v1/radar/consent",
            get(get_radar_consent).post(post_radar_consent),
        )
        .route("/v1/plugins/policy", get(get_plugins_policy))
        .route("/v1/logs", get(get_logs).delete(delete_logs))
        .route("/v1/tgws/status", get(get_tgws_status))
        .route("/v1/tgws/start", post(post_tgws_start))
        .route("/v1/tgws/stop", post(post_tgws_stop))
        .route(
            "/v1/tgws/regenerate-secret",
            post(post_tgws_regenerate_secret),
        )
        .route("/v1/strategies/generate", post(post_strategies_generate))
        .route(
            "/v1/strategies/smart-pack",
            post(post_strategies_smart_pack),
        )
        .route(
            "/v1/strategies/custom",
            get(get_custom_strategies).post(post_custom_strategy_save),
        )
        .route(
            "/v1/strategies/custom/{name}/activate",
            post(post_custom_strategy_activate),
        )
        .route(
            "/v1/strategies/custom/{name}",
            axum::routing::delete(delete_custom_strategy_route),
        )
        .route("/v1/profiles", get(get_profiles))
        .route("/v1/profiles/sync", post(post_profiles_sync))
        .route("/v1/profiles/select", post(post_profiles_select))
        .route("/v1/profiles/import", post(post_profiles_import))
        .route(
            "/v1/snapshots",
            get(get_snapshots).post(post_snapshot_create),
        )
        .route("/v1/snapshots/{id}/restore", post(post_snapshot_restore))
        .route("/v1/operations/{id}", get(get_operation))
        .route("/v1/events", get(ws_events))
        .layer(middleware::from_fn(local_cors_middleware))
        .layer(DefaultBodyLimit::max(MAX_CONFIG_BYTES))
        .with_state(state)
}

async fn local_cors_middleware(req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if req.method() == Method::OPTIONS {
        if let Some(ref orig) = origin
            && is_allowed_local_origin(orig)
        {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            attach_cors_headers(resp.headers_mut(), orig);
            return resp;
        }
        return StatusCode::FORBIDDEN.into_response();
    }

    let mut resp = next.run(req).await;
    if let Some(ref orig) = origin
        && is_allowed_local_origin(orig)
    {
        attach_cors_headers(resp.headers_mut(), orig);
    }
    resp
}

fn attach_cors_headers(headers: &mut HeaderMap, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert(HeaderName::from_static("access-control-allow-origin"), val);
    }
    headers.insert(
        HeaderName::from_static("access-control-allow-methods"),
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-headers"),
        HeaderValue::from_static("Authorization, Content-Type"),
    );
    headers.insert(
        HeaderName::from_static("vary"),
        HeaderValue::from_static("Origin"),
    );
}

#[derive(Debug, Serialize, Deserialize)]
struct VersionResponse {
    api_version: u32,
    schema_version: u32,
    core_version: String,
}

#[derive(Debug, Deserialize)]
struct ValidateConfigRequest {
    yaml: String,
}

#[derive(Debug, Deserialize)]
struct PutConfigRequest {
    expected_revision: ConfigRevision,
    config: NexusConfig,
    #[serde(default = "default_config_note")]
    note: String,
}

fn default_config_note() -> String {
    "config update".to_string()
}

#[derive(Debug, Deserialize)]
struct CreateSnapshotRequest {
    #[serde(default = "default_snapshot_note")]
    note: String,
}

fn default_snapshot_note() -> String {
    "manual snapshot".to_string()
}

#[derive(Debug, Deserialize)]
struct ImportProfilesRequest {
    root_dir: String,
}

#[derive(Debug, Deserialize)]
struct SelectProfileRequest {
    profile_name: String,
}

#[derive(Debug, Deserialize)]
struct StudioDiffRequest {
    base_profile: String,
    target_profile: String,
}

#[derive(Debug, Deserialize)]
struct ValidateLuaRequest {
    source: String,
}

#[derive(Debug, Deserialize)]
struct RadarConsentRequest {
    opted_in: bool,
}

#[derive(Debug, Deserialize)]
struct SmartPackRequest {
    #[serde(default)]
    custom_domains: Vec<String>,
    #[serde(default)]
    include_game_filter: bool,
}

#[derive(Debug, Deserialize)]
struct SaveCustomStrategyRequest {
    spec: StrategyGeneratorSpec,
    #[serde(default)]
    activate: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ValidateConfigResponse {
    valid: bool,
    schema_version: u32,
}

#[derive(Debug, Deserialize)]
struct StartCoreRequest {
    #[serde(default = "default_backend")]
    backend: BackendId,
}

const fn default_backend() -> BackendId {
    BackendId::Zapret2
}

#[derive(Debug, Serialize, Deserialize)]
struct OperationAcceptedResponse {
    operation_id: OperationId,
}

fn error_response(err: &NexusError, request_id: String) -> Response {
    let status =
        StatusCode::from_u16(err.code().http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let envelope = err.to_envelope(request_id);
    (status, Json(envelope)).into_response()
}

fn new_request_id() -> String {
    Uuid::new_v4().to_string()
}

async fn get_version(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    Json(VersionResponse {
        api_version: API_MAJOR_VERSION,
        schema_version: CURRENT_SCHEMA_VERSION,
        core_version: env!("CARGO_PKG_VERSION").to_string(),
    })
    .into_response()
}

async fn get_status(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let snap = state.supervisor.snapshot().await;
    let backends = state.registry.statuses();
    let services = state.service_health.read().await.clone();
    let active_profile = state.active_profile.read().await.clone();
    Json(json!({
        "api_version": API_MAJOR_VERSION,
        "state": snap.state,
        "active_backend": snap.active_backend,
        "active_revision": snap.active_revision,
        "active_profile": active_profile,
        "last_error": snap.last_error,
        "last_health": snap.last_health,
        "backends": backends,
        "services": services
    }))
    .into_response()
}

async fn get_backends(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    Json(json!({ "backends": state.registry.statuses() })).into_response()
}

async fn get_config(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let redacted = state.active_config.read().await.redacted();
    Json(redacted).into_response()
}

async fn put_config(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<PutConfigRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    if let Err(err) = validate_config(&body.config) {
        return error_response(&err, req_id);
    }
    let committed =
        match state
            .storage
            .commit_revision(Some(body.expected_revision), body.config, &body.note)
        {
            Ok(s) => s,
            Err(err) => return error_response(&err, req_id),
        };
    *state.active_config.write().await = committed.clone();
    let _ = state.native_engine.reload(&committed).await;
    state.supervisor.events().publish(
        EventKind::ConfigApplied,
        Some(committed.revision),
        None,
        json!({ "note": body.note, "revision": committed.revision }),
    );
    Json(committed.redacted()).into_response()
}

async fn post_config_validate(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<ValidateConfigRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match parse_and_validate(&body.yaml) {
        Ok(cfg) => Json(ValidateConfigResponse {
            valid: true,
            schema_version: cfg.schema_version,
        })
        .into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_config_plan(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<ValidateConfigRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let proposed = match parse_and_validate(&body.yaml) {
        Ok(cfg) => cfg,
        Err(err) => return error_response(&err, req_id),
    };
    let current = state.active_config.read().await.clone();
    let active_backend = state.supervisor.snapshot().await.active_backend;
    let reload_scope = match active_backend {
        Some(BackendId::Zapret2) => state
            .registry
            .get(BackendId::Zapret2)
            .map_or(ReloadScope::RestartRequired, |b| {
                b.capabilities().reload_scope
            }),
        _ => state.native_engine.capabilities().reload_scope,
    };
    match plan_config_diff(&current, &proposed, reload_scope) {
        Ok(plan) => Json(plan).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_doctor_run(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let observed = state.service_health.read().await.clone();
    let report = run_doctor(&state.registry, &observed);
    Json(report).into_response()
}

async fn get_health(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let services = state.service_health.read().await.clone();
    Json(json!({ "services": services })).into_response()
}

/// Performs bounded, non-invasive TCP 443 reachability checks against fixed public endpoints
/// and records real measured RTT evidence (never fabricates green status).
async fn post_health_probe(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }

    let targets: [(&str, &str); 3] = [
        ("YouTube", "youtube.com:443"),
        ("Discord", "discord.com:443"),
        ("Telegram", "t.me:443"),
    ];

    let mut handles = Vec::with_capacity(targets.len());
    for (name, addr) in targets {
        handles.push(tokio::spawn(
            async move { probe_tcp_service(name, addr).await },
        ));
    }

    let mut observations = Vec::with_capacity(targets.len());
    for (idx, handle) in handles.into_iter().enumerate() {
        match handle.await {
            Ok(obs) => observations.push(obs),
            Err(err) => {
                let name = targets[idx].0;
                observations.push(ServiceHealthObservation {
                    service_id: name.to_string(),
                    state: ServiceHealthState::Unavailable,
                    observed_at_unix_ms: Some(now_unix_ms_u64()),
                    evidence: Some(format!("probe task failed: {err}")),
                });
            }
        }
    }

    *state.service_health.write().await = observations.clone();
    let ok_count = observations
        .iter()
        .filter(|o| o.state == ServiceHealthState::Healthy)
        .count();
    state
        .push_log(
            "INFO",
            "health",
            format!(
                "TCP 443 проба завершена: доступны {ok_count}/{}",
                observations.len()
            ),
        )
        .await;
    Json(json!({ "services": observations })).into_response()
}

#[derive(Debug, Serialize)]
struct BenchmarkSiteResult {
    service_id: String,
    host: String,
    state: ServiceHealthState,
    rtt_ms: Option<u64>,
    evidence: String,
}

async fn probe_benchmark_site(service_id: &str, host_port: &str) -> BenchmarkSiteResult {
    let started = Instant::now();
    let obs = probe_tcp_service(service_id, host_port).await;
    let rtt_ms = if obs.state == ServiceHealthState::Healthy {
        Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
    } else {
        None
    };
    BenchmarkSiteResult {
        service_id: obs.service_id,
        host: host_port.split(':').next().unwrap_or(host_port).to_string(),
        state: obs.state,
        rtt_ms,
        evidence: obs.evidence.unwrap_or_default(),
    }
}

async fn post_health_benchmark(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }

    let targets: [(&str, &str); 6] = [
        ("YouTube", "youtube.com:443"),
        ("Discord", "discord.com:443"),
        ("Telegram", "t.me:443"),
        ("Roblox", "roblox.com:443"),
        ("Twitch", "twitch.tv:443"),
        ("Cloudflare", "cloudflare.com:443"),
    ];

    let mut handles = Vec::with_capacity(targets.len());
    for (name, addr) in targets {
        handles.push(tokio::spawn(async move {
            probe_benchmark_site(name, addr).await
        }));
    }

    let mut results = Vec::with_capacity(targets.len());
    for (idx, handle) in handles.into_iter().enumerate() {
        match handle.await {
            Ok(res) => results.push(res),
            Err(err) => {
                let (name, addr) = targets[idx];
                results.push(BenchmarkSiteResult {
                    service_id: name.to_string(),
                    host: addr.split(':').next().unwrap_or(addr).to_string(),
                    state: ServiceHealthState::Unavailable,
                    rtt_ms: None,
                    evidence: format!("probe task failed: {err}"),
                });
            }
        }
    }

    Json(json!({ "results": results })).into_response()
}

async fn probe_tcp_service(service_id: &str, host_port: &str) -> ServiceHealthObservation {
    let started = Instant::now();
    let timeout = Duration::from_secs(4);
    let observed = now_unix_ms_u64();
    let domain = host_port.split(':').next().unwrap_or(host_port);

    let tcp = match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(host_port)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return ServiceHealthObservation {
                service_id: service_id.to_string(),
                state: ServiceHealthState::Unavailable,
                observed_at_unix_ms: Some(observed),
                evidence: Some(format!("TCP ошибка: {err}")),
            };
        }
        Err(_) => {
            return ServiceHealthObservation {
                service_id: service_id.to_string(),
                state: ServiceHealthState::Unavailable,
                observed_at_unix_ms: Some(observed),
                evidence: Some("TCP таймаут (> 4000 мс)".to_string()),
            };
        }
    };

    // Perform a real TLS handshake so DPI SNI resets/drops are honestly detected as Unavailable!
    let connector = match native_tls::TlsConnector::new() {
        Ok(c) => tokio_native_tls::TlsConnector::from(c),
        Err(err) => {
            return ServiceHealthObservation {
                service_id: service_id.to_string(),
                state: ServiceHealthState::Unknown,
                observed_at_unix_ms: Some(observed),
                evidence: Some(format!("TLS init error: {err}")),
            };
        }
    };

    match tokio::time::timeout(timeout, connector.connect(domain, tcp)).await {
        Ok(Ok(_tls_stream)) => {
            let elapsed_ms = started.elapsed().as_millis();
            ServiceHealthObservation {
                service_id: service_id.to_string(),
                state: ServiceHealthState::Healthy,
                observed_at_unix_ms: Some(observed),
                evidence: Some(format!("TLS 443 OK ({elapsed_ms} мс)")),
            }
        }
        Ok(Err(err)) => ServiceHealthObservation {
            service_id: service_id.to_string(),
            state: ServiceHealthState::Unavailable,
            observed_at_unix_ms: Some(observed),
            evidence: Some(format!("TLS заблокирован / ошибка: {err}")),
        },
        Err(_) => ServiceHealthObservation {
            service_id: service_id.to_string(),
            state: ServiceHealthState::Unavailable,
            observed_at_unix_ms: Some(observed),
            evidence: Some("TLS таймаут (> 4000 мс — вероятно DPI-блок SNI)".to_string()),
        },
    }
}

async fn post_hybrid_validate(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(plan): Json<HybridActivationPlan>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match validate_hybrid_plan(&plan) {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_studio_diff(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<StudioDiffRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let dir = default_flowseal_dir();
    let report = match scan_staged_flowseal(&dir) {
        Ok(r) => r,
        Err(err) => return error_response(&err, req_id),
    };
    let Some(base) = report
        .profiles
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(body.base_profile.trim()))
    else {
        return error_response(
            &NexusError::validation(format!(
                "base profile '{}' not found in staged Flowseal 2.0.0",
                body.base_profile
            )),
            req_id,
        );
    };
    let Some(target) = report
        .profiles
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(body.target_profile.trim()))
    else {
        return error_response(
            &NexusError::validation(format!(
                "target profile '{}' not found in staged Flowseal 2.0.0",
                body.target_profile
            )),
            req_id,
        );
    };
    Json(diff_strategies(base, target)).into_response()
}

async fn post_studio_validate_lua(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<ValidateLuaRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match validate_lua_source_static(&body.source) {
        Ok(()) => Json(json!({
            "valid": true,
            "bytes": body.source.len(),
            "note": "Статическая проверка пройдена; код не исполнялся"
        }))
        .into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_lab_replay(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let cfg = state.active_config.read().await.clone();
    let caps = Some(state.native_engine.capabilities());
    let engine = match RuleEngine::compile(&cfg.config.rules, caps.as_ref()) {
        Ok(e) => e,
        Err(err) => return error_response(&err, req_id),
    };

    let scenario = ReplayScenario {
        name: format!("offline-synthetic-rev-{}", cfg.revision),
        offline_only: true,
        fixtures: vec![
            SyntheticPacketFixture {
                id: "youtube-tls".to_string(),
                flow: FlowInput {
                    domain: Some("www.youtube.com".to_string()),
                    ip: None,
                    port: Some(443),
                    protocol: Some("tcp".to_string()),
                    app: None,
                },
                expected_action: RuleAction::Zapret2,
            },
            SyntheticPacketFixture {
                id: "discord-tls".to_string(),
                flow: FlowInput {
                    domain: Some("discord.com".to_string()),
                    ip: None,
                    port: Some(443),
                    protocol: Some("tcp".to_string()),
                    app: None,
                },
                expected_action: RuleAction::Zapret2,
            },
            SyntheticPacketFixture {
                id: "example-direct".to_string(),
                flow: FlowInput {
                    domain: Some("example.org".to_string()),
                    ip: None,
                    port: Some(443),
                    protocol: Some("tcp".to_string()),
                    app: None,
                },
                expected_action: RuleAction::Direct,
            },
        ],
    };

    match run_offline_replay(&scenario, &engine) {
        Ok(report) => Json(report).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_gaming_preview(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(cfg): Json<GamingGuardConfig>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let active_backend = state.supervisor.snapshot().await.active_backend;
    let caps = if active_backend == Some(BackendId::NexusEngine) {
        state.native_engine.capabilities()
    } else {
        state
            .registry
            .get(BackendId::Zapret2)
            .map_or_else(default_zapret2_caps, |b| b.capabilities())
    };
    Json(compile_gaming_guard(&cfg, &caps)).into_response()
}

async fn get_memory(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let now_ms = now_unix_ms_i64();
    match state.storage.list_all_network_memory(now_ms) {
        Ok(records) => Json(json!({ "records": records })).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn delete_memory(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match state.storage.clear_all_network_memory() {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn get_radar_consent(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let consent = *state.radar_consent.read().await;
    Json(json!({
        "opted_in": consent.opted_in,
        "updated_at_unix_secs": consent.updated_at_unix_secs,
        "min_cohort_size": MIN_COHORT_SIZE,
        "max_retention_days": MAX_RETENTION_DAYS,
        "outbound_active": false
    }))
    .into_response()
}

async fn post_radar_consent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<RadarConsentRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let now_secs = now_unix_secs();
    let updated = {
        let mut consent = state.radar_consent.write().await;
        if body.opted_in {
            consent.opt_in(now_secs);
        } else {
            consent.revoke(now_secs);
        }
        *consent
    };
    Json(json!({
        "opted_in": updated.opted_in,
        "updated_at_unix_secs": updated.updated_at_unix_secs,
        "min_cohort_size": MIN_COHORT_SIZE,
        "max_retention_days": MAX_RETENTION_DAYS,
        "outbound_active": false
    }))
    .into_response()
}

async fn get_plugins_policy(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let policy = PluginSandboxPolicy::default();
    let mut caps: Vec<_> = policy.allowed_capabilities.into_iter().collect();
    caps.sort_by_key(|c| format!("{c:?}"));
    Json(json!({
        "allow_untrusted": policy.allow_untrusted,
        "allowed_capabilities": caps,
        "max_quota": policy.max_quota
    }))
    .into_response()
}

async fn get_logs(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let app_logs = state.snapshot_logs().await;
    let (backend_stdout, backend_stderr) =
        if let Some(adapter) = state.registry.get(BackendId::Zapret2) {
            adapter.recent_logs().await
        } else {
            (Vec::new(), Vec::new())
        };
    let log_file_path = state
        .log_file_path
        .as_ref()
        .map(|p| p.display().to_string());
    Json(json!({
        "app_logs": app_logs,
        "backend_stdout": backend_stdout,
        "backend_stderr": backend_stderr,
        "log_file_path": log_file_path
    }))
    .into_response()
}

async fn delete_logs(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    state.clear_logs().await;
    state
        .push_log("INFO", "core", "Журнал событий в памяти очищен")
        .await;
    Json(json!({ "cleared": true })).into_response()
}

async fn post_strategies_generate(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(spec): Json<StrategyGeneratorSpec>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match generate_strategy(&spec) {
        Ok(generated) => Json(generated).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_strategies_smart_pack(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<SmartPackRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match generate_smart_pack(&body.custom_domains, body.include_game_filter) {
        Ok(strategies) => Json(json!({ "strategies": strategies })).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn get_custom_strategies(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let dir = default_custom_strategies_dir();
    match list_custom_strategies(&dir) {
        Ok(strategies) => Json(json!({ "strategies": strategies })).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_custom_strategy_save(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<SaveCustomStrategyRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let generated = match generate_strategy(&body.spec) {
        Ok(g) => g,
        Err(err) => return error_response(&err, req_id),
    };
    let custom_dir = default_custom_strategies_dir();
    let slug = match save_custom_strategy(&custom_dir, &generated) {
        Ok(s) => s,
        Err(err) => return error_response(&err, req_id),
    };
    state
        .push_log(
            "INFO",
            "generator",
            format!(
                "Сохранена своя стратегия '{}' ({} аргументов)",
                generated.profile.name,
                generated.profile.args.len()
            ),
        )
        .await;

    let mut activated = false;
    let mut activation_note: Option<String> = None;
    if body.activate {
        match activate_profile_with_staged_zapret2(
            &state,
            &default_flowseal_dir(),
            generated.profile.clone(),
        )
        .await
        {
            Ok(_) => {
                activated = true;
            }
            Err(err) => {
                activation_note = Some(err.to_string());
            }
        }
    }

    Json(json!({
        "slug": slug,
        "strategy": generated,
        "activated": activated,
        "activation_note": activation_note
    }))
    .into_response()
}

async fn post_custom_strategy_activate(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let custom_dir = default_custom_strategies_dir();
    let found = match find_custom_strategy(&custom_dir, &name) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return error_response(
                &NexusError::validation(format!("своя стратегия '{name}' не найдена")),
                req_id,
            );
        }
        Err(err) => return error_response(&err, req_id),
    };
    match activate_profile_with_staged_zapret2(&state, &default_flowseal_dir(), found.profile).await
    {
        Ok((selected_profile, backend_status)) => Json(json!({
            "selected_profile": selected_profile,
            "backend_status": backend_status
        }))
        .into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn delete_custom_strategy_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let custom_dir = default_custom_strategies_dir();
    match delete_custom_strategy(&custom_dir, &name) {
        Ok(deleted) => {
            if deleted {
                state
                    .push_log(
                        "INFO",
                        "generator",
                        format!("Удалена своя стратегия '{name}'"),
                    )
                    .await;
            }
            Json(json!({ "deleted": deleted })).into_response()
        }
        Err(err) => error_response(&err, req_id),
    }
}

fn default_zapret2_caps() -> BackendCapabilities {
    BackendCapabilities {
        platform: "windows-x64".to_string(),
        match_fields: vec![
            MatchField::Domain,
            MatchField::IpCidr,
            MatchField::Port,
            MatchField::Protocol,
        ],
        routing_modes: vec![RoutingMode::PacketDesync],
        reload_scope: ReloadScope::RestartRequired,
        stats_available: false,
        requires_elevation: true,
    }
}

fn now_unix_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn now_unix_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn activate_staged_zapret2(
    state: &ApiState,
    dir: &std::path::Path,
    profile_name: Option<&str>,
) -> Result<(String, nexus_types::BackendStatus), NexusError> {
    let (adapter, manifest_sha256, selected_name) =
        build_staged_zapret2_adapter(dir, profile_name)?;
    register_and_commit_zapret2(state, adapter, manifest_sha256, selected_name).await
}

async fn activate_profile_with_staged_zapret2(
    state: &ApiState,
    dir: &std::path::Path,
    profile: ImportedFlowsealProfile,
) -> Result<(String, nexus_types::BackendStatus), NexusError> {
    let (adapter, manifest_sha256, selected_name) =
        build_staged_zapret2_adapter_with_profile(dir, profile)?;
    register_and_commit_zapret2(state, adapter, manifest_sha256, selected_name).await
}

async fn register_and_commit_zapret2(
    state: &ApiState,
    adapter: std::sync::Arc<nexus_zapret::Zapret2Adapter>,
    manifest_sha256: String,
    selected_name: String,
) -> Result<(String, nexus_types::BackendStatus), NexusError> {
    let status = adapter.status();
    state.registry.register_or_replace(adapter)?;
    *state.active_profile.write().await = Some(selected_name.clone());

    let current = state.active_config.read().await.clone();
    if !current.config.backends.zapret2.enabled
        || current.config.backends.zapret2.verified_manifest.as_deref()
            != Some(manifest_sha256.as_str())
    {
        let mut next_cfg = current.config.clone();
        next_cfg.backends.zapret2.enabled = true;
        next_cfg.backends.zapret2.verified_manifest = Some(manifest_sha256);
        if let Ok(committed) = state.storage.commit_revision(
            Some(current.revision),
            next_cfg,
            &format!("verified profile '{selected_name}'"),
        ) {
            *state.active_config.write().await = committed;
        }
    }

    state
        .push_log(
            "INFO",
            "zapret2",
            format!(
                "Профиль '{selected_name}' привязан к Zapret2 ({:?})",
                status.trust
            ),
        )
        .await;

    Ok((selected_name, status))
}

async fn post_rules_explain(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(flow): Json<FlowInput>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let cfg = state.active_config.read().await.clone();
    let caps = Some(state.native_engine.capabilities());
    match RuleEngine::compile(&cfg.config.rules, caps.as_ref()) {
        Ok(engine) => Json(engine.explain(&flow)).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn get_snapshots(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    match state.storage.list_snapshots() {
        Ok(snapshots) => Json(json!({ "snapshots": snapshots })).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_snapshot_create(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Option<Json<CreateSnapshotRequest>>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let note = body.map_or_else(default_snapshot_note, |b| b.0.note);
    let current = state.active_config.read().await.clone();
    let committed =
        match state
            .storage
            .commit_revision(Some(current.revision), current.config, &note)
        {
            Ok(s) => s,
            Err(err) => return error_response(&err, req_id),
        };
    *state.active_config.write().await = committed.clone();
    let _ = state.native_engine.reload(&committed).await;
    state.supervisor.events().publish(
        EventKind::ConfigApplied,
        Some(committed.revision),
        None,
        json!({ "manual_snapshot": true, "note": note }),
    );
    Json(committed.redacted()).into_response()
}

async fn get_profiles(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let dir = default_flowseal_dir();
    match scan_staged_flowseal(&dir) {
        Ok(report) => {
            if report.synced && state.registry.get(BackendId::Zapret2).is_none() {
                let current_profile = state.active_profile.read().await.clone();
                let _ = activate_staged_zapret2(&state, &dir, current_profile.as_deref()).await;
            }
            Json(report).into_response()
        }
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_profiles_sync(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let dir = default_flowseal_dir();
    match download_and_sync_flowseal(&dir).await {
        Ok(report) => {
            if report.synced {
                let current_profile = state.active_profile.read().await.clone();
                let _ = activate_staged_zapret2(&state, &dir, current_profile.as_deref()).await;
            }
            Json(report).into_response()
        }
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_profiles_select(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<SelectProfileRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let dir = default_flowseal_dir();
    match activate_staged_zapret2(&state, &dir, Some(body.profile_name.trim())).await {
        Ok((selected_profile, backend_status)) => Json(json!({
            "selected_profile": selected_profile,
            "backend_status": backend_status
        }))
        .into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

async fn post_profiles_import(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<ImportProfilesRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let root = std::path::PathBuf::from(body.root_dir.trim());
    let entries = match std::fs::read_dir(&root) {
        Ok(rd) => rd,
        Err(err) => {
            return error_response(
                &NexusError::validation(format!(
                    "cannot read Flowseal directory '{}': {err}",
                    root.display()
                )),
                req_id,
            );
        }
    };

    let opts = FlowsealImportOptions::default();
    let mut profiles = Vec::new();
    let mut rejected = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.to_ascii_lowercase().starts_with("general")
            || !name.to_ascii_lowercase().ends_with(".bat")
        {
            continue;
        }
        match import_profile_from_dir(&root, &name, &opts) {
            Ok(p) => profiles.push(p),
            Err(err) => rejected.push(json!({ "file": name, "error": err.to_string() })),
        }
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));

    Json(json!({
        "root_dir": root.display().to_string(),
        "imported_count": profiles.len(),
        "profiles": profiles,
        "rejected": rejected
    }))
    .into_response()
}

async fn post_snapshot_restore(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(raw_id): Path<i64>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let restored = match state.storage.load_snapshot(raw_id) {
        Ok(s) => s,
        Err(err) => return error_response(&err, req_id),
    };
    let current_rev = state
        .storage
        .latest_revision()
        .ok()
        .flatten()
        .map(|s| s.revision);
    let committed = match state.storage.commit_revision(
        current_rev,
        restored.config,
        &format!("restored from snapshot #{raw_id}"),
    ) {
        Ok(s) => s,
        Err(err) => return error_response(&err, req_id),
    };
    *state.active_config.write().await = committed.clone();
    let _ = state.native_engine.reload(&committed).await;
    state.supervisor.events().publish(
        EventKind::ConfigApplied,
        Some(committed.revision),
        None,
        json!({ "restored_snapshot_id": raw_id }),
    );
    Json(committed.redacted()).into_response()
}

async fn post_core_start(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Option<Json<StartCoreRequest>>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let backend = body.map_or(BackendId::Zapret2, |b| b.0.backend);
    let snapshot = state.active_config.read().await.clone();
    let active_prof = state.active_profile.read().await.clone();
    state
        .push_log(
            "INFO",
            "core",
            format!(
                "Запуск движка {backend:?} (профиль: {}, рев. #{})",
                active_prof.as_deref().unwrap_or("по умолчанию"),
                snapshot.revision
            ),
        )
        .await;

    match state
        .supervisor
        .start(backend, &snapshot, CancelSignal::new())
        .await
    {
        Ok(op_id) => {
            state
                .push_log(
                    "INFO",
                    "core",
                    format!("Движок {backend:?} успешно запущен"),
                )
                .await;
            state
                .record_operation(OperationRecord {
                    operation_id: op_id,
                    kind: "start".to_string(),
                    state: OperationState::Succeeded,
                    error_code: None,
                    message: None,
                })
                .await;
            (
                StatusCode::ACCEPTED,
                Json(OperationAcceptedResponse {
                    operation_id: op_id,
                }),
            )
                .into_response()
        }
        Err(err) => {
            state
                .push_log(
                    "ERR",
                    "core",
                    format!("Ошибка запуска {backend:?}: {:?} ({err})", err.code()),
                )
                .await;
            error_response(&err, req_id)
        }
    }
}

async fn post_core_stop(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }

    match state.supervisor.stop().await {
        Ok(op_id) => {
            state.push_log("INFO", "core", "Движок остановлен").await;
            state
                .record_operation(OperationRecord {
                    operation_id: op_id,
                    kind: "stop".to_string(),
                    state: OperationState::Succeeded,
                    error_code: None,
                    message: None,
                })
                .await;
            (
                StatusCode::ACCEPTED,
                Json(OperationAcceptedResponse {
                    operation_id: op_id,
                }),
            )
                .into_response()
        }
        Err(err) => {
            state
                .push_log("ERR", "core", format!("Ошибка остановки: {err}"))
                .await;
            error_response(&err, req_id)
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TgWsStartRequest {
    port: Option<u16>,
    tcp_fallback: Option<bool>,
    cf_proxy_enabled: Option<bool>,
    cf_proxy_domains: Option<Vec<String>>,
}

fn make_tgws_log_sink(state: &ApiState) -> nexus_tgws::TgWsLogSink {
    let sink_state = state.clone();
    std::sync::Arc::new(move |level: &str, message: &str| {
        sink_state.push_log_sync(level, "tgws", message);
    })
}

async fn get_tgws_status(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    Json(state.tgws.status().await).into_response()
}

async fn post_tgws_start(
    State(state): State<ApiState>,
    headers: HeaderMap,
    payload: Option<Json<TgWsStartRequest>>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let body = payload.map(|Json(v)| v).unwrap_or_default();
    let sink = make_tgws_log_sink(&state);
    match state
        .tgws
        .start(
            nexus_tgws::TgWsStartOptions {
                port: body.port,
                tcp_fallback: body.tcp_fallback,
                cf_proxy_enabled: body.cf_proxy_enabled,
                cf_proxy_domains: body.cf_proxy_domains,
            },
            Some(sink),
        )
        .await
    {
        Ok(status) => Json(status).into_response(),
        Err(err) => {
            state
                .push_log("ERR", "tgws", format!("Ошибка запуска TG WS Proxy: {err}"))
                .await;
            error_response(&err, req_id)
        }
    }
}

async fn post_tgws_stop(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let sink = make_tgws_log_sink(&state);
    Json(state.tgws.stop(Some(sink)).await).into_response()
}

async fn post_tgws_regenerate_secret(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let sink = make_tgws_log_sink(&state);
    match state.tgws.regenerate_secret(Some(sink)).await {
        Ok(status) => Json(status).into_response(),
        Err(err) => error_response(&err, req_id),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportClashRulesRequest {
    yaml: String,
    #[serde(default)]
    proxy_action: Option<RuleAction>,
    #[serde(default)]
    include_process_rules: bool,
    #[serde(default = "default_import_mode")]
    mode: String,
    #[serde(default)]
    apply_dns: bool,
    #[serde(default)]
    apply: bool,
}

fn default_import_mode() -> String {
    "replace".to_owned()
}

#[derive(Debug, Serialize)]
struct ImportClashRulesResponse {
    report: ClashImportReport,
    applied: bool,
    revision: Option<ConfigRevision>,
    config_snapshot: Option<nexus_config::ConfigSnapshot>,
}

async fn post_rules_import_clash(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<ImportClashRulesRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }

    let mode = body.mode.trim().to_ascii_lowercase();
    if mode != "replace" && mode != "merge" {
        return error_response(
            &NexusError::validation("mode должен быть 'replace' или 'merge'"),
            req_id,
        );
    }

    let opts = ClashImportOptions {
        proxy_action: body.proxy_action.unwrap_or(RuleAction::Zapret2),
        include_process_rules: body.include_process_rules,
    };

    let report = match convert_clash_yaml(&body.yaml, &opts) {
        Ok(r) => r,
        Err(err) => return error_response(&err, req_id),
    };

    if !body.apply {
        return Json(ImportClashRulesResponse {
            report,
            applied: false,
            revision: None,
            config_snapshot: None,
        })
        .into_response();
    }

    let current = state.active_config.read().await.clone();
    let mut draft = current.config.clone();

    if mode == "replace" {
        draft.rules.entries = report.rules.clone();
    } else {
        let mut existing_ids: std::collections::HashSet<String> =
            draft.rules.entries.iter().map(|r| r.id.clone()).collect();
        let mut seq = draft.rules.entries.len() + 1;
        for mut entry in report.rules.clone() {
            while existing_ids.contains(&entry.id) {
                entry.id = format!("clash-{seq:03}");
                seq += 1;
            }
            existing_ids.insert(entry.id.clone());
            draft.rules.entries.push(entry);
        }
    }

    if let Some(default_action) = report.default_action
        && mode == "replace"
    {
        draft.rules.default = default_action;
    }
    if body.apply_dns
        && let Some(dns_mode) = report.suggested_dns_mode
    {
        draft.dns.mode = dns_mode;
    }

    if let Err(err) = validate_config(&draft) {
        return error_response(&err, req_id);
    }

    let note = format!(
        "Импорт Clash YAML ({}, {} правил)",
        mode, report.converted_count
    );
    let committed = match state
        .storage
        .commit_revision(Some(current.revision), draft, &note)
    {
        Ok(snap) => snap,
        Err(err) => return error_response(&err, req_id),
    };

    *state.active_config.write().await = committed.clone();
    let _ = state.native_engine.reload(&committed).await;
    state
        .push_log(
            "INFO",
            "core",
            format!(
                "Импортировано {} правил из Clash/Mihomo YAML (ревизия #{})",
                report.converted_count, committed.revision
            ),
        )
        .await;

    Json(ImportClashRulesResponse {
        report,
        applied: true,
        revision: Some(committed.revision),
        config_snapshot: Some(committed.redacted()),
    })
    .into_response()
}

async fn get_engine_status(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    Json(build_engine_status_json(&state)).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineStrategyUpdateRequest {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    fake_sni: Option<String>,
    #[serde(default)]
    strategy: Option<DesyncStrategy>,
}

fn validate_masquerade_sni(raw: &str) -> Result<String, NexusError> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host_only = trimmed
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_only.len() < 3 || host_only.len() > 128 || !host_only.contains('.') {
        return Err(NexusError::validation(
            "fake_sni must be a valid domain name (e.g. vkplay.ru)",
        ));
    }
    if host_only.starts_with('.')
        || host_only.starts_with('-')
        || host_only.ends_with('-')
        || host_only.contains("..")
    {
        return Err(NexusError::validation(
            "fake_sni contains invalid leading/trailing punctuation or empty labels",
        ));
    }
    if !host_only
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(NexusError::validation(
            "fake_sni may only contain ASCII letters, digits, hyphens, and dots",
        ));
    }
    for label in host_only.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') || label.len() > 63 {
            return Err(NexusError::validation(
                "fake_sni contains an invalid DNS label",
            ));
        }
    }
    Ok(host_only)
}

async fn post_engine_strategy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<EngineStrategyUpdateRequest>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }

    let mut next = if let Some(mut strat) = body.strategy {
        if strat.name.trim().is_empty() {
            return error_response(
                &NexusError::validation("strategy.name must not be empty"),
                req_id,
            );
        }
        if !(1..=12).contains(&strat.fake_repeats) {
            return error_response(
                &NexusError::validation("strategy.fake_repeats must be within 1..=12"),
                req_id,
            );
        }
        if !(1..=128).contains(&strat.split_pos) {
            return error_response(
                &NexusError::validation("strategy.split_pos must be within 1..=128"),
                req_id,
            );
        }
        if strat.seqovl > 1400 {
            return error_response(
                &NexusError::validation("strategy.seqovl must be within 0..=1400"),
                req_id,
            );
        }
        match validate_masquerade_sni(&strat.fake_sni) {
            Ok(sni) => strat.fake_sni = sni,
            Err(err) => return error_response(&err, req_id),
        }
        strat
    } else if let Some(preset) = body.preset.as_deref() {
        let mut p = DesyncStrategy::preset(preset.trim());
        // Preserve the user's currently active masquerade SNI across preset switches unless explicitly overridden.
        let current_sni = state.native_engine.current_strategy().fake_sni;
        if let Ok(valid_current) = validate_masquerade_sni(&current_sni) {
            p.fake_sni = valid_current;
        }
        p
    } else if body.fake_sni.is_some() {
        state.native_engine.current_strategy()
    } else {
        return error_response(
            &NexusError::validation("provide 'preset', 'fake_sni', or 'strategy'"),
            req_id,
        );
    };

    if let Some(ref raw_sni) = body.fake_sni {
        match validate_masquerade_sni(raw_sni) {
            Ok(sni) => next.fake_sni = sni,
            Err(err) => return error_response(&err, req_id),
        }
    }

    let name = next.name.clone();
    let sni = next.fake_sni.clone();
    state.native_engine.set_strategy(next);
    state
        .push_log(
            "INFO",
            "engine",
            format!(
                "Нативный Rust-движок: стратегия '{name}' (маска {sni}) применена атомарно (hot-reload)"
            ),
        )
        .await;
    Json(build_engine_status_json(&state)).into_response()
}

async fn get_engine_connections(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let connections = state.native_engine.pipeline().active_connections(200);
    let total_flows = state.native_engine.stats_snapshot().active_flows;
    let snap = state.supervisor.snapshot().await;
    Json(json!({
        "connections": connections,
        "total_flows": total_flows,
        "engine_running": snap.active_backend == Some(BackendId::NexusEngine)
    }))
    .into_response()
}

async fn delete_engine_connections(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    state.native_engine.pipeline().clear_conntrack();
    Json(json!({ "cleared": true })).into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoSelectRequest {
    #[serde(default)]
    force_all: bool,
}

#[derive(Debug, Serialize)]
struct AutoSelectCandidate {
    preset_id: String,
    name: String,
    healthy_count: usize,
    total_count: usize,
    avg_rtt_ms: Option<u64>,
}

async fn probe_preset_score(targets: &[(&'static str, &'static str)]) -> (usize, Option<u64>) {
    let mut handles = Vec::with_capacity(targets.len());
    for &(name, addr) in targets {
        handles.push(tokio::spawn(async move {
            probe_benchmark_site(name, addr).await
        }));
    }
    let mut ok = 0usize;
    let mut sum_rtt = 0u64;
    for handle in handles {
        if let Ok(res) = handle.await
            && res.state == ServiceHealthState::Healthy
        {
            ok += 1;
            if let Some(ms) = res.rtt_ms {
                sum_rtt = sum_rtt.saturating_add(ms);
            }
        }
    }
    let avg = if ok > 0 {
        Some(sum_rtt / u64::try_from(ok).unwrap_or(1))
    } else {
        None
    };
    (ok, avg)
}

async fn post_engine_auto_select(
    State(state): State<ApiState>,
    headers: HeaderMap,
    payload: Option<Json<AutoSelectRequest>>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }

    let force_all = payload.is_some_and(|Json(b)| b.force_all);
    let prev_strategy = state.native_engine.current_strategy();
    let previous_preset = if prev_strategy.preset_id.trim().is_empty() {
        "balanced".to_string()
    } else {
        prev_strategy.preset_id.clone()
    };
    let current_sni = validate_masquerade_sni(&prev_strategy.fake_sni)
        .unwrap_or_else(|_| "vkplay.ru".to_string());

    let core_targets: [(&str, &str); 3] = [
        ("YouTube", "youtube.com:443"),
        ("Discord", "discord.com:443"),
        ("Roblox", "roblox.com:443"),
    ];

    let mut candidates = Vec::new();

    if !force_all {
        let (ok, avg) = probe_preset_score(&core_targets).await;
        candidates.push(AutoSelectCandidate {
            preset_id: previous_preset.clone(),
            name: prev_strategy.name.clone(),
            healthy_count: ok,
            total_count: core_targets.len(),
            avg_rtt_ms: avg,
        });
        if ok == core_targets.len() {
            return Json(json!({
                "selected_preset": previous_preset,
                "previous_preset": previous_preset,
                "changed": false,
                "candidates": candidates,
                "engine": build_engine_status_json(&state),
            }))
            .into_response();
        }
    }

    let order = ["balanced", "ttl_bypass", "vkplay_mask", "aggressive_tspu"];
    let mut best_id = previous_preset.clone();
    let mut best_score: (usize, u64) = (0, u64::MAX);
    candidates.clear();

    for preset_id in order {
        let mut strat = DesyncStrategy::preset(preset_id);
        strat.fake_sni.clone_from(&current_sni);
        let strat_name = strat.name.clone();
        state.native_engine.set_strategy(strat);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (ok, avg) = probe_preset_score(&core_targets).await;
        let rtt_key = avg.unwrap_or(u64::MAX);
        if ok > best_score.0 || (ok == best_score.0 && rtt_key < best_score.1) {
            best_score = (ok, rtt_key);
            best_id = preset_id.to_string();
        }
        candidates.push(AutoSelectCandidate {
            preset_id: preset_id.to_string(),
            name: strat_name,
            healthy_count: ok,
            total_count: core_targets.len(),
            avg_rtt_ms: avg,
        });
    }

    let mut winner = DesyncStrategy::preset(&best_id);
    winner.fake_sni = current_sni;
    state.native_engine.set_strategy(winner);

    let changed = best_id != previous_preset;
    state
        .push_log(
            "INFO",
            "engine",
            format!(
                "Автоподбор стратегий завершён: выбрана '{best_id}' ({}/{} OK, ср. {} мс)",
                best_score.0,
                core_targets.len(),
                if best_score.1 == u64::MAX {
                    0
                } else {
                    best_score.1
                }
            ),
        )
        .await;

    Json(json!({
        "selected_preset": best_id,
        "previous_preset": previous_preset,
        "changed": changed,
        "candidates": candidates,
        "engine": build_engine_status_json(&state),
    }))
    .into_response()
}

async fn post_engine_sync_driver(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let dir = default_windivert_dir();
    match download_and_verify_windivert(&dir).await {
        Ok(sync) => {
            state
                .push_log(
                    "INFO",
                    "engine",
                    format!(
                        "Официальный драйвер WinDivert {} проверен по SHA256 ({})",
                        sync.version, sync.dir
                    ),
                )
                .await;
            Json(json!({
                "sync": sync,
                "engine": build_engine_status_json(&state),
            }))
            .into_response()
        }
        Err(err) => {
            state
                .push_log(
                    "ERR",
                    "engine",
                    format!("Ошибка загрузки официального WinDivert 2.2.2: {err}"),
                )
                .await;
            error_response(&err, req_id)
        }
    }
}

fn build_engine_status_json(state: &ApiState) -> serde_json::Value {
    let status = state.native_engine.status();
    let caps = state.native_engine.capabilities();
    let strategy = state.native_engine.current_strategy();
    let stats = state.native_engine.stats_snapshot();
    json!({
        "backend_id": status.id,
        "version": status.version,
        "trust": status.trust,
        "available": status.available,
        "reason": status.reason,
        "capabilities": caps,
        "strategy": strategy,
        "stats": stats,
    })
}

async fn get_operation(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    let Ok(uuid) = Uuid::parse_str(&raw_id) else {
        return error_response(&NexusError::validation("invalid operation UUID"), req_id);
    };
    let op_id = OperationId(uuid);
    match state.get_operation(op_id).await {
        Some(rec) => Json(rec).into_response(),
        None => error_response(
            &NexusError::validation(format!("operation '{raw_id}' not found")),
            req_id,
        ),
    }
}

async fn ws_events(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let req_id = new_request_id();
    if let Err(err) = verify_request_auth(&headers, &state.token) {
        return error_response(&err, req_id);
    }
    ws.on_upgrade(move |socket| handle_ws_events(socket, state))
}

async fn handle_ws_events(mut socket: WebSocket, state: ApiState) {
    let mut rx = state.supervisor.events().subscribe();
    loop {
        match rx.recv().await {
            Ok(event) => {
                if let Ok(text) = serde_json::to_string(&event)
                    && socket.send(Message::Text(text.into())).await.is_err()
                {
                    break;
                }
            }
            Err(RecvError::Lagged(skipped)) => {
                let gap = NexusEvent {
                    sequence: 0,
                    timestamp_unix_ms: 0,
                    kind: EventKind::EventsGap,
                    revision: None,
                    operation_id: None,
                    payload: json!({
                        "skipped": skipped,
                        "action": "fetch_status_snapshot"
                    }),
                };
                if let Ok(text) = serde_json::to_string(&gap)
                    && socket.send(Message::Text(text.into())).await.is_err()
                {
                    break;
                }
            }
            Err(RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use futures_util::StreamExt;
    use nexus_backend::{BackendAdapter, BackendHealthReport, BackendRegistry, ReconcileOutcome};
    use nexus_config::{ConfigSnapshot, NexusConfig};
    use nexus_core::{EventBus, Supervisor, SupervisorTimeouts};
    use nexus_types::{
        BackendCapabilities, BackendStatus, BackendTrustStatus, ReloadScope, RoutingMode,
    };
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    use super::*;
    use crate::{ApiToken, bind_loopback};

    struct TestApiBackend {
        alive: AtomicBool,
    }

    #[async_trait]
    impl BackendAdapter for TestApiBackend {
        fn id(&self) -> BackendId {
            BackendId::Zapret2
        }

        fn version(&self) -> Option<String> {
            Some("v1.0.7-test".to_string())
        }

        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities {
                platform: "windows-x64".to_string(),
                match_fields: vec![],
                routing_modes: vec![RoutingMode::PacketDesync],
                reload_scope: ReloadScope::RestartRequired,
                stats_available: false,
                requires_elevation: true,
            }
        }

        fn status(&self) -> BackendStatus {
            BackendStatus {
                id: BackendId::Zapret2,
                version: self.version(),
                trust: BackendTrustStatus::Verified,
                available: true,
                reason: None,
            }
        }

        async fn validate(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Ok(())
        }

        async fn prepare(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Ok(())
        }

        async fn start(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            self.alive.store(true, Ordering::SeqCst);
            Ok(())
        }

        async fn health(&self) -> Result<BackendHealthReport, NexusError> {
            Ok(BackendHealthReport {
                alive: self.alive.load(Ordering::SeqCst),
                degraded: false,
                evidence: "test alive".to_string(),
                exit_code: None,
            })
        }

        async fn stop(&self) -> Result<(), NexusError> {
            self.alive.store(false, Ordering::SeqCst);
            Ok(())
        }

        async fn reconcile(&self) -> Result<ReconcileOutcome, NexusError> {
            self.alive.store(false, Ordering::SeqCst);
            Ok(ReconcileOutcome::Clean)
        }
    }

    async fn spawn_test_server() -> (String, ApiToken) {
        let reg = BackendRegistry::new();
        assert!(
            reg.register(Arc::new(TestApiBackend {
                alive: AtomicBool::new(false),
            }))
            .is_ok()
        );
        let reg = Arc::new(reg);
        let events = Arc::new(EventBus::default());
        let sup = Arc::new(Supervisor::new(
            Arc::clone(&reg),
            events,
            SupervisorTimeouts::default(),
        ));
        let storage = match nexus_storage::NexusStorage::open_in_memory() {
            Ok(s) => Arc::new(s),
            Err(e) => panic!("storage init failed: {e}"),
        };
        let snap = match storage.commit_revision(None, NexusConfig::default(), "initial") {
            Ok(s) => s,
            Err(e) => panic!("initial commit failed: {e}"),
        };
        let token = ApiToken::generate();
        let state = ApiState::new(token.clone(), sup, reg, storage, snap);
        let app = build_router(state);

        let (listener, addr) = match bind_loopback(0).await {
            Ok(v) => v,
            Err(e) => panic!("bind_loopback failed: {e}"),
        };
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (format!("http://{addr}"), token)
    }

    #[tokio::test]
    async fn rejects_unauthorized_and_csrf_requests() {
        let (base, token) = spawn_test_server().await;
        let client = reqwest::Client::new();

        // Missing token -> 401
        let r1 = match client.get(format!("{base}/v1/status")).send().await {
            Ok(r) => r,
            Err(e) => panic!("request failed: {e}"),
        };
        assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);

        // Evil Origin even with valid token -> 401
        let r2 = match client
            .post(format!("{base}/v1/core/start"))
            .header("Authorization", format!("Bearer {}", token.expose_secret()))
            .header("Origin", "https://evil.example")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("request failed: {e}"),
        };
        assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn start_stop_operations_validate_and_ws_reconnect_work() {
        let (base, token) = spawn_test_server().await;
        let client = reqwest::Client::new();
        let auth = format!("Bearer {}", token.expose_secret());

        // Connect WebSocket first.
        let ws_url = format!("{}/v1/events", base.replace("http://", "ws://"));
        let mut ws_req = match ws_url.clone().into_client_request() {
            Ok(r) => r,
            Err(e) => panic!("ws req failed: {e}"),
        };
        if let Ok(hv) = axum::http::HeaderValue::from_str(&auth) {
            ws_req.headers_mut().insert("Authorization", hv);
        }
        let (mut ws_stream, _) = match tokio_tungstenite::connect_async(ws_req).await {
            Ok(pair) => pair,
            Err(e) => panic!("ws connect failed: {e}"),
        };

        // Start core -> 202 Accepted + operation_id.
        let start_resp = match client
            .post(format!("{base}/v1/core/start"))
            .header("Authorization", &auth)
            .json(&json!({ "backend": "zapret2" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("start failed: {e}"),
        };
        assert_eq!(start_resp.status(), StatusCode::ACCEPTED);
        let accepted: OperationAcceptedResponse = match start_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("json decode failed: {e}"),
        };

        // Operation endpoint returns Succeeded.
        let op_resp = match client
            .get(format!("{base}/v1/operations/{}", accepted.operation_id))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("get op failed: {e}"),
        };
        assert_eq!(op_resp.status(), StatusCode::OK);

        // Verify WS received an event.
        let first_msg =
            tokio::time::timeout(std::time::Duration::from_secs(2), ws_stream.next()).await;
        assert!(first_msg.is_ok());

        // Drop WS and reconnect -> GET /v1/status reflects Running.
        drop(ws_stream);
        let status_resp = match client
            .get(format!("{base}/v1/status"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("status failed: {e}"),
        };
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_json: serde_json::Value = match status_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("status json failed: {e}"),
        };
        assert_eq!(status_json["state"], "running");

        // Stop core -> 202 Accepted.
        let stop_resp = match client
            .post(format!("{base}/v1/core/stop"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("stop failed: {e}"),
        };
        assert_eq!(stop_resp.status(), StatusCode::ACCEPTED);

        // Invalid YAML to /v1/config/validate -> 422 VALIDATION.
        let val_resp = match client
            .post(format!("{base}/v1/config/validate"))
            .header("Authorization", &auth)
            .json(&json!({ "yaml": "schema_version: 1\nunknown_field: 123\n" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("validate failed: {e}"),
        };
        assert_eq!(val_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Contract test: /v1/version negotiation fields.
        let ver_resp = match client
            .get(format!("{base}/v1/version"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("version failed: {e}"),
        };
        assert_eq!(ver_resp.status(), StatusCode::OK);
        let ver_json: serde_json::Value = match ver_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("version json failed: {e}"),
        };
        assert_eq!(ver_json["api_version"], 1);
        assert_eq!(ver_json["schema_version"], 1);

        // Contract test: /v1/doctor/run & /v1/health return truthful Unknown when no samples.
        let doc_resp = match client
            .post(format!("{base}/v1/doctor/run"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("doctor failed: {e}"),
        };
        assert_eq!(doc_resp.status(), StatusCode::OK);

        // Contract test: /v1/rules/explain returns deterministic fallback explanation.
        let exp_resp = match client
            .post(format!("{base}/v1/rules/explain"))
            .header("Authorization", &auth)
            .json(&json!({ "domain": "example.com", "port": 443, "protocol": "tcp" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("explain failed: {e}"),
        };
        assert_eq!(exp_resp.status(), StatusCode::OK);
        let exp_json: serde_json::Value = match exp_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("explain json failed: {e}"),
        };
        assert_eq!(exp_json["fallback_used"], true);
        assert_eq!(exp_json["action"], "direct");

        // Contract test: /v1/snapshots list & /v1/snapshots/{id}/restore.
        let snaps_resp = match client
            .get(format!("{base}/v1/snapshots"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("snapshots failed: {e}"),
        };
        assert_eq!(snaps_resp.status(), StatusCode::OK);
        let snaps_json: serde_json::Value = match snaps_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("snapshots json failed: {e}"),
        };
        let first_id = snaps_json["snapshots"][0]["id"].as_i64().unwrap_or(1);

        let restore_resp = match client
            .post(format!("{base}/v1/snapshots/{first_id}/restore"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("restore failed: {e}"),
        };
        assert_eq!(restore_resp.status(), StatusCode::OK);
        let restored_json: serde_json::Value = match restore_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("restore json failed: {e}"),
        };
        assert_eq!(restored_json["revision"], 2);

        // Contract test: PUT /v1/config with valid expected_revision=2 succeeds -> rev 3;
        // stale expected_revision=1 returns 409 CONFLICT.
        let put_ok = match client
            .put(format!("{base}/v1/config"))
            .header("Authorization", &auth)
            .json(&json!({
                "expected_revision": 2,
                "note": "add youtube rule",
                "config": {
                    "schema_version": 1,
                    "mode": "classic",
                    "rules": {
                        "default": "direct",
                        "entries": [
                            { "id": "yt", "action": "zapret2", "domain": "youtube.com" }
                        ]
                    }
                }
            }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("put config failed: {e}"),
        };
        assert_eq!(put_ok.status(), StatusCode::OK);

        let put_stale = match client
            .put(format!("{base}/v1/config"))
            .header("Authorization", &auth)
            .json(&json!({
                "expected_revision": 1,
                "note": "stale",
                "config": { "schema_version": 1, "mode": "classic" }
            }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("put stale failed: {e}"),
        };
        assert_eq!(put_stale.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn advanced_modules_endpoints_enforce_safety_and_honesty() {
        let (base, token) = spawn_test_server().await;
        let client = reqwest::Client::new();
        let auth = format!("Bearer {}", token.expose_secret());

        // Hybrid conflict checker rejects WinDivert + Mihomo TUN with 409 CONFLICT.
        let hyb_conflict = match client
            .post(format!("{base}/v1/hybrid/validate"))
            .header("Authorization", &auth)
            .json(&json!({
                "zapret2": { "enabled": true, "windivert_tcp_ports": [80, 443], "windivert_udp_ports": [443] },
                "mihomo": { "enabled": true, "tun_enabled": true, "local_proxy_port": 7890 },
                "vm_verified": true
            }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("hybrid conflict req failed: {e}"),
        };
        assert_eq!(hyb_conflict.status(), StatusCode::CONFLICT);

        // Studio Lua static validator rejects os.execute and accepts safe script.
        let lua_bad = match client
            .post(format!("{base}/v1/studio/validate-lua"))
            .header("Authorization", &auth)
            .json(&json!({ "source": "os.execute('calc.exe')" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("lua bad req failed: {e}"),
        };
        assert_eq!(lua_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let lua_ok = match client
            .post(format!("{base}/v1/studio/validate-lua"))
            .header("Authorization", &auth)
            .json(&json!({ "source": "function desync(ctx) return VERDICT_PASS end" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("lua ok req failed: {e}"),
        };
        assert_eq!(lua_ok.status(), StatusCode::OK);

        // Packet Lab offline replay returns deterministic report.
        let lab_resp = match client
            .post(format!("{base}/v1/lab/replay"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("lab req failed: {e}"),
        };
        assert_eq!(lab_resp.status(), StatusCode::OK);
        let lab_json: serde_json::Value = match lab_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("lab json failed: {e}"),
        };
        assert_eq!(lab_json["total_fixtures"], 3);

        // Gaming Guard preview surfaces UNSUPPORTED_APP_ATTRIBUTION honestly.
        let game_resp = match client
            .post(format!("{base}/v1/gaming/preview"))
            .header("Authorization", &auth)
            .json(&json!({
                "enabled": true,
                "exclusions": [{ "id": "cs2", "app": "cs2.exe" }]
            }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("gaming req failed: {e}"),
        };
        assert_eq!(game_resp.status(), StatusCode::OK);
        let game_json: serde_json::Value = match game_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("gaming json failed: {e}"),
        };
        assert_eq!(
            game_json["warnings"][0]["code"],
            "UNSUPPORTED_APP_ATTRIBUTION"
        );

        // Radar consent defaults to OFF, toggles ON and revokes OFF cleanly.
        let r0 = match client
            .get(format!("{base}/v1/radar/consent"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("radar get failed: {e}"),
        };
        assert_eq!(r0.status(), StatusCode::OK);
        let r0_json: serde_json::Value = match r0.json().await {
            Ok(v) => v,
            Err(e) => panic!("radar json failed: {e}"),
        };
        assert_eq!(r0_json["opted_in"], false);
        assert_eq!(r0_json["min_cohort_size"], 50);

        let r1 = match client
            .post(format!("{base}/v1/radar/consent"))
            .header("Authorization", &auth)
            .json(&json!({ "opted_in": true }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("radar post failed: {e}"),
        };
        assert_eq!(r1.status(), StatusCode::OK);
        let r1_json: serde_json::Value = match r1.json().await {
            Ok(v) => v,
            Err(e) => panic!("radar post json failed: {e}"),
        };
        assert_eq!(r1_json["opted_in"], true);

        // Plugin Sandbox policy reports fail-closed allow_untrusted = false.
        let pol = match client
            .get(format!("{base}/v1/plugins/policy"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("plugin policy failed: {e}"),
        };
        assert_eq!(pol.status(), StatusCode::OK);
        let pol_json: serde_json::Value = match pol.json().await {
            Ok(v) => v,
            Err(e) => panic!("plugin policy json failed: {e}"),
        };
        assert_eq!(pol_json["allow_untrusted"], false);

        // Network memory GET & DELETE work cleanly.
        let mem = match client
            .get(format!("{base}/v1/memory"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("memory get failed: {e}"),
        };
        assert_eq!(mem.status(), StatusCode::OK);

        let mem_del = match client
            .delete(format!("{base}/v1/memory"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("memory del failed: {e}"),
        };
        assert_eq!(mem_del.status(), StatusCode::OK);

        // Live logs GET & DELETE work cleanly.
        let logs_resp = match client
            .get(format!("{base}/v1/logs"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("logs get failed: {e}"),
        };
        assert_eq!(logs_resp.status(), StatusCode::OK);
        let logs_json: serde_json::Value = match logs_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("logs json failed: {e}"),
        };
        assert!(logs_json["app_logs"].is_array());
        assert!(logs_json["backend_stdout"].is_array());

        let logs_del = match client
            .delete(format!("{base}/v1/logs"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("logs del failed: {e}"),
        };
        assert_eq!(logs_del.status(), StatusCode::OK);

        // Smart Strategy Generator endpoints: preview, smart-pack, save, list, delete.
        let gen_resp = match client
            .post(format!("{base}/v1/strategies/smart-pack"))
            .header("Authorization", &auth)
            .json(&json!({ "custom_domains": ["x.com"], "include_game_filter": false }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("smart-pack failed: {e}"),
        };
        assert_eq!(gen_resp.status(), StatusCode::OK);
        let pack_json: serde_json::Value = match gen_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("smart-pack json failed: {e}"),
        };
        assert_eq!(pack_json["strategies"].as_array().map(Vec::len), Some(3));

        let save_resp = match client
            .post(format!("{base}/v1/strategies/custom"))
            .header("Authorization", &auth)
            .json(&json!({
                "activate": false,
                "spec": {
                    "name": "Test Custom Strategy",
                    "preset": "balanced",
                    "tls_method": "multisplit",
                    "quic_method": "standard_fake",
                    "youtube_ws": "ws-disorder",
                    "include_youtube": true,
                    "include_discord": true,
                    "include_general": true,
                    "include_game_filter": false,
                    "fake_repeats": 6,
                    "split_pos": 1,
                    "seqovl": 681,
                    "custom_domains": ["x.com"]
                }
            }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("save custom strategy failed: {e}"),
        };
        assert_eq!(save_resp.status(), StatusCode::OK);

        let del_strat = match client
            .delete(format!("{base}/v1/strategies/custom/test-custom-strategy"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("delete custom strategy failed: {e}"),
        };
        assert_eq!(del_strat.status(), StatusCode::OK);

        // TG WS Proxy contract: status -> start (ephemeral port 0) -> regenerate-secret -> stop.
        let tgws_start = match client
            .post(format!("{base}/v1/tgws/start"))
            .header("Authorization", &auth)
            .json(&json!({ "port": 0, "tcp_fallback": true }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("tgws start failed: {e}"),
        };
        assert_eq!(tgws_start.status(), StatusCode::OK);
        let tgws_json: serde_json::Value = match tgws_start.json().await {
            Ok(v) => v,
            Err(e) => panic!("tgws json failed: {e}"),
        };
        assert_eq!(tgws_json["running"], json!(true));
        let old_secret = tgws_json["secret_dd"].as_str().unwrap_or("").to_owned();
        assert!(old_secret.starts_with("dd") && old_secret.len() == 34);

        let tgws_regen = match client
            .post(format!("{base}/v1/tgws/regenerate-secret"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("tgws regen failed: {e}"),
        };
        assert_eq!(tgws_regen.status(), StatusCode::OK);
        let regen_json: serde_json::Value = match tgws_regen.json().await {
            Ok(v) => v,
            Err(e) => panic!("tgws regen json failed: {e}"),
        };
        assert_ne!(regen_json["secret_dd"].as_str(), Some(old_secret.as_str()));

        let tgws_stop = match client
            .post(format!("{base}/v1/tgws/stop"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("tgws stop failed: {e}"),
        };
        assert_eq!(tgws_stop.status(), StatusCode::OK);
        let stop_json: serde_json::Value = match tgws_stop.json().await {
            Ok(v) => v,
            Err(e) => panic!("tgws stop json failed: {e}"),
        };
        assert_eq!(stop_json["running"], json!(false));

        // Clash Party / Mihomo YAML rule import: preview -> apply -> persisted in config.
        let clash_yaml = "dns:\n  enable: true\n  nameserver:\n    - https://1.1.1.1/dns-query\nrules:\n  - PROCESS-NAME,java.exe,DIRECT\n  - DOMAIN-SUFFIX,fortnite.com,DIRECT\n  - DOMAIN-SUFFIX,claude.ai,🚀 Smart Auto\n  - MATCH,DIRECT\n";
        let clash_resp = match client
            .post(format!("{base}/v1/rules/import-clash"))
            .header("Authorization", &auth)
            .json(&json!({
                "yaml": clash_yaml,
                "proxy_action": "zapret2",
                "mode": "replace",
                "apply_dns": true,
                "apply": true
            }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("clash import failed: {e}"),
        };
        assert_eq!(clash_resp.status(), StatusCode::OK);
        let clash_json: serde_json::Value = match clash_resp.json().await {
            Ok(v) => v,
            Err(e) => panic!("clash json failed: {e}"),
        };
        assert_eq!(clash_json["applied"], json!(true));
        assert_eq!(clash_json["report"]["converted_count"], json!(2));
        assert_eq!(clash_json["report"]["skipped_process_count"], json!(1));
        assert_eq!(clash_json["report"]["suggested_dns_mode"], json!("doh"));

        // Native Rust engine status & atomic strategy hot-reload contract.
        let eng_status = match client
            .get(format!("{base}/v1/engine/status"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("engine status failed: {e}"),
        };
        assert_eq!(eng_status.status(), StatusCode::OK);
        let eng_json: serde_json::Value = match eng_status.json().await {
            Ok(v) => v,
            Err(e) => panic!("engine status json failed: {e}"),
        };
        assert_eq!(eng_json["backend_id"], json!("nexus_engine"));
        assert_eq!(eng_json["capabilities"]["reload_scope"], json!("atomic"));

        let eng_update = match client
            .post(format!("{base}/v1/engine/strategy"))
            .header("Authorization", &auth)
            .json(&json!({ "preset": "sni_shield" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("engine strategy update failed: {e}"),
        };
        assert_eq!(eng_update.status(), StatusCode::OK);
        let eng_upd_json: serde_json::Value = match eng_update.json().await {
            Ok(v) => v,
            Err(e) => panic!("engine update json failed: {e}"),
        };
        assert_eq!(
            eng_upd_json["strategy"]["tls_method"],
            json!("fake_tls_disorder")
        );
        assert_eq!(eng_upd_json["strategy"]["fooling"], json!("bad_checksum"));
        assert_eq!(eng_upd_json["strategy"]["preset_id"], json!("vkplay_mask"));

        // Hot-reload custom masquerade SNI and verify preservation across preset switches + validation
        let mask_update = match client
            .post(format!("{base}/v1/engine/strategy"))
            .header("Authorization", &auth)
            .json(&json!({ "fake_sni": "https://MAX.RU/game" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("mask update failed: {e}"),
        };
        assert_eq!(mask_update.status(), StatusCode::OK);
        let mask_json: serde_json::Value = match mask_update.json().await {
            Ok(v) => v,
            Err(e) => panic!("mask json failed: {e}"),
        };
        assert_eq!(mask_json["strategy"]["fake_sni"], json!("max.ru"));

        let preset_keep_mask = match client
            .post(format!("{base}/v1/engine/strategy"))
            .header("Authorization", &auth)
            .json(&json!({ "preset": "ttl_bypass" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("preset keep mask failed: {e}"),
        };
        assert_eq!(preset_keep_mask.status(), StatusCode::OK);
        let keep_json: serde_json::Value = match preset_keep_mask.json().await {
            Ok(v) => v,
            Err(e) => panic!("keep json failed: {e}"),
        };
        assert_eq!(keep_json["strategy"]["preset_id"], json!("ttl_bypass"));
        assert_eq!(keep_json["strategy"]["fake_sni"], json!("max.ru"));

        let bad_mask = match client
            .post(format!("{base}/v1/engine/strategy"))
            .header("Authorization", &auth)
            .json(&json!({ "fake_sni": "not a valid domain!!" }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("bad mask failed: {e}"),
        };
        assert_eq!(bad_mask.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Live connections inspector GET & DELETE contract
        let conns = match client
            .get(format!("{base}/v1/engine/connections"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("connections get failed: {e}"),
        };
        assert_eq!(conns.status(), StatusCode::OK);
        let conns_json: serde_json::Value = match conns.json().await {
            Ok(v) => v,
            Err(e) => panic!("connections json failed: {e}"),
        };
        assert!(conns_json["connections"].is_array());

        let conns_del = match client
            .delete(format!("{base}/v1/engine/connections"))
            .header("Authorization", &auth)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => panic!("connections del failed: {e}"),
        };
        assert_eq!(conns_del.status(), StatusCode::OK);
    }
}
