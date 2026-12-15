use crate::analyzers;
use crate::analyzers::common::hash_file;
use crate::integrations::clamav::{run_clamav_scan_with_options, ClamAvStatus};
use crate::integrations::virustotal::{
    delete_api_key, has_api_key, load_api_key, save_api_key, VirusTotalClient, VirusTotalStatus,
    VirusTotalUploadResult,
};
use crate::platform::{self, UriAction};
use crate::storage::ScanRecord;
use crate::watcher::{AppState, DashboardEvent, GuiCommand};
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response, Sse};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use uuid::Uuid;

const DASHBOARD_HTML: &str = include_str!("../../assets/dashboard.html");

#[derive(Deserialize)]
pub struct ScansQuery {
    pub verdict: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct TokenQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
pub struct ManualScanRequest {
    pub path: String,
}

#[derive(Deserialize)]
pub struct FolderScanRequest {
    pub path: String,
    #[serde(default = "default_true")]
    pub recursive: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
pub struct FolderScanSummary {
    pub folder: String,
    pub scanned: usize,
    pub clean: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct PickFolderResponse {
    pub path: Option<String>,
}

#[derive(Deserialize)]
pub struct VtUploadRequest {
    #[serde(default)]
    pub confirmed: bool,
}

#[derive(Serialize, Deserialize)]
pub struct SettingsPayload {
    pub watch_dir: Option<String>,
    pub clamav_path: Option<String>,
    pub autostart: Option<bool>,
    pub paused: Option<bool>,
    pub vt_api_key: Option<String>,
    #[serde(default)]
    pub clear_vt_api_key: bool,
}

#[derive(Serialize)]
pub struct SettingsResponse {
    pub watch_dir: String,
    pub clamav_path: Option<String>,
    pub autostart: bool,
    pub paused: bool,
    pub vt_key_configured: bool,
}

/// Builds the Axum router with constant-time auth checks and strict security headers.
pub fn build_router(state: AppState) -> Router {
    let api_routes = Router::new()
        .route("/scans", get(list_scans).delete(clear_scans_history))
        .route("/scans/{id}", get(get_scan))
        .route("/scan-file", post(manual_scan_file))
        .route("/scan-folder", post(scan_folder))
        .route("/pick-folder", post(pick_folder))
        .route("/scans/{id}/clamav", post(scan_with_clamav))
        .route("/scans/{id}/virustotal/hash", post(check_vt_hash))
        .route("/scans/{id}/virustotal/upload", post(upload_to_vt))
        .route("/scans/{id}/quarantine", post(quarantine_scan))
        .route("/scans/{id}/restore", post(restore_scan))
        .route("/scans/{id}/file", delete(delete_scan_file))
        .route("/settings", get(get_settings).post(update_settings))
        .route("/events", get(sse_events))
        .route("/uri-action", post(handle_uri_action))
        .layer(middleware::from_fn_with_state(state.clone(), require_api_auth));

    Router::new()
        .route("/", get(serve_dashboard))
        .route("/report/{id}", get(serve_escaped_report))
        .nest("/api", api_routes)
        .layer(middleware::from_fn(apply_security_headers))
        .with_state(state)
}

async fn apply_security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn require_api_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if is_authorized_request(req.headers(), &state.session_token) {
        Ok(next.run(req).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn is_authorized_request(headers: &HeaderMap, expected_token: &str) -> bool {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            if constant_time_eq(bearer.trim().as_bytes(), expected_token.as_bytes()) {
                return true;
            }
        }
    }

    if let Some(hdr_tok) = headers
        .get("X-DownloadGuard-Token")
        .and_then(|v| v.to_str().ok())
    {
        if constant_time_eq(hdr_tok.trim().as_bytes(), expected_token.as_bytes()) {
            return true;
        }
    }

    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == "dg_session"
                    && constant_time_eq(v.trim().as_bytes(), expected_token.as_bytes())
                {
                    return true;
                }
            }
        }
    }

    false
}

/// Constant-time byte comparison to prevent timing side-channels on session tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    diff == 0
}

/// Escapes HTML special characters so untrusted filenames/paths can never trigger XSS.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

async fn serve_dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let token_from_query = query
        .token
        .as_deref()
        .filter(|t| constant_time_eq(t.as_bytes(), state.session_token.as_bytes()));

    if token_from_query.is_none() && !is_authorized_request(&headers, &state.session_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Html("<h1>401 Unauthorized</h1><p>Launch DownloadGuard from the system tray or open with a valid session token.</p>"),
        )
            .into_response();
    }

    let mut resp = Html(DASHBOARD_HTML).into_response();
    if let Some(tok) = token_from_query {
        let cookie = format!("dg_session={}; HttpOnly; SameSite=Strict; Path=/", tok);
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
    }
    resp
}

async fn serve_escaped_report(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let token_from_query = query
        .token
        .as_deref()
        .filter(|t| constant_time_eq(t.as_bytes(), state.session_token.as_bytes()));

    if token_from_query.is_none() && !is_authorized_request(&headers, &state.session_token) {
        return (StatusCode::UNAUTHORIZED, Html("<h1>401 Unauthorized</h1>")).into_response();
    }

    let Ok(Some(rec)) = state.storage.get_scan(id) else {
        return (StatusCode::NOT_FOUND, Html("<h1>404 Report Not Found</h1>")).into_response();
    };

    let findings_html: String = rec
        .findings
        .iter()
        .map(|f| {
            format!(
                "<li><strong>[{}] {}</strong>: {} <code>({})</code></li>",
                escape_html(&format!("{:?}", f.severity)),
                escape_html(&f.title),
                escape_html(&f.detail),
                escape_html(&f.code)
            )
        })
        .collect();

    let body = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>DownloadGuard Report — {name}</title></head>
<body>
  <h1>{name}</h1>
  <p><strong>Verdict:</strong> {verdict} ({score}/100)</p>
  <p><strong>Type:</strong> {ftype}</p>
  <p><strong>Path:</strong> <code>{path}</code></p>
  <p><strong>SHA-256:</strong> <code>{sha256}</code></p>
  <p><strong>SHA-512:</strong> <code>{sha512}</code></p>
  <p><strong>Summary:</strong> {summary}</p>
  <h2>Findings</h2>
  <ul>{findings}</ul>
  <p><a href="/?scan={id}">Open Interactive Dashboard</a></p>
</body>
</html>"#,
        id = rec.id,
        name = escape_html(&rec.file_name),
        verdict = escape_html(rec.verdict.as_str()),
        score = rec.risk_score,
        ftype = escape_html(&rec.file_type),
        path = escape_html(&rec.file_path),
        sha256 = escape_html(&rec.sha256),
        sha512 = escape_html(&rec.sha512),
        summary = escape_html(&rec.summary),
        findings = findings_html,
    );

    let mut resp = Html(body).into_response();
    if let Some(tok) = token_from_query {
        let cookie = format!("dg_session={}; HttpOnly; SameSite=Strict; Path=/", tok);
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
    }
    resp
}

async fn list_scans(
    State(state): State<AppState>,
    Query(q): Query<ScansQuery>,
) -> Result<Json<Vec<ScanRecord>>, (StatusCode, String)> {
    let rows = state
        .storage
        .list_scans(q.verdict.as_deref(), q.q.as_deref(), q.limit.unwrap_or(200))
        .map_err(internal_err)?;
    Ok(Json(rows))
}

async fn clear_scans_history(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let removed = state.storage.clear_history().map_err(internal_err)?;
    Ok(Json(serde_json::json!({ "removed": removed })))
}

async fn get_scan(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    let rec = state
        .storage
        .get_scan(id)
        .map_err(internal_err)?
        .ok_or((StatusCode::NOT_FOUND, "Scan not found".to_string()))?;
    Ok(Json(rec))
}

async fn manual_scan_file(
    State(state): State<AppState>,
    Json(req): Json<ManualScanRequest>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    let path = PathBuf::from(req.path.trim());
    if !path.is_file() {
        return Err((StatusCode::BAD_REQUEST, "Target file does not exist".to_string()));
    }
    let scan_path = path.clone();
    let report = tokio::task::spawn_blocking(move || analyzers::analyze_file(&scan_path))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;
    let rec = state.storage.insert_scan(&report).map_err(internal_err)?;
    state.emit(DashboardEvent::ScanCompleted(rec.clone()));
    Ok(Json(rec))
}

async fn pick_folder() -> Result<Json<PickFolderResponse>, (StatusCode, String)> {
    let picked = tokio::task::spawn_blocking(platform::pick_folder_dialog)
        .await
        .map_err(internal_err)?;
    Ok(Json(PickFolderResponse {
        path: picked.map(|p| p.to_string_lossy().to_string()),
    }))
}

async fn scan_folder(
    State(state): State<AppState>,
    Json(req): Json<FolderScanRequest>,
) -> Result<Json<FolderScanSummary>, (StatusCode, String)> {
    let dir = PathBuf::from(req.path.trim());
    let summary = execute_scan_folder(&state, dir, req.recursive)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("does not exist") || msg.contains("not a directory") {
                (StatusCode::BAD_REQUEST, msg)
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, msg)
            }
        })?;
    Ok(Json(summary))
}

pub async fn execute_scan_file(state: &AppState, path: PathBuf) -> anyhow::Result<ScanRecord> {
    if !path.is_file() {
        anyhow::bail!("Target file '{}' does not exist", path.display());
    }
    let scan_path = path.clone();
    let report = tokio::task::spawn_blocking(move || analyzers::analyze_file(&scan_path)).await??;
    let rec = state.storage.insert_scan(&report)?;
    state.emit(DashboardEvent::ScanCompleted(rec.clone()));
    Ok(rec)
}

pub async fn execute_scan_folder(
    state: &AppState,
    dir: PathBuf,
    recursive: bool,
) -> anyhow::Result<FolderScanSummary> {
    use crate::analyzers::common::Verdict;
    use chrono::{DateTime, Utc};

    if !dir.is_dir() {
        anyhow::bail!("Target folder '{}' does not exist", dir.display());
    }

    let dir_clone = dir.clone();
    let (files, truncated) = tokio::task::spawn_blocking(move || {
        analyzers::collect_folder_files(&dir_clone, recursive, 2000)
    })
    .await??;

    let mut clean = 0usize;
    let mut suspicious = 0usize;
    let mut malicious = 0usize;
    let mut scanned = 0usize;

    // Sequential 1-worker low-priority scan with incremental cache & gentle pacing
    // so recursive Downloads scans do not spike CPU or saturate disk I/O.
    for file_path in files {
        let meta = std::fs::metadata(&file_path).ok();
        let file_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        if let Some(m) = meta.as_ref() {
            if let Ok(mtime) = m.modified() {
                let modified_utc: DateTime<Utc> = mtime.into();
                let path_str = file_path.to_string_lossy();
                if let Ok(Some(cached_verdict)) =
                    state
                        .storage
                        .find_unchanged_scan(&path_str, file_size, modified_utc)
                {
                    scanned += 1;
                    match cached_verdict {
                        Verdict::Clean => clean += 1,
                        Verdict::Suspicious => suspicious += 1,
                        Verdict::Malicious => malicious += 1,
                    }
                    continue;
                }
            }
        }

        let scan_target = file_path;
        let report_res = tokio::task::spawn_blocking(move || {
            platform::with_low_priority_io(|| analyzers::analyze_file(&scan_target))
        })
        .await;

        if let Ok(Ok(report)) = report_res {
            match state.storage.insert_scan(&report) {
                Ok(rec) => {
                    scanned += 1;
                    match rec.verdict {
                        Verdict::Clean => clean += 1,
                        Verdict::Suspicious => suspicious += 1,
                        Verdict::Malicious => malicious += 1,
                    }
                    state.emit(DashboardEvent::ScanCompleted(rec));
                }
                Err(e) => tracing::warn!("Failed to store folder scan item: {}", e),
            }
        }

        if file_size > 4 * 1024 * 1024 {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        } else {
            tokio::task::yield_now().await;
        }
    }

    platform::trim_working_set();

    Ok(FolderScanSummary {
        folder: dir.to_string_lossy().to_string(),
        scanned,
        clean,
        suspicious,
        malicious,
        truncated,
    })
}

async fn scan_with_clamav(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    execute_clamav_for_scan(&state, id)
        .await
        .map(Json)
        .map_err(internal_err)
}

async fn check_vt_hash(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    execute_vt_hash_for_scan(&state, id)
        .await
        .map(Json)
        .map_err(bad_or_internal_err)
}

async fn upload_to_vt(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<VtUploadRequest>,
) -> Result<Json<VirusTotalUploadResult>, (StatusCode, String)> {
    if !req.confirmed {
        return Err((
            StatusCode::BAD_REQUEST,
            "Explicit user confirmation is required before uploading a file to VirusTotal."
                .to_string(),
        ));
    }
    execute_vt_upload_for_scan(&state, id, true)
        .await
        .map(Json)
        .map_err(bad_or_internal_err)
}

pub async fn execute_vt_upload_for_scan(
    state: &AppState,
    id: i64,
    explicit_confirmed: bool,
) -> anyhow::Result<VirusTotalUploadResult> {
    let rec = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan {} not found", id))?;
    let key = load_api_key()
        .ok_or_else(|| anyhow::anyhow!("VirusTotal API key not configured in Settings."))?;
    let client = VirusTotalClient::new(key)?;
    let target = effective_existing_path(&rec)
        .ok_or_else(|| anyhow::anyhow!("Target file no longer exists on disk"))?;
    client.upload_file(&target, explicit_confirmed).await
}

async fn quarantine_scan(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    execute_quarantine_for_scan(&state, id)
        .await
        .map(Json)
        .map_err(internal_err)
}

async fn restore_scan(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    execute_restore_for_scan(&state, id)
        .await
        .map(Json)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("integrity check failed") {
                (StatusCode::CONFLICT, msg)
            } else if msg.contains("not quarantined") {
                (StatusCode::BAD_REQUEST, msg)
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, msg)
            }
        })
}

pub async fn execute_restore_for_scan(state: &AppState, id: i64) -> anyhow::Result<ScanRecord> {
    let rec = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan {} not found", id))?;
    let qpath = rec
        .quarantine_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("File is not quarantined"))?;
    if !qpath.is_file() {
        anyhow::bail!("Quarantined file missing");
    }

    // Re-verify SHA-256 integrity before restoring
    let (actual_sha256, _, _) = hash_file(&qpath)?;
    if actual_sha256 != rec.sha256 {
        anyhow::bail!("Quarantined file SHA-256 integrity check failed; refusing restore.");
    }

    let orig = PathBuf::from(&rec.file_path);
    let dest = if orig.exists() {
        let stem = orig
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("restored");
        let ext = orig.extension().and_then(|e| e.to_str()).unwrap_or("");
        let suffix = if ext.is_empty() {
            format!("{}_restored", stem)
        } else {
            format!("{}_restored.{}", stem, ext)
        };
        orig.with_file_name(suffix)
    } else {
        orig
    };
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    move_file_safely(&qpath, &dest)?;
    let dest_str = dest.to_string_lossy().to_string();
    state.storage.mark_restored(id, &dest_str)?;
    let updated = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan missing"))?;
    state.emit(DashboardEvent::ScanUpdated(updated.clone()));
    Ok(updated)
}

async fn delete_scan_file(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<ScanRecord>, (StatusCode, String)> {
    execute_delete_for_scan(&state, id)
        .await
        .map(Json)
        .map_err(internal_err)
}

pub async fn execute_delete_for_scan(state: &AppState, id: i64) -> anyhow::Result<ScanRecord> {
    let rec = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan {} not found", id))?;
    if let Some(target) = effective_existing_path(&rec) {
        std::fs::remove_file(target)?;
    }
    state.storage.mark_deleted(id)?;
    let updated = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan missing"))?;
    state.emit(DashboardEvent::ScanUpdated(updated.clone()));
    Ok(updated)
}

async fn get_settings(State(state): State<AppState>) -> Json<SettingsResponse> {
    Json(SettingsResponse {
        watch_dir: state.watch_dir.lock().unwrap().to_string_lossy().to_string(),
        clamav_path: state.clamav_path.lock().unwrap().clone(),
        autostart: platform::is_autostart_enabled(),
        paused: state.paused.load(Ordering::Relaxed),
        vt_key_configured: has_api_key(),
    })
}

async fn update_settings(
    State(state): State<AppState>,
    Json(payload): Json<SettingsPayload>,
) -> Result<Json<SettingsResponse>, (StatusCode, String)> {
    if let Some(dir) = payload.watch_dir.filter(|s| !s.trim().is_empty()) {
        let pb = PathBuf::from(dir.trim());
        std::fs::create_dir_all(&pb).map_err(internal_err)?;
        *state.watch_dir.lock().unwrap() = pb.clone();
        let _ = state.storage.set_setting("watch_dir", dir.trim());
        if let Some(tx) = &state.watch_cmd_tx {
            let _ = tx.send(pb);
        }
    }
    if let Some(clam) = payload.clamav_path {
        let trimmed = clam.trim().to_string();
        let val = (!trimmed.is_empty()).then_some(trimmed);
        *state.clamav_path.lock().unwrap() = val.clone();
        let _ = state
            .storage
            .set_setting("clamav_path", val.as_deref().unwrap_or(""));
    }
    if let Some(auto) = payload.autostart {
        platform::set_autostart(auto, &state.exe_path).map_err(internal_err)?;
    }
    if let Some(p) = payload.paused {
        state.paused.store(p, Ordering::Relaxed);
    }
    if payload.clear_vt_api_key {
        delete_api_key().map_err(internal_err)?;
    } else if let Some(key) = payload.vt_api_key.filter(|k| !k.trim().is_empty()) {
        save_api_key(key.trim()).map_err(internal_err)?;
    }
    Ok(get_settings(State(state)).await)
}

async fn sse_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<axum::response::sse::Event, Infallible>>> {
    let rx = state.events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|json| Ok(axum::response::sse::Event::default().data(json))),
        Err(_) => None,
    });
    Sse::new(stream)
}

async fn handle_uri_action(
    State(state): State<AppState>,
    Json(action): Json<UriAction>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    match action {
        UriAction::ShowWindow => {
            if let Some(tx) = &state.gui_cmd_tx {
                let _ = tx.send(GuiCommand::ShowWindow(None));
            } else {
                let url = format!(
                    "http://127.0.0.1:{}/?token={}",
                    state.port, state.session_token
                );
                platform::open_url_in_browser(&url);
            }
            Ok(Json(serde_json::json!({ "status": "focused" })))
        }
        UriAction::OpenReport(id) => {
            if let Some(tx) = &state.gui_cmd_tx {
                let _ = tx.send(GuiCommand::ShowWindow(Some(id)));
            } else {
                let url = format!(
                    "http://127.0.0.1:{}/?token={}&scan={}",
                    state.port, state.session_token, id
                );
                platform::open_url_in_browser(&url);
            }
            Ok(Json(serde_json::json!({ "status": "opened", "id": id })))
        }
        UriAction::ScanClamAv(id) => {
            let rec = execute_clamav_for_scan(&state, id)
                .await
                .map_err(internal_err)?;
            let summary = match rec.clamav.as_ref().map(|c| &c.status) {
                Some(ClamAvStatus::Clean) => "ClamAV: Clean (no signature match)".to_string(),
                Some(ClamAvStatus::Infected(sig)) => format!("ClamAV INFECTED: {}", sig),
                Some(ClamAvStatus::NotInstalled) => "ClamAV not installed".to_string(),
                Some(ClamAvStatus::Error(e)) => format!("ClamAV error: {}", e),
                None => "ClamAV finished".to_string(),
            };
            platform::notify_followup(id, &format!("ClamAV: {}", rec.file_name), &summary);
            Ok(Json(serde_json::json!({ "status": "clamav_done", "id": id })))
        }
        UriAction::CheckVirusTotal(id) => {
            let rec = execute_vt_hash_for_scan(&state, id)
                .await
                .map_err(bad_or_internal_err)?;
            let summary = match rec.virustotal.as_ref().map(|v| &v.status) {
                Some(VirusTotalStatus::Found { stats, .. }) => format!(
                    "VT: {} malicious, {} suspicious / {} total",
                    stats.malicious,
                    stats.suspicious,
                    stats.malicious + stats.suspicious + stats.harmless + stats.undetected
                ),
                Some(VirusTotalStatus::NotFound) => "Not found on VirusTotal (hash 404)".to_string(),
                Some(VirusTotalStatus::Error { message }) => format!("VirusTotal: {}", message),
                None => "VirusTotal check finished".to_string(),
            };
            platform::notify_followup(id, &format!("VirusTotal: {}", rec.file_name), &summary);
            Ok(Json(serde_json::json!({ "status": "vt_done", "id": id })))
        }
        UriAction::Quarantine(id) => {
            let rec = execute_quarantine_for_scan(&state, id)
                .await
                .map_err(internal_err)?;
            platform::notify_followup(
                id,
                &format!("Quarantined: {}", rec.file_name),
                "File moved safely to DownloadGuard quarantine.",
            );
            Ok(Json(serde_json::json!({ "status": "quarantined", "id": id })))
        }
    }
}

pub async fn execute_clamav_for_scan(state: &AppState, id: i64) -> anyhow::Result<ScanRecord> {
    let rec = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan {} not found", id))?;
    let target = effective_existing_path(&rec)
        .ok_or_else(|| anyhow::anyhow!("File no longer exists on disk"))?;
    let custom_path = state.clamav_path.lock().unwrap().clone();
    let low_ram = state
        .storage
        .get_setting("clamav_low_ram")
        .ok()
        .flatten()
        .as_deref()
        == Some("1");
    let res = tokio::task::spawn_blocking(move || {
        run_clamav_scan_with_options(&target, custom_path.as_deref(), low_ram)
    })
    .await?;
    state.storage.update_clamav_result(id, &res)?;
    let updated = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan disappeared"))?;
    state.emit(DashboardEvent::ScanUpdated(updated.clone()));
    Ok(updated)
}

pub async fn execute_vt_hash_for_scan(state: &AppState, id: i64) -> anyhow::Result<ScanRecord> {
    let rec = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan {} not found", id))?;
    let key = load_api_key().ok_or_else(|| {
        anyhow::anyhow!("No VirusTotal API key saved in Windows Credential Manager (Settings).")
    })?;
    let client = VirusTotalClient::new(key)?;
    let res = client.check_hash(&rec.sha256).await?;
    state.storage.update_vt_result(id, &res)?;
    let updated = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan disappeared"))?;
    state.emit(DashboardEvent::ScanUpdated(updated.clone()));
    Ok(updated)
}

pub async fn execute_quarantine_for_scan(state: &AppState, id: i64) -> anyhow::Result<ScanRecord> {
    let rec = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan {} not found", id))?;
    if rec.quarantined {
        return Ok(rec);
    }
    let src = PathBuf::from(&rec.file_path);
    if !src.is_file() {
        anyhow::bail!("Source file '{}' no longer exists", src.display());
    }
    std::fs::create_dir_all(&state.quarantine_dir)?;
    let safe_name: String = rec
        .file_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let dest = state
        .quarantine_dir
        .join(format!("{}_{}.quarantined", Uuid::new_v4(), safe_name));
    move_file_safely(&src, &dest)?;
    let dest_str = dest.to_string_lossy().to_string();
    state.storage.mark_quarantined(id, &dest_str)?;
    let updated = state
        .storage
        .get_scan(id)?
        .ok_or_else(|| anyhow::anyhow!("Scan disappeared"))?;
    state.emit(DashboardEvent::ScanUpdated(updated.clone()));
    Ok(updated)
}

fn effective_existing_path(rec: &ScanRecord) -> Option<PathBuf> {
    if rec.deleted {
        return None;
    }
    if rec.quarantined {
        let qp = rec.quarantine_path.as_deref().map(PathBuf::from)?;
        return qp.is_file().then_some(qp);
    }
    let fp = PathBuf::from(&rec.file_path);
    fp.is_file().then_some(fp)
}

fn move_file_safely(src: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(src, dest)?;
            std::fs::remove_file(src)
        }
    }
}

fn internal_err<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn bad_or_internal_err<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    let msg = e.to_string();
    if msg.contains("API key") {
        (StatusCode::BAD_REQUEST, msg)
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}
