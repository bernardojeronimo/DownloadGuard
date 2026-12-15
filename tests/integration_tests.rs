use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use download_guard::analyzers::analyze_file;
use download_guard::analyzers::common::Verdict;
use download_guard::integrations::clamav::{parse_clamav_output, ClamAvStatus};
use download_guard::integrations::virustotal::{VirusTotalClient, VirusTotalStatus};
use download_guard::platform::{parse_protocol_uri, UriAction};
use download_guard::storage::Storage;
use download_guard::watcher::{AppState, DashboardEvent};
use download_guard::web::build_router;
use http_body_util::BodyExt;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::sync::broadcast;
use tower::ServiceExt;

#[test]
fn clamav_output_parser_handles_clean_infected_and_error() {
    let clean = parse_clamav_output(0, "C:\\Downloads\\doc.pdf: OK\n", "");
    assert_eq!(clean.status, ClamAvStatus::Clean);
    assert!(clean.signature.is_none());

    let infected = parse_clamav_output(
        1,
        "C:\\Downloads\\eicar.txt: Win.Test.EICAR_HDB-1 FOUND\n",
        "",
    );
    assert_eq!(
        infected.status,
        ClamAvStatus::Infected("Win.Test.EICAR_HDB-1".to_string())
    );
    assert_eq!(infected.signature.as_deref(), Some("Win.Test.EICAR_HDB-1"));

    let err = parse_clamav_output(2, "", "LibClamAV Error: No database files found");
    assert!(matches!(err.status, ClamAvStatus::Error(_)));
}

#[test]
fn uri_protocol_parser_validates_strictly() {
    assert_eq!(
        parse_protocol_uri("downloadguard://show").unwrap(),
        UriAction::ShowWindow
    );
    assert_eq!(
        parse_protocol_uri("downloadguard://open/42").unwrap(),
        UriAction::OpenReport(42)
    );
    assert_eq!(
        parse_protocol_uri("downloadguard://clamav/7/").unwrap(),
        UriAction::ScanClamAv(7)
    );
    assert_eq!(
        parse_protocol_uri("downloadguard://vt/9").unwrap(),
        UriAction::CheckVirusTotal(9)
    );
    assert_eq!(
        parse_protocol_uri("downloadguard://quarantine/3").unwrap(),
        UriAction::Quarantine(3)
    );

    assert!(parse_protocol_uri("http://open/1").is_err());
    assert!(parse_protocol_uri("downloadguard://open/../../1").is_err());
    assert!(parse_protocol_uri("downloadguard://open/0").is_err());
    assert!(parse_protocol_uri("downloadguard://unknown/5").is_err());
    assert!(parse_protocol_uri("downloadguard://open/5;calc.exe").is_err());
}

#[test]
fn sqlite_storage_roundtrip() {
    let dir = tempdir().unwrap();
    let sample = dir.path().join("hello.txt");
    std::fs::write(&sample, b"hello world").unwrap();

    let report = analyze_file(&sample).unwrap();
    assert_eq!(report.verdict, Verdict::Clean);

    let storage = Storage::open_in_memory().unwrap();
    let rec = storage.insert_scan(&report).unwrap();
    assert_eq!(rec.file_name, "hello.txt");
    assert!(!rec.sha512.is_empty());

    let list = storage.list_scans(Some("Clean"), Some("hello"), 50).unwrap();
    assert_eq!(list.len(), 1);

    storage.set_setting("watch_dir", "C:\\Downloads").unwrap();
    assert_eq!(
        storage.get_setting("watch_dir").unwrap().as_deref(),
        Some("C:\\Downloads")
    );

    let removed = storage.clear_history().unwrap();
    assert_eq!(removed, 1);
    assert!(storage.list_scans(None, None, 50).unwrap().is_empty());
}

#[tokio::test]
async fn virustotal_mock_server_enforces_hash_only_and_upload_confirmation() {
    #[derive(Clone, Default)]
    struct MockState {
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }

    async fn mock_get_file(
        State(st): State<MockState>,
        AxumPath(hash): AxumPath<String>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<serde_json::Value>) {
        assert!(headers.get("x-apikey").is_some(), "Missing x-apikey header");
        st.calls
            .lock()
            .unwrap()
            .push(("GET".to_string(), format!("/api/v3/files/{}", hash)));

        if hash == "a".repeat(64) {
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "data": { "attributes": { "last_analysis_stats": {
                        "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10
                    }}}
                })),
            )
        } else if hash == "b".repeat(64) {
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "data": { "attributes": { "last_analysis_stats": {
                        "malicious": 45, "suspicious": 3, "harmless": 5, "undetected": 12
                    }}}
                })),
            )
        } else {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": { "code": "NotFoundError" } })),
            )
        }
    }

    async fn mock_post_file(
        State(st): State<MockState>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        st.calls
            .lock()
            .unwrap()
            .push(("POST".to_string(), "/api/v3/files".to_string()));
        (
            StatusCode::OK,
            Json(serde_json::json!({ "data": { "id": "analysis-123" } })),
        )
    }

    let mock_state = MockState::default();
    let app = Router::new()
        .route("/api/v3/files/{hash}", get(mock_get_file))
        .route("/api/v3/files", post(mock_post_file))
        .with_state(mock_state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = VirusTotalClient::with_base_url(format!("http://{}", addr), "test-key").unwrap();

    // 1. Clean 200
    let clean_res = client.check_hash(&"a".repeat(64)).await.unwrap();
    assert!(matches!(
        clean_res.status,
        VirusTotalStatus::Found { ref stats, .. } if stats.malicious == 0 && stats.harmless == 60
    ));

    // 2. Malicious 200
    let mal_res = client.check_hash(&"b".repeat(64)).await.unwrap();
    assert!(matches!(
        mal_res.status,
        VirusTotalStatus::Found { ref stats, .. } if stats.malicious == 45
    ));

    // 3. 404 NotFound
    let nf_res = client.check_hash(&"c".repeat(64)).await.unwrap();
    assert_eq!(nf_res.status, VirusTotalStatus::NotFound);

    // Confirm check_hash NEVER called POST /api/v3/files
    {
        let calls = mock_state.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls.iter().all(|(m, p)| m == "GET" && p.starts_with("/api/v3/files/")));
    }

    // 4. upload_file MUST refuse when explicit_user_confirmed == false (0 network calls)
    let dir = tempdir().unwrap();
    let fpath = dir.path().join("secret.pdf");
    std::fs::write(&fpath, b"%PDF-1.7 confidential").unwrap();
    assert!(client.upload_file(&fpath, false).await.is_err());
    assert_eq!(mock_state.calls.lock().unwrap().len(), 3);

    // 5. upload_file succeeds ONLY when explicit_user_confirmed == true
    let up = client.upload_file(&fpath, true).await.unwrap();
    assert_eq!(up.analysis_id, "analysis-123");
    assert_eq!(mock_state.calls.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn web_server_enforces_auth_security_headers_xss_escaping_and_quarantine() {
    let dir = tempdir().unwrap();
    let watch_dir = dir.path().join("downloads");
    let quarantine_dir = dir.path().join("quarantine");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&quarantine_dir).unwrap();

    // Record with <script> XSS attempt in file_name & real file on disk for quarantine/restore
    let real_file = watch_dir.join("quarantine_target.txt");
    std::fs::write(&real_file, b"hello benign").unwrap();
    let mut report = analyze_file(&real_file).unwrap();
    report.file_name = "<script>alert(1)</script>.txt".to_string();

    let storage = Storage::open_in_memory().unwrap();
    let rec = storage.insert_scan(&report).unwrap();
    let (events, _) = broadcast::channel::<DashboardEvent>(32);

    let state = AppState {
        storage,
        events,
        paused: Arc::new(AtomicBool::new(false)),
        watch_dir: Arc::new(Mutex::new(watch_dir.clone())),
        watch_cmd_tx: None,
        gui_cmd_tx: None,
        quarantine_dir: quarantine_dir.clone(),
        clamav_path: Arc::new(Mutex::new(None)),
        exe_path: PathBuf::from("download-guard.exe"),
        session_token: "secret-session-token-12345".to_string(),
        port: 17432,
    };

    let app = build_router(state);

    // 1. Unauthorized API request must be rejected with 401
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scans")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Authorized API request returns 200 and strict security headers
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scans")
                .header("Authorization", "Bearer secret-session-token-12345")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    assert_eq!(
        auth_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(auth_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(auth_resp.headers().get("content-security-policy").is_some());

    // 3. Server-rendered /report/{id} escapes XSS filename properly
    let report_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/report/{}?token=secret-session-token-12345", rec.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(report_resp.status(), StatusCode::OK);
    let body_bytes = report_resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body_bytes);
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.txt"));
    assert!(!html.contains("<script>alert(1)</script>"));

    // 4. Quarantine & SHA-256 verified restore
    let q_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/scans/{}/quarantine", rec.id))
                .header("Authorization", "Bearer secret-session-token-12345")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(q_resp.status(), StatusCode::OK);
    assert!(!real_file.exists());

    let r_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/scans/{}/restore", rec.id))
                .header("Authorization", "Bearer secret-session-token-12345")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_resp.status(), StatusCode::OK);
    assert!(real_file.exists());
}

#[tokio::test]
async fn scan_folder_endpoint_scans_nested_directory() {
    let dir = tempdir().unwrap();
    let target_dir = dir.path().join("custom_folder");
    let nested_dir = target_dir.join("nested");
    std::fs::create_dir_all(&nested_dir).unwrap();

    std::fs::write(target_dir.join("clean.txt"), b"benign readme").unwrap();
    std::fs::write(
        nested_dir.join("bad.svg"),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
    )
    .unwrap();
    std::fs::write(nested_dir.join("fake.txt"), b"MZ\x90\x00\x03\x00disguised").unwrap();

    let storage = Storage::open_in_memory().unwrap();
    let (events, _) = broadcast::channel::<DashboardEvent>(32);

    let state = AppState {
        storage: storage.clone(),
        events,
        paused: Arc::new(AtomicBool::new(false)),
        watch_dir: Arc::new(Mutex::new(dir.path().to_path_buf())),
        watch_cmd_tx: None,
        gui_cmd_tx: None,
        quarantine_dir: dir.path().join("quarantine"),
        clamav_path: Arc::new(Mutex::new(None)),
        exe_path: PathBuf::from("download-guard.exe"),
        session_token: "folder-token".to_string(),
        port: 17432,
    };

    let app = build_router(state);
    let body = serde_json::json!({
        "path": target_dir.to_string_lossy(),
        "recursive": true
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan-folder")
                .header("Authorization", "Bearer folder-token")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let summary: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(summary["scanned"], 3);
    assert_eq!(summary["clean"], 1);
    assert_eq!(summary["suspicious"], 1);
    assert_eq!(summary["malicious"], 1);

    let stored = storage.list_scans(None, None, 50).unwrap();
    assert_eq!(stored.len(), 3);

    // Re-scanning an unchanged folder should hit the incremental cache (zero duplicate DB rows)
    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan-folder")
                .header("Authorization", "Bearer folder-token")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let summary2: serde_json::Value = serde_json::from_slice(
        &resp2.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(summary2["scanned"], 3);
    assert_eq!(summary2["clean"], 1);
    assert_eq!(summary2["suspicious"], 1);
    assert_eq!(summary2["malicious"], 1);
    assert_eq!(storage.list_scans(None, None, 50).unwrap().len(), 3);
}
