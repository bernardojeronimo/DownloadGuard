use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use download_guard::analyzers;
use download_guard::analyzers::common::Verdict;
use download_guard::config::{AppConfig, DaemonState};
#[cfg(all(windows, feature = "gui"))]
use download_guard::gui;
use download_guard::integrations::clamav::run_clamav_scan;
use download_guard::integrations::virustotal::{load_api_key, VirusTotalClient};
use download_guard::platform::{self, parse_protocol_uri, UriAction};
use download_guard::storage::Storage;
use download_guard::watcher::{self, AppState, DashboardEvent, GuiCommand};
use download_guard::web::build_router;
use rand::rngs::OsRng;
use rand::RngCore;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "download-guard",
    version,
    about = "DownloadGuard — Native Windows Download & Folder Security Scanner"
)]
struct Cli {
    /// Run headless HTTP-only mode without the native desktop window or tray icon
    #[arg(long)]
    no_tray: bool,

    /// Start silently in the system tray without showing the desktop window
    #[arg(long)]
    minimized: bool,

    /// Localhost IPC / headless dashboard HTTP port
    #[arg(long)]
    port: Option<u16>,

    /// Directory to watch for newly downloaded or added files
    #[arg(long)]
    watch: Option<PathBuf>,

    /// Handle a downloadguard:// toast protocol callback and exit
    #[arg(long)]
    handle_uri: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run offline static analysis once on a file or folder from the terminal
    Scan {
        /// File or directory to inspect
        target: PathBuf,
        /// When scanning a folder, inspect only top-level files (skip subdirectories)
        #[arg(long)]
        no_recursive: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Also run local ClamAV on scanned file(s) (opt-in)
        #[arg(long)]
        clamav: bool,
        /// Also query VirusTotal by SHA-256 hash only (opt-in)
        #[arg(long)]
        vt_hash: bool,
    },
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?,
    );

    // Fast-path: handle Windows Toast protocol URI callback and exit immediately
    if let Some(uri) = cli.handle_uri.as_deref() {
        return rt.block_on(handle_uri_command(uri));
    }

    // One-shot CLI scan subcommand (file or folder)
    if let Some(Commands::Scan {
        target,
        no_recursive,
        json,
        clamav,
        vt_hash,
    }) = cli.command
    {
        return rt.block_on(run_cli_scan(&target, !no_recursive, json, clamav, vt_hash));
    }

    // Background daemon / native desktop GUI mode
    if !cli.no_tray {
        platform::detach_console_if_standalone();
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut cfg = AppConfig::default_with_overrides(cli.watch.clone(), cli.port);
    cfg.ensure_dirs()?;

    let addr: SocketAddr = ([127, 0, 0, 1], cfg.port).into();
    let listener = match rt.block_on(tokio::net::TcpListener::bind(addr)) {
        Ok(l) => l,
        Err(bind_err) => {
            // Single-instance behavior: wake and focus the already-running native desktop window
            if let Ok(existing) = DaemonState::load(&cfg.daemon_state_path()) {
                let _ = rt.block_on(send_action_to_daemon(&existing, UriAction::ShowWindow));
                return Ok(());
            }
            return Err(bind_err)
                .with_context(|| format!("Failed to bind localhost IPC on {}", addr));
        }
    };
    let bound_port = listener.local_addr()?.port();

    let storage = Storage::open(&cfg.db_path())?;
    if cli.watch.is_none() {
        if let Ok(Some(saved_watch)) = storage.get_setting("watch_dir") {
            if !saved_watch.trim().is_empty() {
                cfg.watch_dir = PathBuf::from(saved_watch);
            }
        }
    }
    if let Ok(Some(saved_clam)) = storage.get_setting("clamav_path") {
        if !saved_clam.trim().is_empty() {
            cfg.clamav_path = Some(saved_clam);
        }
    }

    let headless_only = cli.no_tray || !cfg!(all(windows, feature = "gui"));

    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("download-guard.exe"));
    if !headless_only {
        platform::ensure_integration_registered(&exe_path);
    }

    let (events_tx, _) = broadcast::channel::<DashboardEvent>(256);
    let (watch_cmd_tx, watch_cmd_rx) = mpsc::unbounded_channel::<PathBuf>();
    let (gui_cmd_tx, _gui_cmd_rx) = mpsc::unbounded_channel::<GuiCommand>();
    let session_token = generate_session_token();
    let paused = Arc::new(AtomicBool::new(false));

    let state = AppState {
        storage,
        events: events_tx,
        paused: paused.clone(),
        watch_dir: Arc::new(Mutex::new(cfg.watch_dir.clone())),
        watch_cmd_tx: Some(watch_cmd_tx),
        gui_cmd_tx: (!headless_only).then_some(gui_cmd_tx),
        quarantine_dir: cfg.quarantine_dir.clone(),
        clamav_path: Arc::new(Mutex::new(cfg.clamav_path.clone())),
        exe_path: exe_path.clone(),
        session_token: session_token.clone(),
        port: bound_port,
    };

    let daemon_meta = DaemonState {
        port: bound_port,
        token: session_token.clone(),
        pid: std::process::id(),
    };
    daemon_meta.save(&cfg.daemon_state_path())?;

    let _watcher_task = {
        let _guard = rt.enter();
        watcher::spawn_watcher(state.clone(), watch_cmd_rx)?
    };
    let router = build_router(state.clone());

    if headless_only {
        let dashboard_url = format!(
            "http://127.0.0.1:{}/?token={}",
            bound_port, session_token
        );
        tracing::info!("Headless mode. Session URL: {}", dashboard_url);
        rt.block_on(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
        })?;
        let _ = std::fs::remove_file(cfg.daemon_state_path());
        return Ok(());
    }

    #[cfg(all(windows, feature = "gui"))]
    {
        // Run localhost IPC / toast-callback Axum server in Tokio worker
        let server_handle = rt.spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                tracing::error!("IPC server error: {}", e);
            }
        });

        // Main thread runs the native Rust eframe/egui desktop app + Windows tray icon
        if cli.minimized {
            platform::trim_working_set();
        }
        let state_path = cfg.daemon_state_path();
        gui::run_desktop_app(
            state,
            rt.clone(),
            cli.minimized,
            _gui_cmd_rx,
            Box::new(move || {
                let _ = std::fs::remove_file(state_path);
                server_handle.abort();
            }),
        )
    }

    #[cfg(not(all(windows, feature = "gui")))]
    {
        unreachable!("headless_only is always true when GUI feature is disabled")
    }
}

async fn send_action_to_daemon(daemon: &DaemonState, action: UriAction) -> Result<()> {
    let url = format!("http://127.0.0.1:{}/api/uri-action", daemon.port);
    let client = reqwest::Client::new();
    let resp = client
        .post(&url)
        .bearer_auth(&daemon.token)
        .json(&action)
        .send()
        .await?;

    if !resp.status().is_success() {
        anyhow::bail!("Daemon rejected URI action with HTTP {}", resp.status());
    }
    Ok(())
}

async fn handle_uri_command(uri: &str) -> Result<()> {
    let action = parse_protocol_uri(uri)?;
    let cfg = AppConfig::default_with_overrides(None, None);
    let daemon = DaemonState::load(&cfg.daemon_state_path()).context(
        "DownloadGuard background daemon is not running; launch download-guard.exe first.",
    )?;
    send_action_to_daemon(&daemon, action).await
}

async fn run_cli_scan(
    target: &Path,
    recursive: bool,
    json: bool,
    clamav: bool,
    vt_hash: bool,
) -> Result<()> {
    let vt_client = if vt_hash {
        let key = load_api_key().context(
            "No VirusTotal API key configured in Windows Credential Manager or VT_API_KEY.",
        )?;
        Some(VirusTotalClient::new(key)?)
    } else {
        None
    };

    if target.is_dir() {
        let (files, truncated) = analyzers::collect_folder_files(target, recursive, 2000)?;
        let mut results = Vec::with_capacity(files.len());
        let (mut clean, mut suspicious, mut malicious) = (0usize, 0usize, 0usize);

        for file in files {
            let Ok(report) = analyzers::analyze_file(&file) else {
                continue;
            };
            match report.verdict {
                Verdict::Clean => clean += 1,
                Verdict::Suspicious => suspicious += 1,
                Verdict::Malicious => malicious += 1,
            }
            let clamav_res = clamav.then(|| run_clamav_scan(&file, None));
            let vt_res = match &vt_client {
                Some(client) => Some(client.check_hash(&report.sha256).await?),
                None => None,
            };
            if !json {
                println!(
                    "[{}] {} (Score {}/100) — {}",
                    report.verdict.as_str(),
                    report.file_path,
                    report.risk_score,
                    report.summary
                );
            }
            results.push(serde_json::json!({
                "report": report,
                "clamav": clamav_res,
                "virustotal": vt_res,
            }));
        }

        if json {
            let payload = serde_json::json!({
                "folder": target.to_string_lossy(),
                "scanned": results.len(),
                "clean": clean,
                "suspicious": suspicious,
                "malicious": malicious,
                "truncated": truncated,
                "results": results,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "\nFolder Summary: {} scanned ({} Clean, {} Suspicious, {} Malicious{})",
                results.len(),
                clean,
                suspicious,
                malicious,
                if truncated { ", truncated at 2000 files" } else { "" }
            );
        }
        return Ok(());
    }

    let report = analyzers::analyze_file(target)?;
    let clamav_res = clamav.then(|| run_clamav_scan(target, None));
    let vt_res = match &vt_client {
        Some(client) => Some(client.check_hash(&report.sha256).await?),
        None => None,
    };

    if json {
        let payload = serde_json::json!({
            "report": report,
            "clamav": clamav_res,
            "virustotal": vt_res,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("File:      {}", report.file_name);
        println!("Type:      {}", report.detected_type);
        println!("Verdict:   {} (Score: {}/100)", report.verdict.as_str(), report.risk_score);
        println!("SHA-256:   {}", report.sha256);
        println!("SHA-512:   {}", report.sha512);
        if let Some(sig) = &report.signature_info {
            println!("Signature: {:?} — {}", sig.status, sig.detail);
        }
        println!("Summary:   {}", report.summary);
        if !report.findings.is_empty() {
            println!("Findings:");
            for f in &report.findings {
                println!("  - [{:?}] {} ({}): {}", f.severity, f.title, f.code, f.detail);
            }
        }
        if let Some(c) = clamav_res {
            println!("ClamAV:    {:?}", c.status);
        }
        if let Some(v) = vt_res {
            println!("VirusTotal:{:?}", v.status);
        }
    }

    Ok(())
}
