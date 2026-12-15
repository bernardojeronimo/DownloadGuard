use crate::analyzers;
use crate::platform;
use crate::storage::{ScanRecord, Storage};
use notify::{EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::{broadcast, mpsc, Semaphore};

const IGNORED_TEMP_EXTENSIONS: &[&str] = &[
    "crdownload",
    "part",
    "tmp",
    "opdownload",
    "download",
    "partial",
    "quarantined",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data")]
pub enum DashboardEvent {
    ScanCompleted(ScanRecord),
    ScanUpdated(ScanRecord),
    ScanRemoved { id: i64 },
}

#[derive(Debug, Clone)]
pub enum GuiCommand {
    ShowWindow(Option<i64>),
    SyncTrayChecks,
    TogglePause,
    ToggleAutostart,
    Quit,
}

/// Shared application state used by the watcher, web server, native GUI, and URI dispatcher.
#[derive(Clone)]
pub struct AppState {
    pub storage: Storage,
    pub events: broadcast::Sender<DashboardEvent>,
    pub paused: Arc<AtomicBool>,
    pub watch_dir: Arc<Mutex<PathBuf>>,
    pub watch_cmd_tx: Option<mpsc::UnboundedSender<PathBuf>>,
    pub gui_cmd_tx: Option<mpsc::UnboundedSender<GuiCommand>>,
    pub quarantine_dir: PathBuf,
    pub clamav_path: Arc<Mutex<Option<String>>>,
    pub exe_path: PathBuf,
    pub session_token: String,
    pub port: u16,
}

impl AppState {
    pub fn emit(&self, ev: DashboardEvent) {
        let _ = self.events.send(ev);
    }
}

/// Returns true if the filename is an incomplete browser download, Office lock file, or quarantined artifact.
pub fn is_temp_or_ignored(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    if name.starts_with("~$") || name.starts_with('.') {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    IGNORED_TEMP_EXTENSIONS.contains(&ext.as_str())
}

/// Waits until a newly downloaded file stops changing size and can be opened cleanly (up to 10s).
async fn wait_for_file_settle(path: &Path) -> bool {
    let mut prev_len: Option<u64> = None;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let Ok(meta) = tokio::fs::metadata(path).await else {
            continue;
        };
        if !meta.is_file() {
            return false;
        }
        let len = meta.len();
        let readable = OpenOptions::new().read(true).open(path).is_ok();
        if readable && Some(len) == prev_len && len > 0 {
            return true;
        }
        // Allow zero-byte files only after one stable confirmation
        if readable && Some(0) == prev_len && len == 0 {
            return true;
        }
        prev_len = Some(len);
    }
    OpenOptions::new().read(true).open(path).is_ok()
}

/// Spawns the background filesystem watcher with live folder hot-reloading and bounded concurrency (`Semaphore(4)`).
pub fn spawn_watcher(
    state: AppState,
    mut watch_cmd_rx: mpsc::UnboundedReceiver<PathBuf>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let mut current_watch = state.watch_dir.lock().unwrap().clone();
    std::fs::create_dir_all(&current_watch)?;

    let (tx, mut rx) = mpsc::unbounded_channel::<PathBuf>();

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(event) = res else {
            return;
        };
        let relevant = matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_));
        if !relevant {
            return;
        }
        for p in event.paths {
            let _ = tx.send(p);
        }
    })?;

    watcher.watch(&current_watch, RecursiveMode::NonRecursive)?;
    tracing::info!("Watching directory: {}", current_watch.display());

    // Keep watcher owned by a small management task so Settings changes hot-reload the watched path live
    let watcher_task = tokio::spawn(async move {
        let _watcher_guard = watcher;
        let mut w = _watcher_guard;
        while let Some(new_dir) = watch_cmd_rx.recv().await {
            if new_dir == current_watch {
                continue;
            }
            if let Err(e) = std::fs::create_dir_all(&new_dir) {
                tracing::warn!("Could not create watch directory {}: {}", new_dir.display(), e);
                continue;
            }
            let _ = w.unwatch(&current_watch);
            match w.watch(&new_dir, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    tracing::info!("Switched watched directory to: {}", new_dir.display());
                    current_watch = new_dir;
                }
                Err(e) => {
                    tracing::error!("Failed to watch {}: {}", new_dir.display(), e);
                    let _ = w.watch(&current_watch, RecursiveMode::NonRecursive);
                }
            }
        }
    });

    type RecentEventMap = HashMap<PathBuf, (u64, Option<SystemTime>, std::time::Instant)>;
    let sem = Arc::new(Semaphore::new(2));
    let recent_events: Arc<Mutex<RecentEventMap>> = Arc::new(Mutex::new(HashMap::new()));

    tokio::spawn(async move {
        while let Some(path) = rx.recv().await {
            if state.paused.load(Ordering::Relaxed) || is_temp_or_ignored(&path) {
                continue;
            }
            // Deduplicate rapid Create+Modify bursts for the same path
            {
                let mut map = recent_events.lock().unwrap();
                let now = std::time::Instant::now();
                map.retain(|_, (_, _, t)| now.duration_since(*t) < Duration::from_secs(10));
                if let Some((_, _, last)) = map.get(&path) {
                    if now.duration_since(*last) < Duration::from_millis(800) {
                        continue;
                    }
                }
                map.insert(path.clone(), (0, None, now));
            }

            let permit = match sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if !wait_for_file_settle(&path).await {
                    return;
                }
                if is_temp_or_ignored(&path) || !path.is_file() {
                    return;
                }
                let scan_path = path.clone();
                let report = match tokio::task::spawn_blocking(move || {
                    analyzers::analyze_file(&scan_path)
                })
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        tracing::warn!("Static analysis skipped for {}: {}", path.display(), e);
                        return;
                    }
                    Err(e) => {
                        tracing::error!("Analyzer task panicked: {}", e);
                        return;
                    }
                };

                // Hash-level deduplication within 5 seconds
                if st
                    .storage
                    .recent_hash_seen(&report.sha256, &report.file_path, 5)
                    .unwrap_or(false)
                {
                    return;
                }

                match st.storage.insert_scan(&report) {
                    Ok(record) => {
                        st.emit(DashboardEvent::ScanCompleted(record.clone()));
                        platform::notify_scan_result(&record);
                        platform::trim_working_set();
                    }
                    Err(e) => tracing::error!("Failed to store scan record: {}", e),
                }
            });
        }
    });

    Ok(watcher_task)
}
