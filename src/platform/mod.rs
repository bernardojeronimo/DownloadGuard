#[cfg(windows)]
pub mod windows;
#[cfg(not(windows))]
pub mod linux;

use crate::storage::ScanRecord;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// Parsed action from a `downloadguard://<action>/<id>` toast protocol callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "scan_id")]
pub enum UriAction {
    ShowWindow,
    OpenReport(i64),
    ScanClamAv(i64),
    CheckVirusTotal(i64),
    Quarantine(i64),
}

/// Strictly parses `downloadguard://<action>/<id>` URIs and rejects malformed or injected payloads.
pub fn parse_protocol_uri(uri: &str) -> Result<UriAction> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("downloadguard://")
        .ok_or_else(|| anyhow::anyhow!("Invalid protocol scheme (expected downloadguard://)"))?;

    let clean = rest.trim_end_matches('/');
    if clean.eq_ignore_ascii_case("show") {
        return Ok(UriAction::ShowWindow);
    }

    let (action, id_str) = clean
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("Missing action or scan ID in URI"))?;

    if id_str.is_empty() || !id_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("Invalid scan ID '{}' in protocol URI", id_str);
    }
    let scan_id: i64 = id_str.parse()?;
    if scan_id <= 0 {
        bail!("Scan ID must be positive");
    }

    match action.to_ascii_lowercase().as_str() {
        "open" => Ok(UriAction::OpenReport(scan_id)),
        "clamav" => Ok(UriAction::ScanClamAv(scan_id)),
        "vt" => Ok(UriAction::CheckVirusTotal(scan_id)),
        "quarantine" => Ok(UriAction::Quarantine(scan_id)),
        other => bail!("Unsupported protocol action '{}'", other),
    }
}

pub fn ensure_integration_registered(exe_path: &Path) {
    #[cfg(windows)]
    {
        if let Err(e) = windows::ensure_start_menu_shortcut(exe_path) {
            tracing::warn!("Failed to ensure Start Menu shortcut: {}", e);
        }
        if let Err(e) = windows::register_protocol_handler(exe_path) {
            tracing::warn!("Failed to register downloadguard:// protocol handler: {}", e);
        }
    }
    #[cfg(not(windows))]
    {
        linux::ensure_integration_registered(exe_path);
    }
}

pub fn notify_scan_result(record: &ScanRecord) {
    #[cfg(windows)]
    {
        if let Err(e) = windows::notify_scan_toast(record) {
            tracing::debug!("Toast notification unavailable: {}", e);
        }
    }
    #[cfg(not(windows))]
    {
        linux::notify_scan_result(record);
    }
}

pub fn notify_followup(scan_id: i64, title: &str, body: &str) {
    #[cfg(windows)]
    {
        if let Err(e) = windows::notify_followup_toast(scan_id, title, body) {
            tracing::debug!("Follow-up toast notification unavailable: {}", e);
        }
    }
    #[cfg(not(windows))]
    {
        linux::notify_followup(scan_id, title, body);
    }
}

pub fn open_url_in_browser(url: &str) {
    #[cfg(windows)]
    windows::open_url_in_browser(url);
    #[cfg(not(windows))]
    linux::open_url_in_browser(url);
}

pub fn pick_folder_dialog() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        windows::pick_folder_dialog()
    }
    #[cfg(not(windows))]
    {
        linux::pick_folder_dialog()
    }
}

pub fn pick_file_dialog() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        windows::pick_file_dialog()
    }
    #[cfg(not(windows))]
    {
        linux::pick_file_dialog()
    }
}

pub fn render_app_icon_rgba(size: usize) -> Vec<u8> {
    #[cfg(windows)]
    {
        windows::render_app_icon_rgba(size)
    }
    #[cfg(not(windows))]
    {
        vec![0u8; size * size * 4]
    }
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        windows::is_autostart_enabled()
    }
    #[cfg(not(windows))]
    {
        linux::is_autostart_enabled()
    }
}

pub fn set_autostart(enabled: bool, exe_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows::set_autostart(enabled, exe_path)
    }
    #[cfg(not(windows))]
    {
        linux::set_autostart(enabled, exe_path)
    }
}

pub fn attach_parent_console_if_cli() {
    #[cfg(windows)]
    windows::attach_parent_console_if_cli();
}

pub fn with_low_priority_io<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(windows)]
    {
        windows::with_low_priority_io(f)
    }
    #[cfg(not(windows))]
    {
        f()
    }
}

pub fn trim_working_set() {
    #[cfg(windows)]
    windows::trim_working_set();
}

pub fn find_window_by_title(title: &str) -> isize {
    #[cfg(windows)]
    {
        windows::find_window_by_title(title)
    }
    #[cfg(not(windows))]
    {
        let _ = title;
        0
    }
}

pub fn show_and_focus_window(hwnd: isize) {
    #[cfg(windows)]
    windows::show_and_focus_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

pub fn hide_window_to_tray(hwnd: isize) {
    #[cfg(windows)]
    windows::hide_window_to_tray(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

pub fn post_close_window(hwnd: isize) {
    #[cfg(windows)]
    windows::post_close_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

pub fn open_in_explorer(path: &Path) {
    #[cfg(windows)]
    windows::open_in_explorer(path);
    #[cfg(not(windows))]
    if let Some(parent) = path.parent() {
        let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
    }
}

pub fn run_tray_loop(
    dashboard_url: String,
    paused: Arc<AtomicBool>,
    exe_path: std::path::PathBuf,
    on_quit: Box<dyn FnOnce() + Send>,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows::run_tray_loop(dashboard_url, paused, exe_path, on_quit)
    }
    #[cfg(not(windows))]
    {
        linux::run_tray_loop(dashboard_url, paused, exe_path, on_quit)
    }
}
