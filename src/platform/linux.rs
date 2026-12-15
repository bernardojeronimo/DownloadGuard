use crate::storage::ScanRecord;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub fn ensure_integration_registered(_exe_path: &Path) {}

pub fn notify_scan_result(record: &ScanRecord) {
    let summary = format!("[{}] {}: {}", record.verdict.as_str(), record.file_name, record.summary);
    let _ = Command::new("notify-send")
        .arg("DownloadGuard")
        .arg(summary)
        .spawn();
}

pub fn notify_followup(_scan_id: i64, title: &str, body: &str) {
    let _ = Command::new("notify-send")
        .arg(title)
        .arg(body)
        .spawn();
}

pub fn open_url_in_browser(url: &str) {
    let _ = Command::new("xdg-open").arg(url).spawn();
}

pub fn pick_folder_dialog() -> Option<PathBuf> {
    None
}

pub fn pick_file_dialog() -> Option<PathBuf> {
    None
}

pub fn is_autostart_enabled() -> bool {
    dirs::config_dir()
        .map(|d| d.join("autostart/downloadguard.desktop").exists())
        .unwrap_or(false)
}

pub fn set_autostart(enabled: bool, exe_path: &Path) -> Result<()> {
    let Some(dir) = dirs::config_dir().map(|d| d.join("autostart")) else {
        return Ok(());
    };
    let desktop = dir.join("downloadguard.desktop");
    if enabled {
        std::fs::create_dir_all(&dir)?;
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=DownloadGuard\nExec={} --no-tray\nX-GNOME-Autostart-enabled=true\n",
            exe_path.display()
        );
        std::fs::write(desktop, content)?;
    } else if desktop.exists() {
        std::fs::remove_file(desktop)?;
    }
    Ok(())
}

pub fn run_tray_loop(
    _dashboard_url: String,
    _paused: Arc<AtomicBool>,
    _exe_path: PathBuf,
    on_quit: Box<dyn FnOnce() + Send>,
) -> Result<()> {
    tracing::info!("Linux tray stub active; press Ctrl+C to exit.");
    std::thread::park();
    on_quit();
    Ok(())
}
