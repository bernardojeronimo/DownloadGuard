mod theme;
mod views;

use crate::integrations::clamav::ClamAvStatus;
use crate::integrations::virustotal::{has_api_key, VirusTotalStatus};
use crate::platform;
use crate::storage::ScanRecord;
use crate::watcher::{AppState, DashboardEvent, GuiCommand};
use crate::web::{
    execute_clamav_for_scan, execute_delete_for_scan, execute_quarantine_for_scan,
    execute_restore_for_scan, execute_scan_file, execute_scan_folder, execute_vt_hash_for_scan,
    execute_vt_upload_for_scan,
};
use eframe::egui::{self, ColorImage, Margin, RichText, Stroke, TextureHandle, TextureOptions};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{mpsc, Arc};
use theme::{apply_minimal_theme, Palette};
use tokio::runtime::Runtime;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const WINDOW_TITLE: &str = "DownloadGuard";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Dashboard,
    ScanNow,
    Quarantine,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VerdictFilter {
    All,
    Malicious,
    Suspicious,
    Clean,
}

pub enum UiAsyncEvent {
    StatusMessage(String),
    SelectScan(i64),
    RefreshAll,
}

pub enum PendingConfirm {
    Quarantine { id: i64, name: String },
    Delete { id: i64, name: String },
    VtUpload { id: i64, name: String, sha256: String },
    ClearHistory,
}

pub fn run_desktop_app(
    state: AppState,
    rt: Arc<Runtime>,
    start_minimized: bool,
    mut gui_cmd_rx: tokio::sync::mpsc::UnboundedReceiver<GuiCommand>,
    on_quit: Box<dyn FnOnce() + Send>,
) -> anyhow::Result<()> {
    let icon_rgba = platform::render_app_icon_rgba(32);
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(WINDOW_TITLE)
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([860.0, 540.0])
            .with_visible(!start_minimized)
            .with_icon(Arc::new(egui::IconData {
                rgba: icon_rgba.clone(),
                width: 32,
                height: 32,
            })),
        ..Default::default()
    };

    let run_res = eframe::run_native(
        WINDOW_TITLE,
        native_options,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            apply_minimal_theme(&ctx, true);

            let img = ColorImage::from_rgba_unmultiplied([32, 32], &icon_rgba);
            let logo_tex = ctx.load_texture("dg_logo", img, TextureOptions::LINEAR);

            let (ui_cmd_tx, ui_cmd_rx) = mpsc::channel::<GuiCommand>();
            let (ui_async_tx, ui_async_rx) = mpsc::channel::<UiAsyncEvent>();
            let hwnd_atomic = Arc::new(AtomicIsize::new(platform::find_window_by_title(
                WINDOW_TITLE,
            )));
            let force_quit = Arc::new(AtomicBool::new(false));

            // System tray menu
            let menu = Menu::new();
            let item_open = MenuItem::new("Open DownloadGuard", true, None);
            let item_pause = CheckMenuItem::new(
                "Pause Watcher",
                true,
                state.paused.load(Ordering::Relaxed),
                None,
            );
            let item_autostart = CheckMenuItem::new(
                "Start with Windows",
                true,
                platform::is_autostart_enabled(),
                None,
            );
            let item_quit = MenuItem::new("Quit DownloadGuard", true, None);

            let _ = menu.append_items(&[
                &item_open,
                &item_pause,
                &item_autostart,
                &PredefinedMenuItem::separator(),
                &item_quit,
            ]);

            let open_id = item_open.id().as_ref().to_string();
            let pause_id = item_pause.id().as_ref().to_string();
            let auto_id = item_autostart.id().as_ref().to_string();
            let quit_id = item_quit.id().as_ref().to_string();

            #[cfg(windows)]
            let tray_icon = platform::windows::build_shield_icon()
                .ok()
                .and_then(|icon| {
                    TrayIconBuilder::new()
                        .with_menu(Box::new(menu))
                        .with_tooltip("DownloadGuard — Active Download & Folder Security Scanner")
                        .with_icon(icon)
                        .build()
                        .ok()
                });
            #[cfg(not(windows))]
            let tray_icon: Option<TrayIcon> = None;

            // Relay tokio commands (Toast callbacks / single-instance wakeup) to HWND & egui
            let relay_ctx = ctx.clone();
            let relay_tx = ui_cmd_tx.clone();
            let relay_hwnd = hwnd_atomic.clone();
            let relay_quit = force_quit.clone();
            let mut events_rx = state.events.subscribe();
            rt.spawn(async move {
                for _ in 0..10 {
                    if relay_hwnd.load(Ordering::Relaxed) != 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    let h = platform::find_window_by_title(WINDOW_TITLE);
                    if h != 0 {
                        relay_hwnd.store(h, Ordering::Relaxed);
                        break;
                    }
                }

                loop {
                    tokio::select! {
                        Some(cmd) = gui_cmd_rx.recv() => {
                            let h = resolve_hwnd(&relay_hwnd);
                            match cmd {
                                GuiCommand::ShowWindow(_) => wake_window(h, &relay_ctx),
                                GuiCommand::Quit => quit_window(h, &relay_quit, &relay_ctx),
                                _ => {}
                            }
                            let _ = relay_tx.send(cmd);
                            relay_ctx.request_repaint();
                        }
                        Ok(_ev) = events_rx.recv() => {
                            relay_ctx.request_repaint();
                        }
                        else => break,
                    }
                }
            });

            // Poll tray icon left-clicks & tray menu events even while hidden
            let tray_ctx = ctx;
            let tray_tx = ui_cmd_tx;
            let tray_hwnd = hwnd_atomic.clone();
            let tray_quit = force_quit.clone();
            let tray_paused = state.paused.clone();
            let tray_exe = state.exe_path.clone();
            std::thread::spawn(move || loop {
                while let Ok(tray_ev) = TrayIconEvent::receiver().try_recv() {
                    if matches!(
                        tray_ev,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    ) {
                        let h = resolve_hwnd(&tray_hwnd);
                        wake_window(h, &tray_ctx);
                        let _ = tray_tx.send(GuiCommand::ShowWindow(None));
                    }
                }

                while let Ok(menu_ev) = MenuEvent::receiver().try_recv() {
                    let id = menu_ev.id().as_ref();
                    let h = resolve_hwnd(&tray_hwnd);
                    if id == open_id {
                        wake_window(h, &tray_ctx);
                        let _ = tray_tx.send(GuiCommand::ShowWindow(None));
                    } else if id == pause_id {
                        let next = !tray_paused.load(Ordering::Relaxed);
                        tray_paused.store(next, Ordering::Relaxed);
                        let _ = tray_tx.send(GuiCommand::SyncTrayChecks);
                        tray_ctx.request_repaint();
                    } else if id == auto_id {
                        let target = !platform::is_autostart_enabled();
                        let _ = platform::set_autostart(target, &tray_exe);
                        let _ = tray_tx.send(GuiCommand::SyncTrayChecks);
                        tray_ctx.request_repaint();
                    } else if id == quit_id {
                        let _ = tray_tx.send(GuiCommand::Quit);
                        quit_window(h, &tray_quit, &tray_ctx);
                    }
                }

                std::thread::sleep(std::time::Duration::from_millis(35));
            });

            Ok(Box::new(DownloadGuardApp::new(
                state,
                rt,
                logo_tex,
                hwnd_atomic,
                force_quit,
                ui_cmd_rx,
                ui_async_tx,
                ui_async_rx,
                tray_icon,
                item_pause,
                item_autostart,
            )))
        }),
    );

    on_quit();
    run_res.map_err(|e| anyhow::anyhow!("Desktop UI error: {}", e))
}

fn resolve_hwnd(hwnd_atomic: &Arc<AtomicIsize>) -> isize {
    let cur = hwnd_atomic.load(Ordering::Relaxed);
    if cur != 0 {
        return cur;
    }
    let found = platform::find_window_by_title(WINDOW_TITLE);
    if found != 0 {
        hwnd_atomic.store(found, Ordering::Relaxed);
    }
    found
}

fn wake_window(hwnd: isize, ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    platform::show_and_focus_window(hwnd);
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
}

fn quit_window(hwnd: isize, force_quit: &Arc<AtomicBool>, ctx: &egui::Context) {
    force_quit.store(true, Ordering::SeqCst);
    platform::show_and_focus_window(hwnd);
    platform::post_close_window(hwnd);
    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    ctx.request_repaint();
}

pub struct DownloadGuardApp {
    pub state: AppState,
    pub rt: Arc<Runtime>,
    pub logo_tex: TextureHandle,
    pub hwnd_atomic: Arc<AtomicIsize>,
    pub force_quit: Arc<AtomicBool>,
    pub ui_cmd_rx: mpsc::Receiver<GuiCommand>,
    pub ui_async_tx: mpsc::Sender<UiAsyncEvent>,
    pub ui_async_rx: mpsc::Receiver<UiAsyncEvent>,
    pub events_rx: tokio::sync::broadcast::Receiver<DashboardEvent>,
    pub _tray_icon: Option<TrayIcon>,
    pub item_pause: CheckMenuItem,
    pub item_autostart: CheckMenuItem,

    pub active_tab: ActiveTab,
    pub scans: Vec<ScanRecord>,
    pub selected_id: Option<i64>,
    pub filter_verdict: VerdictFilter,
    pub search_query: String,
    pub folder_path: String,
    pub folder_recursive: bool,
    pub status_banner: String,
    pub dark_mode: bool,

    pub set_watch_dir: String,
    pub set_clamav_path: String,
    pub set_clamav_low_ram: bool,
    pub set_vt_key: String,
    pub set_vt_clear: bool,
    pub set_autostart: bool,
    pub set_vt_configured: bool,
    pub pending_confirm: Option<PendingConfirm>,
}

impl DownloadGuardApp {
    #[allow(clippy::too_many_arguments)]
    fn new(
        state: AppState,
        rt: Arc<Runtime>,
        logo_tex: TextureHandle,
        hwnd_atomic: Arc<AtomicIsize>,
        force_quit: Arc<AtomicBool>,
        ui_cmd_rx: mpsc::Receiver<GuiCommand>,
        ui_async_tx: mpsc::Sender<UiAsyncEvent>,
        ui_async_rx: mpsc::Receiver<UiAsyncEvent>,
        tray_icon: Option<TrayIcon>,
        item_pause: CheckMenuItem,
        item_autostart: CheckMenuItem,
    ) -> Self {
        let events_rx = state.events.subscribe();
        let scans = state.storage.list_scans(None, None, 250).unwrap_or_default();
        let selected_id = scans.first().map(|s| s.id);
        let watch_dir = state.watch_dir.lock().unwrap().to_string_lossy().to_string();
        let clamav_path = state
            .clamav_path
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        let clamav_low_ram = state
            .storage
            .get_setting("clamav_low_ram")
            .ok()
            .flatten()
            .as_deref()
            == Some("1");

        Self {
            state,
            rt,
            logo_tex,
            hwnd_atomic,
            force_quit,
            ui_cmd_rx,
            ui_async_tx,
            ui_async_rx,
            events_rx,
            _tray_icon: tray_icon,
            item_pause,
            item_autostart,
            active_tab: ActiveTab::Dashboard,
            scans,
            selected_id,
            filter_verdict: VerdictFilter::All,
            search_query: String::new(),
            folder_path: watch_dir.clone(),
            folder_recursive: true,
            status_banner: "Local-first protection active · Zero auto-uploads".to_string(),
            dark_mode: true,
            set_watch_dir: watch_dir,
            set_clamav_path: clamav_path,
            set_clamav_low_ram: clamav_low_ram,
            set_vt_key: String::new(),
            set_vt_clear: false,
            set_autostart: platform::is_autostart_enabled(),
            set_vt_configured: has_api_key(),
            pending_confirm: None,
        }
    }

    pub fn sync_tray_checks(&mut self) {
        let paused = self.state.paused.load(Ordering::Relaxed);
        let autostart = platform::is_autostart_enabled();
        self.item_pause.set_checked(paused);
        self.item_autostart.set_checked(autostart);
        self.set_autostart = autostart;
    }

    pub fn hide_to_tray(&mut self, ctx: &egui::Context) {
        let h = resolve_hwnd(&self.hwnd_atomic);
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        platform::hide_window_to_tray(h);
        platform::trim_working_set();
        self.status_banner = "Running in background tray.".to_string();
    }

    pub fn reload_scans(&mut self) {
        if let Ok(list) = self.state.storage.list_scans(None, None, 250) {
            self.scans = list;
            if self.selected_id.is_none() {
                self.selected_id = self.scans.first().map(|s| s.id);
            }
        }
    }

    pub fn upsert_scan(&mut self, rec: ScanRecord) {
        if let Some(slot) = self.scans.iter_mut().find(|s| s.id == rec.id) {
            *slot = rec;
        } else {
            self.scans.insert(0, rec);
        }
    }

    pub fn toggle_pause(&mut self) {
        let next = !self.state.paused.load(Ordering::Relaxed);
        self.state.paused.store(next, Ordering::Relaxed);
        self.sync_tray_checks();
        self.status_banner = if next {
            "Watcher paused.".to_string()
        } else {
            "Watcher active.".to_string()
        };
    }

    pub fn toggle_autostart(&mut self) {
        let target = !platform::is_autostart_enabled();
        if platform::set_autostart(target, &self.state.exe_path).is_ok() {
            self.sync_tray_checks();
            self.status_banner = if target {
                "Windows startup enabled.".to_string()
            } else {
                "Windows startup disabled.".to_string()
            };
        }
    }

    pub fn spawn_scan_file(&self, path: PathBuf, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_scan_file(&st, path).await {
                Ok(rec) => {
                    let _ = tx.send(UiAsyncEvent::SelectScan(rec.id));
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Scanned '{}' -> {} ({}/100)",
                        rec.file_name,
                        rec.verdict.as_str(),
                        rec.risk_score
                    )));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!("Scan error: {}", e)));
                }
            }
            platform::trim_working_set();
            ctx.request_repaint();
        });
    }

    pub fn spawn_scan_folder(&self, dir: PathBuf, recursive: bool, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_scan_folder(&st, dir, recursive).await {
                Ok(sum) => {
                    let _ = tx.send(UiAsyncEvent::RefreshAll);
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Scanned {} files — {} Clean, {} Suspicious, {} Malicious",
                        sum.scanned, sum.clean, sum.suspicious, sum.malicious
                    )));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Folder scan error: {}",
                        e
                    )));
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn spawn_clamav(&self, id: i64, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_clamav_for_scan(&st, id).await {
                Ok(rec) => {
                    let msg = match rec.clamav.as_ref().map(|c| &c.status) {
                        Some(ClamAvStatus::Clean) => format!("ClamAV: '{}' is Clean.", rec.file_name),
                        Some(ClamAvStatus::Infected(sig)) => {
                            format!("ClamAV INFECTED '{}': {}", rec.file_name, sig)
                        }
                        Some(ClamAvStatus::NotInstalled) => "ClamAV not installed.".to_string(),
                        Some(ClamAvStatus::Error(e)) => format!("ClamAV error: {}", e),
                        None => "ClamAV finished.".to_string(),
                    };
                    let _ = tx.send(UiAsyncEvent::StatusMessage(msg));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!("ClamAV failed: {}", e)));
                }
            }
            platform::trim_working_set();
            ctx.request_repaint();
        });
    }

    pub fn spawn_vt_hash(&self, id: i64, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_vt_hash_for_scan(&st, id).await {
                Ok(rec) => {
                    let msg = match rec.virustotal.as_ref().map(|v| &v.status) {
                        Some(VirusTotalStatus::Found { stats, .. }) => format!(
                            "VirusTotal: {} malicious, {} suspicious, {} harmless.",
                            stats.malicious, stats.suspicious, stats.harmless
                        ),
                        Some(VirusTotalStatus::NotFound) => {
                            "VirusTotal: Hash not found (404).".to_string()
                        }
                        Some(VirusTotalStatus::Error { message }) => {
                            format!("VirusTotal: {}", message)
                        }
                        None => "VirusTotal check complete.".to_string(),
                    };
                    let _ = tx.send(UiAsyncEvent::StatusMessage(msg));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!("VirusTotal: {}", e)));
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn spawn_vt_upload(&self, id: i64, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_vt_upload_for_scan(&st, id, true).await {
                Ok(up) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Uploaded to VirusTotal (ID: {}).",
                        up.analysis_id
                    )));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!("Upload failed: {}", e)));
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn spawn_quarantine(&self, id: i64, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_quarantine_for_scan(&st, id).await {
                Ok(rec) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Quarantined '{}'.",
                        rec.file_name
                    )));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Quarantine failed: {}",
                        e
                    )));
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn spawn_restore(&self, id: i64, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_restore_for_scan(&st, id).await {
                Ok(rec) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "SHA-256 verified and restored '{}'.",
                        rec.file_name
                    )));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Restore failed: {}",
                        e
                    )));
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn spawn_delete(&self, id: i64, ctx: egui::Context) {
        let st = self.state.clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            match execute_delete_for_scan(&st, id).await {
                Ok(rec) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!(
                        "Deleted '{}'.",
                        rec.file_name
                    )));
                }
                Err(e) => {
                    let _ = tx.send(UiAsyncEvent::StatusMessage(format!("Delete failed: {}", e)));
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn spawn_clamav_update(&self, ctx: egui::Context) {
        let custom = self.state.clamav_path.lock().unwrap().clone();
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                crate::integrations::clamav::update_clamav_definitions(custom.as_deref())
            })
            .await;
            let msg = match res {
                Ok(Ok(_)) => "ClamAV virus definitions are up to date.".to_string(),
                Ok(Err(e)) => format!("ClamAV update error: {}", e),
                Err(e) => format!("ClamAV update failed: {}", e),
            };
            let _ = tx.send(UiAsyncEvent::StatusMessage(msg));
            ctx.request_repaint();
        });
    }

    pub fn spawn_vt_test(&self, ctx: egui::Context) {
        let tx = self.ui_async_tx.clone();
        self.rt.spawn(async move {
            let Some(key) = crate::integrations::virustotal::load_api_key() else {
                let _ = tx.send(UiAsyncEvent::StatusMessage(
                    "VirusTotal API key is not configured.".to_string(),
                ));
                ctx.request_repaint();
                return;
            };
            let msg = match crate::integrations::virustotal::VirusTotalClient::new(key) {
                Ok(client) => {
                    // Hash-only test against the well-known EICAR test file SHA-256
                    const EICAR_SHA256: &str =
                        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
                    match client.check_hash(EICAR_SHA256).await {
                        Ok(res) => match res.status {
                            VirusTotalStatus::Found { .. } | VirusTotalStatus::NotFound => {
                                "VirusTotal API key is valid!".to_string()
                            }
                            VirusTotalStatus::Error { message } => message,
                        },
                        Err(e) => format!("VirusTotal check failed: {}", e),
                    }
                }
                Err(e) => format!("VirusTotal client error: {}", e),
            };
            let _ = tx.send(UiAsyncEvent::StatusMessage(msg));
            ctx.request_repaint();
        });
    }

    fn process_incoming_events(&mut self, ctx: &egui::Context) {
        while let Ok(cmd) = self.ui_cmd_rx.try_recv() {
            match cmd {
                GuiCommand::ShowWindow(maybe_id) => {
                    let h = resolve_hwnd(&self.hwnd_atomic);
                    wake_window(h, ctx);
                    if let Some(id) = maybe_id {
                        self.active_tab = ActiveTab::Dashboard;
                        self.reload_scans();
                        self.selected_id = Some(id);
                    }
                }
                GuiCommand::SyncTrayChecks => self.sync_tray_checks(),
                GuiCommand::TogglePause => self.toggle_pause(),
                GuiCommand::ToggleAutostart => self.toggle_autostart(),
                GuiCommand::Quit => {
                    self.force_quit.store(true, Ordering::SeqCst);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        while let Ok(ev) = self.events_rx.try_recv() {
            match ev {
                DashboardEvent::ScanCompleted(rec) | DashboardEvent::ScanUpdated(rec) => {
                    let select_new = self.selected_id.is_none();
                    let id = rec.id;
                    self.upsert_scan(rec);
                    if select_new {
                        self.selected_id = Some(id);
                    }
                }
                DashboardEvent::ScanRemoved { id } => {
                    self.scans.retain(|s| s.id != id);
                }
            }
        }

        while let Ok(msg) = self.ui_async_rx.try_recv() {
            match msg {
                UiAsyncEvent::StatusMessage(txt) => self.status_banner = txt,
                UiAsyncEvent::SelectScan(id) => {
                    self.reload_scans();
                    self.selected_id = Some(id);
                    self.active_tab = ActiveTab::Dashboard;
                }
                UiAsyncEvent::RefreshAll => {
                    self.reload_scans();
                    self.active_tab = ActiveTab::Dashboard;
                }
            }
        }
    }
}

impl eframe::App for DownloadGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.hwnd_atomic.load(Ordering::Relaxed) == 0 {
            let h = platform::find_window_by_title(WINDOW_TITLE);
            if h != 0 {
                self.hwnd_atomic.store(h, Ordering::Relaxed);
            }
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.force_quit.load(Ordering::SeqCst)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_tray(ctx);
        } else if ctx.input(|i| i.viewport().minimized == Some(true)) {
            self.hide_to_tray(ctx);
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for d in dropped {
            if let Some(p) = d.path {
                if p.is_dir() {
                    self.folder_path = p.to_string_lossy().to_string();
                    self.status_banner = format!("Scanning '{}'...", p.display());
                    self.spawn_scan_folder(p, self.folder_recursive, ctx.clone());
                } else if p.is_file() {
                    self.status_banner = format!("Scanning '{}'...", p.display());
                    self.spawn_scan_file(p, ctx.clone());
                }
            }
        }

        self.process_incoming_events(ctx);

        let p = Palette::for_mode(self.dark_mode);

        // 1. Minimal left navigation rail
        views::render_nav_rail(self, ctx, &p);

        // 2. Minimal bottom status line
        egui::TopBottomPanel::bottom("footer_status")
            .frame(
                egui::Frame::NONE
                    .fill(p.canvas)
                    .stroke(Stroke::new(1.0_f32, p.divider))
                    .inner_margin(Margin::symmetric(16, 6)),
            )
            .show(ctx, |ui| {
                ui.label(RichText::new(&self.status_banner).size(12.0).color(p.muted));
            });

        // 3. Canonical egui root panels for Dashboard (guarantees Report panel is ALWAYS visible!)
        if self.active_tab == ActiveTab::Dashboard {
            views::render_scans_topbar(self, ctx, &p);
            views::render_scans_list_panel(self, ctx, &p);

            egui::CentralPanel::default()
                .frame(
                    egui::Frame::NONE
                        .fill(p.canvas)
                        .inner_margin(Margin::symmetric(28, 22)),
                )
                .show(ctx, |ui| {
                    views::render_report_panel(self, ui, ctx, &p);
                });
        } else {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::NONE
                        .fill(p.canvas)
                        .inner_margin(Margin::symmetric(32, 26)),
                )
                .show(ctx, |ui| match self.active_tab {
                    ActiveTab::ScanNow => views::render_scan_now_view(self, ui, ctx, &p),
                    ActiveTab::Quarantine => views::render_quarantine_view(self, ui, ctx, &p),
                    ActiveTab::Settings => views::render_settings_view(self, ui, ctx, &p),
                    ActiveTab::Dashboard => {}
                });
        }

        // 4. Confirmation Modal
        if let Some(confirm) = self.pending_confirm.take() {
            let keep = Some(confirm);
            let title = match &keep {
                Some(PendingConfirm::Quarantine { .. }) => "Confirm Quarantine",
                Some(PendingConfirm::Delete { .. }) => "Confirm Delete",
                Some(PendingConfirm::VtUpload { .. }) => "Confirm VirusTotal Upload",
                Some(PendingConfirm::ClearHistory) => "Clear Scan History",
                None => "",
            };
            let mut window_open = true;
            let mut dismiss = false;
            egui::Window::new(title)
                .open(&mut window_open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| match &keep {
                    Some(PendingConfirm::ClearHistory) => {
                        ui.label("Clear all non-quarantined scan history records?");
                        ui.label(
                            RichText::new("Quarantined files and their restore metadata are kept safe.")
                                .size(12.5)
                                .color(p.muted),
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Cancel").clicked() {
                                dismiss = true;
                            } else if ui
                                .button(RichText::new("Clear History").color(p.danger))
                                .clicked()
                            {
                                if let Ok(removed) = self.state.storage.clear_history() {
                                    self.reload_scans();
                                    self.selected_id = self.scans.first().map(|s| s.id);
                                    platform::trim_working_set();
                                    self.status_banner =
                                        format!("Cleared {} scan history record(s).", removed);
                                }
                                dismiss = true;
                            }
                        });
                    }
                    Some(PendingConfirm::Quarantine { id, name }) => {
                        ui.label(format!(
                            "Quarantine '{}' and disarm its extension?",
                            name
                        ));
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Cancel").clicked() {
                                dismiss = true;
                            } else if ui.button("Quarantine").clicked() {
                                self.spawn_quarantine(*id, ctx.clone());
                                dismiss = true;
                            }
                        });
                    }
                    Some(PendingConfirm::Delete { id, name }) => {
                        ui.label(format!("Permanently delete '{}'?", name));
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Cancel").clicked() {
                                dismiss = true;
                            } else if ui
                                .button(RichText::new("Delete").color(p.danger))
                                .clicked()
                            {
                                self.spawn_delete(*id, ctx.clone());
                                dismiss = true;
                            }
                        });
                    }
                    Some(PendingConfirm::VtUpload { id, name, sha256 }) => {
                        ui.label("Hash not found on VirusTotal.");
                        ui.label(
                            RichText::new(
                                "WARNING: Uploading sends raw file contents to VirusTotal. Never upload confidential files.",
                            )
                            .color(p.danger)
                            .strong(),
                        );
                        ui.monospace(format!("{} ({})", name, sha256));
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Cancel").clicked() {
                                dismiss = true;
                            } else if ui
                                .button(RichText::new("Upload File").color(p.danger))
                                .clicked()
                            {
                                self.spawn_vt_upload(*id, ctx.clone());
                                dismiss = true;
                            }
                        });
                    }
                    None => {}
                });
            if window_open && !dismiss {
                self.pending_confirm = keep;
            }
        }
    }
}
