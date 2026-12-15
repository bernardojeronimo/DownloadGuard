use crate::analyzers::common::Verdict;
use crate::storage::ScanRecord;
use anyhow::Result;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows::core::{w, Interface, GUID, HSTRING, PCWSTR};
use windows::Data::Xml::Dom::XmlDocument;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile,
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, SetProcessWorkingSetSize, SetThreadPriority,
    THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END, THREAD_PRIORITY_BELOW_NORMAL,
    THREAD_PRIORITY_NORMAL,
};
use windows::Win32::UI::Shell::PropertiesSystem::{IPropertyStore, PROPERTYKEY};
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, ILCreateFromPathW, ILFree, IShellLinkW,
    SHOpenFolderAndSelectItems, ShellExecuteW, ShellLink, FOS_FILEMUSTEXIST, FOS_PATHMUSTEXIST,
    FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, FindWindowW, PeekMessageW, PostMessageW, PostQuitMessage,
    SetForegroundWindow, ShowWindow, TranslateMessage, MSG, PM_REMOVE, SW_HIDE, SW_RESTORE,
    SW_SHOW, SW_SHOWNORMAL, WM_CLOSE, WM_QUIT,
};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub const APP_USER_MODEL_ID: &str = "DownloadGuard.App";
const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "DownloadGuard";

/// Attaches to the parent terminal console only for interactive CLI invocations (`scan`, `--help`,
/// `--version`, `--no-tray`) so GUI double-clicks never spawn a terminal window or ConPTY error.
pub fn attach_parent_console_if_cli() {
    let needs_console = std::env::args().skip(1).any(|arg| {
        matches!(
            arg.as_str(),
            "scan" | "--help" | "-h" | "--version" | "-V" | "--no-tray"
        )
    });
    if needs_console {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

/// Runs a blocking scan closure at Windows background CPU and I/O priority (`THREAD_MODE_BACKGROUND_BEGIN`),
/// restoring the thread's normal priority cleanly when finished or panicked.
pub fn with_low_priority_io<T>(f: impl FnOnce() -> T) -> T {
    struct LowPriorityGuard {
        used_background_mode: bool,
    }
    impl Drop for LowPriorityGuard {
        fn drop(&mut self) {
            unsafe {
                let thread = GetCurrentThread();
                let restore = if self.used_background_mode {
                    THREAD_MODE_BACKGROUND_END
                } else {
                    THREAD_PRIORITY_NORMAL
                };
                let _ = SetThreadPriority(thread, restore);
            }
        }
    }

    let used_background_mode = unsafe {
        let thread = GetCurrentThread();
        if SetThreadPriority(thread, THREAD_MODE_BACKGROUND_BEGIN).is_ok() {
            true
        } else {
            let _ = SetThreadPriority(thread, THREAD_PRIORITY_BELOW_NORMAL);
            false
        }
    };
    let _guard = LowPriorityGuard {
        used_background_mode,
    };
    f()
}

/// Asks Windows to trim unused working-set pages when idle/minimized to keep RAM low.
pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

/// Finds a top-level Win32 window by its exact title and returns its raw `HWND` (`0` if not found).
pub fn find_window_by_title(title: &str) -> isize {
    let wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        FindWindowW(PCWSTR::null(), PCWSTR(wide.as_ptr()))
            .map(|h| h.0 as isize)
            .unwrap_or(0)
    }
}

/// Restores, unhides, and brings the native window to the foreground immediately.
pub fn show_and_focus_window(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = ShowWindow(hwnd, SW_RESTORE);
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Hides the native window cleanly into the system tray without leaving a taskbar icon.
pub fn hide_window_to_tray(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
}

/// Posts `WM_CLOSE` to the window so tray Quit terminates cleanly even when hidden.
pub fn post_close_window(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
    }
}

/// Opens Windows Explorer with the specified file highlighted using `SHOpenFolderAndSelectItems`.
/// Falls back to opening the parent folder or launching `explorer.exe` without `CREATE_NO_WINDOW`.
pub fn open_in_explorer(path: &Path) {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw).replace('/', "\\");
    let target = PathBuf::from(&stripped);

    std::thread::spawn(move || {
        if target.exists() {
            let wide: Vec<u16> = target
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let pidl = ILCreateFromPathW(PCWSTR(wide.as_ptr()));
                let ok = if !pidl.is_null() {
                    let res = SHOpenFolderAndSelectItems(pidl, None, 0).is_ok();
                    ILFree(Some(pidl));
                    res
                } else {
                    false
                };
                if hr_init.is_ok() {
                    CoUninitialize();
                }
                if ok {
                    return;
                }
            }

            let arg = format!("/select,\"{}\"", target.display());
            if Command::new("explorer.exe").raw_arg(arg).spawn().is_ok() {
                return;
            }
        }

        if let Some(parent) = target.parent().filter(|p| p.is_dir()) {
            let wide_dir: Vec<u16> = parent
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let _ = ShellExecuteW(
                    HWND::default(),
                    w!("open"),
                    PCWSTR(wide_dir.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SW_SHOWNORMAL,
                );
            }
        }
    });
}

/// Creates a Start Menu shortcut stamped with `AppUserModelID` so Windows Toast notifications work reliably.
pub fn ensure_start_menu_shortcut(exe_path: &Path) -> Result<()> {
    let programs_dir = dirs::data_dir()
        .ok_or_else(|| anyhow::anyhow!("Missing APPDATA directory"))?
        .join(r"Microsoft\Windows\Start Menu\Programs");
    std::fs::create_dir_all(&programs_dir)?;
    let lnk_path = programs_dir.join("DownloadGuard.lnk");

    unsafe {
        let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr_init.is_ok();

        let res = (|| -> Result<()> {
            let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            let exe_w: Vec<u16> = exe_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            shell_link.SetPath(PCWSTR(exe_w.as_ptr()))?;

            if let Some(parent) = exe_path.parent() {
                let dir_w: Vec<u16> = parent
                    .as_os_str()
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                shell_link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()))?;
            }

            let desc_w: Vec<u16> = "DownloadGuard Background Security Scanner\0"
                .encode_utf16()
                .collect();
            shell_link.SetDescription(PCWSTR(desc_w.as_ptr()))?;

            // Stamp System.AppUserModel.ID = {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, pid 5
            let prop_store: IPropertyStore = shell_link.cast()?;
            let pkey = PROPERTYKEY {
                fmtid: GUID::from_u128(0x9F4C2855_9F79_4B39_A8D0_E1D42DE1D5F3),
                pid: 5,
            };
            let prop_val = windows::core::PROPVARIANT::from(APP_USER_MODEL_ID);
            prop_store.SetValue(&pkey, &prop_val)?;
            prop_store.Commit()?;

            let persist: IPersistFile = shell_link.cast()?;
            let lnk_w: Vec<u16> = lnk_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            persist.Save(PCWSTR(lnk_w.as_ptr()), true)?;
            Ok(())
        })();

        if should_uninit {
            CoUninitialize();
        }
        res
    }
}

/// Registers `downloadguard://` under `HKCU\Software\Classes\downloadguard` (no admin rights required).
pub fn register_protocol_handler(exe_path: &Path) -> Result<()> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (proto_key, _) = hkcu.create_subkey(r"Software\Classes\downloadguard")?;
    proto_key.set_value("", &"URL:DownloadGuard Protocol")?;
    proto_key.set_value("URL Protocol", &"")?;

    let (cmd_key, _) = proto_key.create_subkey(r"shell\open\command")?;
    let cmd = format!("\"{}\" --handle-uri \"%1\"", exe_path.display());
    cmd_key.set_value("", &cmd)?;
    Ok(())
}

pub fn is_autostart_enabled() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_READ)
        .and_then(|k| k.get_value::<String, _>(RUN_VALUE_NAME))
        .is_ok()
}

pub fn set_autostart(enabled: bool, exe_path: &Path) -> Result<()> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (run_key, _) = hkcu.create_subkey_with_flags(RUN_KEY_PATH, KEY_WRITE)?;
    if enabled {
        // Start silently in the background on Windows login without popping open a browser tab
        let cmd = format!("\"{}\" --minimized", exe_path.display());
        run_key.set_value(RUN_VALUE_NAME, &cmd)?;
    } else {
        let _ = run_key.delete_value(RUN_VALUE_NAME);
    }
    Ok(())
}

/// Displays an interactive WinRT Toast notification with protocol-activated action buttons.
pub fn notify_scan_toast(record: &ScanRecord) -> Result<()> {
    let badge = match record.verdict {
        Verdict::Clean => "Clean",
        Verdict::Suspicious => "Suspicious",
        Verdict::Malicious => "MALICIOUS",
    };

    let title = format!("[{}] {}", badge, record.file_name);
    let body = format!(
        "{} (Risk {}/100) • {}",
        record.file_type, record.risk_score, record.summary
    );

    let quarantine_btn = if record.verdict != Verdict::Clean {
        format!(
            "<action content=\"Quarantine\" activationType=\"protocol\" arguments=\"downloadguard://quarantine/{}\" />",
            record.id
        )
    } else {
        String::new()
    };

    let xml = format!(
        r#"<toast activationType="protocol" launch="downloadguard://open/{id}">
  <visual>
    <binding template="ToastGeneric">
      <text>{title}</text>
      <text>{body}</text>
    </binding>
  </visual>
  <actions>
    <action content="Open Report" activationType="protocol" arguments="downloadguard://open/{id}" />
    <action content="Scan ClamAV" activationType="protocol" arguments="downloadguard://clamav/{id}" />
    <action content="Check VirusTotal" activationType="protocol" arguments="downloadguard://vt/{id}" />
    {quarantine_btn}
  </actions>
</toast>"#,
        id = record.id,
        title = escape_xml(&title),
        body = escape_xml(&body),
        quarantine_btn = quarantine_btn
    );

    show_toast_xml(&xml)
}

/// Displays a concise follow-up toast after ClamAV, VirusTotal, or Quarantine completes.
pub fn notify_followup_toast(scan_id: i64, title: &str, body: &str) -> Result<()> {
    let xml = format!(
        r#"<toast activationType="protocol" launch="downloadguard://open/{id}">
  <visual>
    <binding template="ToastGeneric">
      <text>{title}</text>
      <text>{body}</text>
    </binding>
  </visual>
  <actions>
    <action content="Open Report" activationType="protocol" arguments="downloadguard://open/{id}" />
  </actions>
</toast>"#,
        id = scan_id,
        title = escape_xml(title),
        body = escape_xml(body)
    );
    show_toast_xml(&xml)
}

fn show_toast_xml(xml_str: &str) -> Result<()> {
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(xml_str))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(
        APP_USER_MODEL_ID,
    ))?;
    notifier.Show(&toast)?;
    Ok(())
}

pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Opens a URL in the user's default browser reliably via Win32 `ShellExecuteW`.
pub fn open_url_in_browser(url: &str) {
    let wide_url: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = ShellExecuteW(
            HWND::default(),
            w!("open"),
            PCWSTR(wide_url.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

/// Opens a native Windows folder picker dialog (`IFileOpenDialog` with `FOS_PICKFOLDERS`).
pub fn pick_folder_dialog() -> Option<PathBuf> {
    run_file_open_dialog(true, w!("Select Folder for DownloadGuard"))
}

/// Opens a native Windows file picker dialog (`IFileOpenDialog` with `FOS_FILEMUSTEXIST`).
pub fn pick_file_dialog() -> Option<PathBuf> {
    run_file_open_dialog(false, w!("Select File to Scan with DownloadGuard"))
}

fn run_file_open_dialog(folders_only: bool, title: PCWSTR) -> Option<PathBuf> {
    unsafe {
        let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr_init.is_ok();

        let selected = (|| -> Option<PathBuf> {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let mut opts = dialog.GetOptions().ok()? | FOS_PATHMUSTEXIST;
            if folders_only {
                opts |= FOS_PICKFOLDERS;
            } else {
                opts |= FOS_FILEMUSTEXIST;
            }
            dialog.SetOptions(opts).ok()?;
            dialog.SetTitle(title).ok()?;
            dialog.Show(HWND::default()).ok()?;
            let item = dialog.GetResult().ok()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let path_str = pwstr.to_string().ok();
            CoTaskMemFree(Some(pwstr.as_ptr().cast()));
            path_str.map(PathBuf::from)
        })();

        if should_uninit {
            CoUninitialize();
        }
        selected
    }
}

/// Runs the Windows system tray icon and Win32 message loop on the main thread.
pub fn run_tray_loop(
    dashboard_url: String,
    paused: Arc<AtomicBool>,
    exe_path: PathBuf,
    on_quit: Box<dyn FnOnce() + Send>,
) -> Result<()> {
    let menu = Menu::new();
    let item_open = MenuItem::new("Open Dashboard", true, None);
    let item_pause = CheckMenuItem::new("Pause Watcher", true, paused.load(Ordering::Relaxed), None);
    let item_autostart =
        CheckMenuItem::new("Start with Windows", true, is_autostart_enabled(), None);
    let item_quit = MenuItem::new("Quit DownloadGuard", true, None);

    menu.append_items(&[
        &item_open,
        &item_pause,
        &item_autostart,
        &PredefinedMenuItem::separator(),
        &item_quit,
    ])?;

    let icon = build_shield_icon()?;
    let _tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("DownloadGuard — Active Download & Folder Security Scanner")
        .with_icon(icon)
        .build()?;

    let open_id = item_open.id().clone();
    let pause_id = item_pause.id().clone();
    let auto_id = item_autostart.id().clone();
    let quit_id = item_quit.id().clone();

    let mut msg = MSG::default();
    'pump: loop {
        unsafe {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    break 'pump;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        // Left-click or double-click on the tray icon opens the dashboard immediately
        while let Ok(tray_ev) = TrayIconEvent::receiver().try_recv() {
            match tray_ev {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => open_url_in_browser(&dashboard_url),
                _ => {}
            }
        }

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == open_id {
                open_url_in_browser(&dashboard_url);
            } else if event.id == pause_id {
                let next = !paused.load(Ordering::Relaxed);
                paused.store(next, Ordering::Relaxed);
                item_pause.set_checked(next);
            } else if event.id == auto_id {
                let target = !is_autostart_enabled();
                if set_autostart(target, &exe_path).is_ok() {
                    item_autostart.set_checked(target);
                }
            } else if event.id == quit_id {
                unsafe { PostQuitMessage(0) };
                break 'pump;
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    on_quit();
    Ok(())
}

/// Programmatically draws a high-contrast 32x32 RGBA blue-to-cyan padlock shield icon.
pub fn build_shield_icon() -> Result<Icon> {
    const SIZE: usize = 32;
    let rgba = render_app_icon_rgba(SIZE);
    Ok(Icon::from_rgba(rgba, SIZE as u32, SIZE as u32)?)
}

/// Renders the shared blue-to-cyan padlock-shield icon in RGBA for tray and desktop window icons.
pub fn render_app_icon_rgba(size: usize) -> Vec<u8> {
    let mut rgba = vec![0u8; size * size * 4];
    let s = size as f32;

    for y in 0..size {
        for x in 0..size {
            let nx = ((x as f32 + 0.5) - s * 0.5) / (s * 0.42);
            let ny = (y as f32 + 0.5) / s;

            let half_width = if ny < 0.46 {
                0.90
            } else {
                0.90 * (1.0 - ((ny - 0.46) / 0.48).powf(1.35)).max(0.0)
            };

            let inside = (0.06..=0.94).contains(&ny) && nx.abs() <= half_width;
            if !inside {
                continue;
            }

            let border = ny < 0.12
                || nx.abs() > (half_width - 0.13)
                || (ny > 0.46 && nx.abs() > (half_width - 0.14));

            let shackle_r = ((nx * nx) + ((ny - 0.36) * 2.2).powi(2)).sqrt();
            let in_shackle =
                (0.21..=0.38).contains(&ny) && (0.20..=0.33).contains(&shackle_r);
            let in_body = nx.abs() <= 0.36 && (0.37..=0.67).contains(&ny);
            let in_keyhole_dot = (nx * nx + ((ny - 0.49) * 2.0).powi(2)) <= 0.008;
            let in_keyhole_slot = nx.abs() <= 0.045 && (0.50..=0.60).contains(&ny);
            let is_padlock = (in_shackle || in_body) && !(in_keyhole_dot || in_keyhole_slot);

            let idx = (y * size + x) * 4;
            if is_padlock {
                rgba[idx..idx + 4].copy_from_slice(&[255, 255, 255, 255]);
            } else if border {
                rgba[idx..idx + 4].copy_from_slice(&[56, 189, 248, 255]);
            } else {
                let t = ((ny - 0.06) / 0.88).clamp(0.0, 1.0);
                let r = (14.0 + (1.0 - t) * 24.0) as u8;
                let g = (80.0 + (1.0 - t) * 95.0) as u8;
                let b = (210.0 + (1.0 - t) * 40.0) as u8;
                rgba[idx..idx + 4].copy_from_slice(&[r, g, b, 255]);
            }
        }
    }

    rgba
}
