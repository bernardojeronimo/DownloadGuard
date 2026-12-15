<div align="center">

# DownloadGuard

**Privacy-First Native Windows Download & Folder Security Scanner in Rust**

[![CI](https://github.com/bernardojeronimo/DownloadGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/bernardojeronimo/DownloadGuard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/bernardojeronimo/DownloadGuard?display_name=tag)](https://github.com/bernardojeronimo/DownloadGuard/releases/latest)
[![Packages](https://img.shields.io/badge/GHCR-Container%20Package-2496ED?logo=docker&logoColor=white)](https://github.com/bernardojeronimo/DownloadGuard/pkgs/container/downloadguard)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg?logo=windows)](https://www.microsoft.com/windows)
[![Privacy](https://img.shields.io/badge/Privacy-100%25%20Local--First-22C55E.svg)](#privacy-first-workflow)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## What Is DownloadGuard?

**DownloadGuard** (`download-guard.exe`) is a lightweight, standalone Windows desktop application and background security daemon written in **Rust** (`eframe` / `egui`).

Whenever a browser or application saves a file to your watched folder (default `Downloads`, or any folder you select), DownloadGuard automatically inspects it **100% locally first**—without extracting archives, executing macros or scripts, or uploading confidential files to any third-party service.

It detects hidden backdoors, exploit triggers, obfuscated payloads, and structural anomalies across documents, archives, scripts, and executables, notifies you via **interactive Windows Toast alerts**, and lets you inspect reports, scan any file or folder, quarantine/restore items, or run opt-in ClamAV and hash-only VirusTotal checks inside a **minimalistic native desktop UI**.

### Key Highlights

- **100% Local-First Analysis:** Zero automatic uploads, zero telemetry. Files and hashes never leave your machine unless you explicitly ask for an external check.
- **Native Rust Desktop UI + System Tray:** Clean, distraction-free dark/light interface with drag-and-drop scanning, close/minimize-to-tray background mode, and optional silent Windows startup (`--minimized`).
- **Any File or Folder:** Monitor any folder live (with instant hot-reload in Settings) or scan arbitrary files and nested directories on demand from the UI or CLI.
- **Interactive Windows Toasts:** Every scanned download triggers a notification with direct action buttons (`Open Report`, `Scan ClamAV`, `Check VirusTotal`, and `Quarantine` when flagged).
- **Safe Handling & Quarantine:** Archives (`zip`, `tar`, `tar.gz`, `rar`) and Office files are inspected strictly in memory/by header—never extracted to disk. Quarantined files are disarmed (`.quarantined`) and SHA-256 re-verified before restore.

---

## Privacy-First Workflow

```mermaid
flowchart LR
    A["New File in Watched Folder"] --> B["Settle & Unlock Check"]
    B --> C["100% Local Static Analysis\n(Zero Network Requests)"]
    C --> D["SQLite History + Native UI"]
    C --> E["Interactive Windows Toast"]
    E -->|"User Clicks Scan ClamAV"| F["Local ClamAV (No Console Flash)"]
    E -->|"User Clicks Check VirusTotal"| G["GET /api/v3/files/{sha256}\n(Hash Only)"]
    G -->|"404 + Explicit Modal Confirm"| H["Optional File Upload\n(Blocked for Confidential Files)"]
```

1. **Offline Static Analysis First:** Every file is hashed (`SHA-256` & `SHA-512`) and inspected locally.
2. **Permission-Gated Notification:** A Windows Toast summarizes the local verdict (`Clean`, `Suspicious`, `Malicious`) and offers explicit opt-in actions.
3. **Confidentiality Gate on Uploads:** `Check VirusTotal` sends **only the SHA-256 hash** (`GET /api/v3/files/{sha256}`). Uploading raw file contents is disabled unless the hash returns `404 Not Found` **and** you confirm a confidentiality warning modal.

---

## Supported File Formats & Threat Detections

| Category | Extensions | Local Static Detections |
|---|---|---|
| **PDF Documents** | `.pdf` | `/JavaScript` / `/JS` (including inside compressed `/FlateDecode` `/ObjStm` streams), `#XX` hex-obfuscated keywords (`/J#61vaScript`), `/Launch`, `/RichMedia`, `/XFA`, `/EmbeddedFile`, `/GoToR` / `/GoToE` UNC/SMB NTLM leaks, risky `/URI` schemes, trailing payloads after `%%EOF`, decompression bombs, `/Encrypt` (incl. legacy RC4), `/ByteRange` signature gaps (Shadow Attacks). Zero false positives on benign Adobe InDesign `/OpenAction <</S/GoTo>>` and empty `/AcroForm`. |
| **Microsoft Office** | `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.doc`, `.xls`, `.ppt` | Strictly in-memory OOXML ZIP & legacy OLE2 inspection for `vbaProject.bin` macros & auto-exec/shell triggers (`AutoOpen`, `Document_Open`, `PowerShell`, `WScript`), Excel 4.0 XLM `xl/macrosheets/`, external relationships (`TargetMode="External"`), DDE / formula injection (`=cmd\|`, `DDEAUTO`), ActiveX, Equation Editor markers, and embedded executables. |
| **Archives** | `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.gz`, `.rar` (RAR4 & RAR5) | Zero-extraction header inspection (custom pure-Rust RAR4/RAR5 parser + streaming ZIP/TAR readers) for **Zip-Slip** path traversal (`../`, absolute/drive paths), symlink traversal, deceptive double extensions (`invoice.pdf.exe`), embedded executables/scripts, encrypted entries, and zip/gzip bombs. |
| **Text, Data & Scripts** | `.txt`, `.csv`, `.tsv`, `.svg`, `.rs`, `.ps1`, `.bat`, `.vbs`, `.js`, `.hta`, `.sh`, `.py` | Magic-byte mismatch detection (e.g., PE `MZ` disguised as `notes.txt`), EICAR test signature, Unicode Bidirectional overrides (`U+202E` Trojan Source), CSV formula injection (`=HYPERLINK`, `=cmd\|`), SVG `<script>` / DOM event handlers, and script obfuscation/downloader heuristics. |
| **Executables & Shortcuts** | `.exe`, `.dll`, `.scr`, `.lnk` | High-entropy (> 7.2) packed payload detection, packer section markers (`UPX0`, `.themida`, `.vmp`), suspicious process-injection APIs, `.lnk` PowerShell/cmd/UNC NTLM targets, PE Security Data Directory bounds checks, and offline Windows **Authenticode** certificate verification (`WinVerifyTrust` with `WTD_CACHE_ONLY_URL_RETRIEVAL`). |

---

## Technologies Used

| Layer | Technology | Role |
|---|---|---|
| **Language** | Rust (`edition = "2021"`) | Memory-safe static analysis, zero-cost iterators, single-binary distribution |
| **Desktop UI** | `eframe 0.31`, `egui 0.31` (`glow`) | Minimalistic native Windows UI, drag-and-drop, dark/light themes, close-to-tray |
| **Async & IPC** | `tokio`, `axum 0.8`, `SSE` | Bounded concurrent scanning, `--handle-uri` local IPC, optional `--no-tray` HTTP mode |
| **Storage** | SQLite (`rusqlite` bundled, WAL) | Parameterized scan history, 1 MiB page-cache cap, persisted settings |
| **File Monitoring** | `notify 7` | Non-recursive folder watcher with temp-file filtering, settle checks, live hot-reload |
| **Compression & Parsing** | `flate2` (`miniz_oxide`), `zip`, `tar`, custom RAR4/5 | Bounded decompression & streaming central-directory/header parsing |
| **Cryptography** | `sha2` (SHA-256 & SHA-512), `rand` (`OsRng`) | Single-pass streaming integrity digests and 256-bit constant-time session tokens |
| **Windows Integration** | `windows 0.58`, `tray-icon`, `winreg`, `keyring` | WinRT Toasts, COM Start Menu shortcut (`AppUserModelID`), `IFileOpenDialog`, `SHOpenFolderAndSelectItems`, `WinVerifyTrust`, Windows Credential Manager |
| **Network Security** | `reqwest 0.12` (`native-tls` / Windows SChannel) | Strict HTTPS-only TLS certificate validation for opt-in VirusTotal v3 API requests |

---

## Security Best Practices Implemented

- **Confidentiality:** 100% offline default scanning; VirusTotal API key stored exclusively in **Windows Credential Manager** (`keyring`), never serialized to SQLite or config files; localhost-only IPC (`127.0.0.1`) protected by a per-run 256-bit `OsRng` token with constant-time equality (`constant_time_eq`) and strict security headers (`CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
- **Integrity:** Streaming SHA-256 + SHA-512 hashing; PE `IMAGE_DIRECTORY_ENTRY_SECURITY` bounds validation + offline `WinVerifyTrust` signature verification; PDF `/ByteRange` Shadow Attack checks; SHA-256 verification before restoring quarantined files; HTML escaping and parameterized SQLite queries.
- **Availability:** Bounded decompression (`4 MiB`/stream & `16 MiB` total for PDF FlateDecode, `32 MiB` for Gzip, `5000` entry / ratio guards for ZIP), streaming file-backed archive readers, `Semaphore(2)` bounded scan concurrency, `2000`-file folder scan cap, and `SetProcessWorkingSetSize` working-set trimming when idle/minimized.

---

## Performance Benchmarks

Measured in release mode (`cargo test --release --test perf_tests -- --nocapture`) on synthetic fixtures:

| Workload | Size | Total Time | Throughput | Private RAM |
|---|---:|---:|---:|---:|
| `large_media.bin` | 20.00 MB | 33.63 ms | **594.6 MB/s** | 9.22 MB |
| `large_bundle.zip` (200 entries) | 9.79 MB | 16.87 ms | **580.2 MB/s** | 9.23 MB |
| `big_sheet.csv` (20,000 rows) | 1.18 MB | 7.48 ms | **158.1 MB/s** | 9.23 MB |
| `packed_sample.exe` | 4.00 MB | 36.50 ms | **109.6 MB/s** | 9.23 MB |
| `multi_stream.pdf` (20 Flate streams) | 0.02 MB | 5.77 ms | — | 9.23 MB |
| `flate_bomb.pdf` (10 MiB zeros) | 0.05 MB | 5.50 ms | — | 9.29 MB |
| **100-File Mixed Folder Scan + SQLite** | 100 files | **48.60 ms** | **2,057.5 files/s** | **0.31 MB WS / 12.19 MB Priv** (after trim) |

---

## Quick Start

### Option 1 — Portable Release (No Build Required)

1. Download **`DownloadGuard-v*-windows-x64.zip`** (or the standalone `.exe`) from [GitHub Releases](https://github.com/bernardojeronimo/DownloadGuard/releases/latest) and verify its digest against `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\DownloadGuard-v*-windows-x64.zip -Algorithm SHA256
   ```
2. Extract and double-click **`download-guard.exe`**.
   - Opens the native DownloadGuard desktop app and places the shield icon in the **Windows System Tray**.
   - Closing (`X`) or minimizing hides the app to the tray so it keeps watching in the background; click the tray icon (or relaunch `download-guard.exe`) to bring it back.
   - Enable **Start with Windows** in **Settings** (or the tray menu) to launch silently in the background (`--minimized`) every time you sign in.

### Option 2 — CLI Modes

```powershell
# Launch native desktop app + system tray watcher (default)
.\download-guard.exe

# Launch silently in the background tray (used by Start with Windows)
.\download-guard.exe --minimized

# Headless HTTP-only mode for debugging/automation
.\download-guard.exe --no-tray --port 17432 --watch "C:\Users\YourName\Downloads"

# One-shot offline scan of a file or entire folder (recursive by default)
.\download-guard.exe scan "C:\path\to\file.pdf"
.\download-guard.exe scan "C:\path\to\folder" --json
.\download-guard.exe scan "C:\path\to\folder" --no-recursive

# One-shot scan with opt-in ClamAV or VirusTotal SHA-256 hash check
.\download-guard.exe scan "C:\path\to\file.pdf" --clamav --vt-hash

# Handle Windows Toast protocol callback (invoked automatically by toast buttons)
.\download-guard.exe --handle-uri "downloadguard://open/1"
```

### Option 3 — Docker / GitHub Packages (Headless CLI Scanner)

For CI pipelines or Linux/macOS environments, run the headless CLI image published to **GitHub Container Registry (GHCR)**:

```bash
docker run --rm -v "$PWD:/scan:ro" ghcr.io/bernardojeronimo/downloadguard:latest scan /scan --json
```

### Optional Integrations

- **ClamAV (Local Antivirus Engine):**
  ```powershell
  winget install Cisco.ClamAV
  freshclam
  ```
- **VirusTotal (Opt-In Hash Lookup):**
  Create a free API key at [virustotal.com](https://www.virustotal.com/) and save it in DownloadGuard's **Settings** tab (stored encrypted in Windows Credential Manager).

---

## Building & Testing from Source

### Prerequisites

- **Rust** (`stable-x86_64-pc-windows-msvc` with VS C++ Build Tools, or `stable-x86_64-pc-windows-gnu` with MinGW-w64 / `windres`).

### Commands

```powershell
# Run full unit, integration, security, and performance test suites
cargo test

# Run strict linter
cargo clippy --all-targets -- -D warnings

# Run release-mode performance benchmarks with detailed output
cargo test --release --test perf_tests -- --nocapture

# Build standalone optimized release executable (embeds .ico via build.rs)
cargo build --release
```

### Project Structure

```text
├── .github/workflows/
│   ├── ci.yml               # Windows (Desktop + CLI) & Linux (CLI) CI checks on push/PR
│   └── release.yml          # Automated GitHub Releases (.zip, .exe, SHA256SUMS) & GHCR publish
├── build.rs                 # Generates & embeds multi-size .ico into Windows PE resources
├── Cargo.toml
├── CHANGELOG.md             # Keep a Changelog version history
├── Dockerfile               # Hardened multi-stage headless CLI container for GHCR
├── LICENSE                  # MIT License
├── src/
│   ├── main.rs              # CLI, single-instance wakeup, Tokio runtime & entrypoint
│   ├── config.rs            # App paths & daemon.json IPC metadata
│   ├── storage.rs           # SQLite persistence (WAL, parameterized queries)
│   ├── watcher.rs           # Filesystem watcher with settle checks & live hot-reload
│   ├── analyzers/           # Static analyzers (PDF, Office, ZIP/TAR/RAR, Text/CSV/SVG, PE/LNK, Scoring)
│   ├── integrations/        # Permission-gated ClamAV runner & VirusTotal v3 client
│   ├── platform/            # Windows WinRT Toasts, COM Shell/Dialogs, WinVerifyTrust, Tray & Linux stub
│   ├── web/                 # Authenticated localhost Axum IPC / headless HTTP server
│   └── gui/                 # Minimalistic native eframe/egui desktop UI (theme, views, tray sync)
└── tests/
    ├── analyzer_tests.rs    # Synthetic safe & malicious-pattern fixtures (zero real malware)
    ├── integration_tests.rs # Storage, ClamAV parser, VT mock server, URI & HTTP security tests
    └── perf_tests.rs        # Per-format throughput, folder scan & Windows memory metrics
```

---

## CI/CD & Releasing

- **Continuous Integration ([`ci.yml`](.github/workflows/ci.yml)):** Every push or pull request to `main` runs `cargo clippy --all-targets -- -D warnings` and `cargo test --all-targets` on both Windows (default desktop + `--no-default-features` headless CLI) and Ubuntu Linux (`--no-default-features`), and uploads a Windows build artifact.
- **Automated Releases & Packages ([`release.yml`](.github/workflows/release.yml)):**
  1. Update `version` in `Cargo.toml` and document changes in [`CHANGELOG.md`](CHANGELOG.md).
  2. Commit and push to `main` (or push a matching tag `git tag vX.Y.Z && git push origin vX.Y.Z`).
  3. Whenever `Cargo.toml`'s version does not yet have a `v<version>` tag, GitHub Actions automatically builds `download-guard.exe`, packages `DownloadGuard-vX.Y.Z-windows-x64.zip`, generates `SHA256SUMS.txt`, creates the **GitHub Release**, and publishes the headless CLI container to **GitHub Packages** (`ghcr.io/bernardojeronimo/downloadguard`).

## Contributing

Contributions, bug reports, and new static-analysis rules are welcome. Please keep all test fixtures strictly synthetic (never commit live malware) and ensure `cargo test` and `cargo clippy --all-targets -- -D warnings` pass before opening a pull request.

## License

Licensed under the [MIT License](LICENSE).
