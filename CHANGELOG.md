# Changelog

All notable changes to **DownloadGuard** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-15

### Added
- **Large-PDF Chunked Streaming:** PDFs larger than 16 MiB (up to 512 MiB) are streamed in overlapping 2 MiB chunks plus the final 64 KiB `%%EOF` tail while keeping RAM flat.
- **Two-Pass Priority OOXML Analysis:** Large `.docx`, `.pptx`, and `.xlsx` files inspect all high-risk entries (`vbaProject.bin`, `vbaData.xml`, `xl/macrosheets/`, `/activeX/`, `/embeddings/`, and `*.rels`) before applying the 24 MiB content XML budget.
- **ClamAV Local DB Management & Low-RAM Mode:** Automatic standalone signature DB directory (`%LOCALAPPDATA%\DownloadGuard\clamav-db`), **Update ClamAV Definitions** button, and **ClamAV Low-RAM mode** (`daily.cvd` only: ~640 MB RAM & ~2x faster) in Settings.
- **VirusTotal Key UX:** Added **Get Free API Key** and **Test Key** (hash-only) buttons in Settings.
- **Incremental Folder Scan Cache:** Added SQLite `idx_scans_file_path` and `find_unchanged_scan()` to skip re-reading/re-hashing unchanged files during recursive folder scans.
- **Windows Background CPU & I/O Priority:** Added RAII `with_low_priority_io` (`THREAD_MODE_BACKGROUND_BEGIN`) for folder scans.

### Changed
- **Low-CPU Folder Scanning:** Recursive folder scans now run sequentially in a single background-priority worker with adaptive pacing (`15 ms` pause on files > 4 MiB) and post-scan working-set trimming (`trim_working_set()`).
- **ClamAV Execution:** Standalone `clamscan.exe` is preferred over `clamdscan.exe`, serialized via `CLAMAV_SCAN_LOCK`, and launched with low-memory/large-book flags (`--phishing-sigs=no`, `--scan-mail=no`, `--disable-cache`, `--force-to-disk=yes`, `--pcre-max-filesize=16M`, `--max-filesize=200M`, `--max-scansize=100M`, `--max-scantime=30000`).
- **VirusTotal Upload Pre-Check:** `upload_file` checks the 32 MiB limit via file metadata before reading the file into memory.

### Fixed
- **Windows Launch Error `0x800700e8`:** Switched GUI builds to `#![windows_subsystem = "windows"]` with `AttachConsole(ATTACH_PARENT_PROCESS)` for CLI flags so launching `download-guard.exe` never fails with ConPTY error `0x800700e8`.
- **Large PDF False Positives:** Skipped decompression of image and font streams (`/Subtype /Image`, `/FontFile*`, image codecs) and separated document-wide decompression budget notices (`Info`) from true single-stream flate bombs (`High`).

## [0.1.0] - 2026-12-15

### Added
- **Local-First Static Security Engine:** Zero-extraction analyzers for PDF (incl. FlateDecode/ObjStm, hex obfuscation, ByteRange Shadow Attacks, UNC NTLM leaks, and decompression-bomb limits), Microsoft Office (OOXML/OLE2 macros, XLM macrosheets, external relationships, DDE), Archives (`zip`, `tar`, `tar.gz`, `rar` RAR4/RAR5 with Zip-Slip & double-extension checks), Text/Data/Scripts (magic-byte mismatch, Trojan Source Bidi overrides, CSV injection, SVG XSS), and PE Executables/Shortcuts (entropy, packers, `.lnk` targets, offline Windows `WinVerifyTrust` Authenticode).
- **Minimalistic Native Desktop UI & System Tray (`eframe` / `egui`):** Live dashboard, Scan File/Folder picker & drag-and-drop, Quarantine & SHA-256-verified Restore, Clear History, Reveal in Folder (`SHOpenFolderAndSelectItems`), Settings with live watched-folder hot-reload, and minimize/close-to-tray background monitoring.
- **Interactive Windows Toasts:** WinRT notifications with `downloadguard://` HKCU protocol callbacks (`Open Report`, `Scan ClamAV`, `Check VirusTotal`, `Quarantine`).
- **Permission-Gated Integrations:** Optional local ClamAV scanning (`CREATE_NO_WINDOW`) and hash-only VirusTotal v3 lookup with Windows Credential Manager (`keyring`) API key storage and confidentiality gate on uploads.
- **CLI & Headless Modes:** `scan <file|folder>` (`--json`, `--no-recursive`, `--clamav`, `--vt-hash`), `--no-tray` HTTP mode, and `--minimized` silent tray startup.
- **GitHub CI/CD, Releases & Packages:** Automated CI (`windows-latest` + `ubuntu-latest`), automated Windows release artifacts (`DownloadGuard-vX.Y.Z-windows-x64.zip`, `.exe`, `SHA256SUMS.txt`), and headless CLI Docker image published to GHCR (`ghcr.io/bernardojeronimo/downloadguard`).
