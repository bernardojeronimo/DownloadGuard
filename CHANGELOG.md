# Changelog

All notable changes to **DownloadGuard** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added
- **Local-First Static Security Engine:** Zero-extraction analyzers for PDF (incl. FlateDecode/ObjStm, hex obfuscation, ByteRange Shadow Attacks, UNC NTLM leaks, and decompression-bomb limits), Microsoft Office (OOXML/OLE2 macros, XLM macrosheets, external relationships, DDE), Archives (`zip`, `tar`, `tar.gz`, `rar` RAR4/RAR5 with Zip-Slip & double-extension checks), Text/Data/Scripts (magic-byte mismatch, Trojan Source Bidi overrides, CSV injection, SVG XSS), and PE Executables/Shortcuts (entropy, packers, `.lnk` targets, offline Windows `WinVerifyTrust` Authenticode).
- **Minimalistic Native Desktop UI & System Tray (`eframe` / `egui`):** Live dashboard, Scan File/Folder picker & drag-and-drop, Quarantine & SHA-256-verified Restore, Clear History, Reveal in Folder (`SHOpenFolderAndSelectItems`), Settings with live watched-folder hot-reload, and minimize/close-to-tray background monitoring.
- **Interactive Windows Toasts:** WinRT notifications with `downloadguard://` HKCU protocol callbacks (`Open Report`, `Scan ClamAV`, `Check VirusTotal`, `Quarantine`).
- **Permission-Gated Integrations:** Optional local ClamAV scanning (`CREATE_NO_WINDOW`) and hash-only VirusTotal v3 lookup with Windows Credential Manager (`keyring`) API key storage and confidentiality gate on uploads.
- **CLI & Headless Modes:** `scan <file|folder>` (`--json`, `--no-recursive`, `--clamav`, `--vt-hash`), `--no-tray` HTTP mode, and `--minimized` silent tray startup.
- **GitHub CI/CD, Releases & Packages:** Automated CI (`windows-latest` + `ubuntu-latest`), automated Windows release artifacts (`DownloadGuard-vX.Y.Z-windows-x64.zip`, `.exe`, `SHA256SUMS.txt`), and headless CLI Docker image published to GHCR (`ghcr.io/bernardojeronimo/downloadguard`).
