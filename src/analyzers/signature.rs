use crate::analyzers::common::{Finding, Severity, SignatureInfo, SignatureStatus};
use std::path::Path;

/// Inspects PE Security Data Directory (certificate table) and, on Windows, verifies Authenticode
/// offline via WinVerifyTrust (`wintrust.dll`) with cache-only URL retrieval.
pub fn inspect_pe_signature(path: &Path, bytes: &[u8], findings: &mut Vec<Finding>) -> SignatureInfo {
    let cert_table = parse_pe_security_directory(bytes);

    match cert_table {
        PeCertDir::Malformed(reason) => {
            findings.push(Finding::new(
                "pe_invalid_certificate_table",
                Severity::High,
                "Malformed PE Authenticode certificate table",
                reason.clone(),
            ));
            SignatureInfo {
                status: SignatureStatus::Invalid,
                signer: None,
                detail: reason,
            }
        }
        PeCertDir::Absent => {
            findings.push(Finding::new(
                "pe_unsigned",
                Severity::Info,
                "Executable is not digitally signed",
                "PE file has no Authenticode Security Data Directory entry.",
            ));
            SignatureInfo {
                status: SignatureStatus::Unsigned,
                signer: None,
                detail: "No Authenticode signature present.".to_string(),
            }
        }
        PeCertDir::Present { size } => {
            #[cfg(windows)]
            {
                let info = verify_authenticode_windows(path, size);
                match info.status {
                    SignatureStatus::Invalid => {
                        findings.push(Finding::new(
                            "pe_invalid_signature",
                            Severity::Critical,
                            "Invalid or tampered PE Authenticode signature",
                            info.detail.clone(),
                        ));
                    }
                    SignatureStatus::Untrusted => {
                        findings.push(Finding::new(
                            "pe_untrusted_certificate",
                            Severity::High,
                            "PE signature uses an untrusted or expired certificate",
                            info.detail.clone(),
                        ));
                    }
                    SignatureStatus::Valid => {
                        findings.push(Finding::new(
                            "pe_valid_signature",
                            Severity::Info,
                            "Valid Authenticode digital signature",
                            info.detail.clone(),
                        ));
                    }
                    _ => {}
                }
                info
            }
            #[cfg(not(windows))]
            {
                let _ = path;
                SignatureInfo {
                    status: SignatureStatus::Untrusted,
                    signer: None,
                    detail: format!(
                        "Embedded PKCS#7 certificate table ({} bytes); offline WinVerifyTrust verification requires Windows.",
                        size
                    ),
                }
            }
        }
    }
}

enum PeCertDir {
    Absent,
    Present { size: u32 },
    Malformed(String),
}

fn parse_pe_security_directory(bytes: &[u8]) -> PeCertDir {
    if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") {
        return PeCertDir::Absent;
    }
    let pe_offset = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_offset.saturating_add(24) > bytes.len() {
        return PeCertDir::Absent;
    }
    if &bytes[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return PeCertDir::Absent;
    }

    let opt_offset = pe_offset + 24;
    if opt_offset + 2 > bytes.len() {
        return PeCertDir::Absent;
    }
    let magic = u16::from_le_bytes([bytes[opt_offset], bytes[opt_offset + 1]]);
    // Security directory is index 4 in DataDirectory:
    // PE32 (0x10b): offset +96 + 4*8 = +128
    // PE32+ (0x20b): offset +112 + 4*8 = +144
    let (num_rva_off, sec_dir_off) = match magic {
        0x10B => (opt_offset + 92, opt_offset + 128),
        0x20B => (opt_offset + 108, opt_offset + 144),
        _ => return PeCertDir::Absent,
    };

    if num_rva_off + 4 > bytes.len() || sec_dir_off + 8 > bytes.len() {
        return PeCertDir::Absent;
    }
    let num_rva = u32::from_le_bytes([
        bytes[num_rva_off],
        bytes[num_rva_off + 1],
        bytes[num_rva_off + 2],
        bytes[num_rva_off + 3],
    ]);
    if num_rva <= 4 {
        return PeCertDir::Absent;
    }

    let cert_file_offset = u32::from_le_bytes([
        bytes[sec_dir_off],
        bytes[sec_dir_off + 1],
        bytes[sec_dir_off + 2],
        bytes[sec_dir_off + 3],
    ]) as usize;
    let cert_size = u32::from_le_bytes([
        bytes[sec_dir_off + 4],
        bytes[sec_dir_off + 5],
        bytes[sec_dir_off + 6],
        bytes[sec_dir_off + 7],
    ]);

    if cert_file_offset == 0 && cert_size == 0 {
        return PeCertDir::Absent;
    }
    if cert_file_offset == 0 || cert_size < 8 {
        return PeCertDir::Malformed(
            "PE Security Data Directory has zero offset or invalid WIN_CERTIFICATE length.".to_string(),
        );
    }
    if cert_file_offset.saturating_add(cert_size as usize) > bytes.len() {
        return PeCertDir::Malformed(format!(
            "PE Security Data Directory points past EOF (offset {} + size {} > file size {}).",
            cert_file_offset,
            cert_size,
            bytes.len()
        ));
    }

    PeCertDir::Present { size: cert_size }
}

#[cfg(windows)]
fn verify_authenticode_windows(path: &Path, cert_size: u32) -> SignatureInfo {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::GUID;
    use windows::Win32::Foundation::{FreeLibrary, HMODULE, HWND};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *const GUID,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    type WinVerifyTrustFn = unsafe extern "system" fn(
        hwnd: HWND,
        pg_action_id: *mut GUID,
        p_wvt_data: *mut c_void,
    ) -> i32;

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

    let dll_name: Vec<u16> = "wintrust.dll\0".encode_utf16().collect();
    let module: HMODULE = unsafe {
        match LoadLibraryW(windows::core::PCWSTR(dll_name.as_ptr())) {
            Ok(m) => m,
            Err(_) => {
                return SignatureInfo {
                    status: SignatureStatus::Untrusted,
                    signer: None,
                    detail: format!(
                        "Embedded PKCS#7 signature ({} bytes); unable to load wintrust.dll.",
                        cert_size
                    ),
                };
            }
        }
    };

    let proc = unsafe {
        GetProcAddress(
            module,
            windows::core::PCSTR(c"WinVerifyTrust".as_ptr().cast()),
        )
    };
    let Some(func_ptr) = proc else {
        unsafe {
            let _ = FreeLibrary(module);
        }
        return SignatureInfo {
            status: SignatureStatus::Untrusted,
            signer: None,
            detail: "WinVerifyTrust export unavailable.".to_string(),
        };
    };

    let win_verify_trust: WinVerifyTrustFn = unsafe { std::mem::transmute(func_ptr) };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WinTrustFileInfo {
        cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: std::ptr::null_mut(),
        pg_known_subject: std::ptr::null(),
    };

    // WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action_guid = GUID::from_u128(0x00AAC56B_CD44_11D0_8CC2_00C04FC295EE);

    let mut trust_data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: std::ptr::null_mut(),
        pwsz_url_reference: std::ptr::null(),
        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };

    let hr = unsafe {
        win_verify_trust(
            HWND::default(),
            &mut action_guid,
            &mut trust_data as *mut WinTrustData as *mut c_void,
        )
    };

    trust_data.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = win_verify_trust(
            HWND::default(),
            &mut action_guid,
            &mut trust_data as *mut WinTrustData as *mut c_void,
        );
        let _ = FreeLibrary(module);
    }

    // HRESULT codes:
    // 0 -> S_OK (valid)
    // 0x80096010 -> TRUST_E_BAD_DIGEST
    // 0x800B0100 -> TRUST_E_NOSIGNATURE
    // 0x800B0109 -> CERT_E_UNTRUSTEDROOT
    // 0x800B0101 -> CERT_E_EXPIRED
    // 0x800B010A -> CERT_E_CHAINING
    // 0x8009200D -> CRYPT_E_BAD_MSG
    match hr as u32 {
        0 => SignatureInfo {
            status: SignatureStatus::Valid,
            signer: None,
            detail: format!("Authenticode signature verified offline ({} byte cert table).", cert_size),
        },
        0x8009_6010 | 0x8009_200D | 0x800B_0100 => SignatureInfo {
            status: SignatureStatus::Invalid,
            signer: None,
            detail: format!(
                "Authenticode verification failed (HRESULT 0x{:08X}: digest or PKCS#7 structure invalid).",
                hr as u32
            ),
        },
        0x800B_0109 | 0x800B_0101 | 0x800B_010A | 0x800B_010F => SignatureInfo {
            status: SignatureStatus::Untrusted,
            signer: None,
            detail: format!(
                "Authenticode certificate chain is untrusted or expired (HRESULT 0x{:08X}).",
                hr as u32
            ),
        },
        other => SignatureInfo {
            status: SignatureStatus::Untrusted,
            signer: None,
            detail: format!("WinVerifyTrust returned HRESULT 0x{:08X}.", other),
        },
    }
}
