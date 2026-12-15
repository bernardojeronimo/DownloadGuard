use download_guard::analyzers::common::{hash_file, MagicKind};
use download_guard::analyzers::{
    analyze_file, archive, collect_folder_files, executable, office, pdf, text,
};
use download_guard::platform;
use download_guard::storage::Storage;
use download_guard::watcher::{AppState, DashboardEvent};
use download_guard::web::execute_scan_folder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tempfile::tempdir;
use tokio::sync::broadcast;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(windows)]
fn current_memory_mb() -> (f64, f64) {
    use std::ffi::c_void;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        PageFaultCount: u32,
        PeakWorkingSetSize: usize,
        WorkingSetSize: usize,
        QuotaPeakPagedPoolUsage: usize,
        QuotaPagedPoolUsage: usize,
        QuotaPeakNonPagedPoolUsage: usize,
        QuotaNonPagedPoolUsage: usize,
        PagefileUsage: usize,
        PeakPagefileUsage: usize,
        PrivateUsage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    let mut counters = std::mem::MaybeUninit::<ProcessMemoryCountersEx>::zeroed();
    let cb = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
    unsafe {
        (*counters.as_mut_ptr()).cb = cb;
        let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), counters.as_mut_ptr(), cb);
        if ok != 0 {
            let c = counters.assume_init();
            let ws_mb = c.WorkingSetSize as f64 / (1024.0 * 1024.0);
            let priv_mb = c.PrivateUsage as f64 / (1024.0 * 1024.0);
            return (ws_mb, priv_mb);
        }
    }
    (0.0, 0.0)
}

#[cfg(not(windows))]
fn current_memory_mb() -> (f64, f64) {
    (0.0, 0.0)
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = seed;
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn build_zip_bytes(entries: &[(&str, &[u8])], stored: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts = SimpleFileOptions::default().compression_method(if stored {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        });
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

struct PerfRow {
    workload: &'static str,
    size_mb: f64,
    hash_ms: f64,
    stage_ms: f64,
    total_ms: f64,
    mb_per_sec: f64,
    priv_mb: f64,
}

#[test]
fn perf_per_format_breakdown() {
    let dir = tempdir().unwrap();

    // 1. 20 MiB large binary (measures pure SHA-256 + SHA-512 vs full analyze_file)
    let bin_bytes = pseudo_random_bytes(20 * 1024 * 1024, 0xCAFE_BABE);
    let bin_path = write_fixture(dir.path(), "large_media.bin", &bin_bytes);
    drop(bin_bytes);

    // 2. 10 MiB ZIP with 200 entries
    let zip_payload = pseudo_random_bytes(50 * 1024, 0x1234_5678);
    let zip_names: Vec<String> = (0..200).map(|i| format!("assets/item_{:03}.dat", i)).collect();
    let zip_entries: Vec<(&str, &[u8])> = zip_names
        .iter()
        .map(|n| (n.as_str(), zip_payload.as_slice()))
        .collect();
    let zip_bytes = build_zip_bytes(&zip_entries, true);
    let zip_path = write_fixture(dir.path(), "large_bundle.zip", &zip_bytes);
    drop(zip_bytes);

    // 3. ~2 MiB multi-stream PDF (20 compressed streams)
    let stream_raw = b"BT /F1 12 Tf 72 720 Td (Invoice line item benign text payload) Tj ET\n".repeat(1200);
    let stream_z = zlib_compress(&stream_raw);
    let mut pdf_bytes = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n".to_vec();
    for i in 0..20 {
        pdf_bytes.extend_from_slice(format!("{} 0 obj << /Filter /FlateDecode >>\nstream\n", i + 2).as_bytes());
        pdf_bytes.extend_from_slice(&stream_z);
        pdf_bytes.extend_from_slice(b"\nendstream\nendobj\n");
    }
    pdf_bytes.extend_from_slice(b"%%EOF\n");
    let pdf_path = write_fixture(dir.path(), "multi_stream.pdf", &pdf_bytes);

    // 4. ~500 KiB OOXML DOCX
    let doc_xml = format!(
        "<w:document><w:body>{}</w:body></w:document>",
        "<w:p><w:r><w:t>Quarterly financial review paragraph text.</w:t></w:r></w:p>".repeat(5000)
    );
    let docx_bytes = build_zip_bytes(
        &[
            ("[Content_Types].xml", b"<Types></Types>"),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/_rels/document.xml.rels", b"<Relationships></Relationships>"),
        ],
        false,
    );
    let docx_path = write_fixture(dir.path(), "large_doc.docx", &docx_bytes);

    // 5. 4 MiB high-entropy PE executable
    let mut pe_bytes = pseudo_random_bytes(4 * 1024 * 1024, 0xDEAD_BEEF);
    pe_bytes[0..2].copy_from_slice(b"MZ");
    pe_bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe_bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let pe_path = write_fixture(dir.path(), "packed_sample.exe", &pe_bytes);

    // 6. ~2 MiB CSV (20,000 benign rows)
    let csv_line = "2026-12-15,user@example.com,PurchaseOrder,USD,149.99,Approved\n";
    let csv_bytes = csv_line.repeat(20_000).into_bytes();
    let csv_path = write_fixture(dir.path(), "big_sheet.csv", &csv_bytes);

    // 7. Flate-bomb PDF (10 MiB zeros compressed)
    let bomb_z = zlib_compress(&vec![0u8; 10 * 1024 * 1024]);
    let mut bomb_pdf = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\n".to_vec();
    bomb_pdf.extend_from_slice(&bomb_z);
    bomb_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    let bomb_path = write_fixture(dir.path(), "flate_bomb.pdf", &bomb_pdf);

    let mut rows = Vec::new();

    // Benchmark helper closure
    let measure = |workload: &'static str, path: &Path, stage_fn: &dyn Fn()| -> PerfRow {
        let t_h = Instant::now();
        let (_, _, sz) = hash_file(path).unwrap();
        let hash_ms = t_h.elapsed().as_secs_f64() * 1000.0;

        let t_s = Instant::now();
        stage_fn();
        let stage_ms = t_s.elapsed().as_secs_f64() * 1000.0;

        let t_a = Instant::now();
        let report = analyze_file(path).unwrap();
        let total_ms = t_a.elapsed().as_secs_f64() * 1000.0;
        let _ = report.risk_score;

        let size_mb = sz as f64 / (1024.0 * 1024.0);
        let mb_per_sec = if total_ms > 0.0 {
            size_mb / (total_ms / 1000.0)
        } else {
            0.0
        };
        let (_, priv_mb) = current_memory_mb();
        PerfRow {
            workload,
            size_mb,
            hash_ms,
            stage_ms,
            total_ms,
            mb_per_sec,
            priv_mb,
        }
    };

    rows.push(measure("large_media.bin (20M)", &bin_path, &|| {}));
    rows.push(measure("large_bundle.zip (10M)", &zip_path, &|| {
        let _ = archive::analyze_zip_file(&zip_path);
    }));
    rows.push(measure("multi_stream.pdf", &pdf_path, &|| {
        let _ = pdf::analyze_pdf_bytes(&pdf_bytes);
    }));
    rows.push(measure("large_doc.docx", &docx_path, &|| {
        let _ = office::analyze_ooxml_file(&docx_path);
    }));
    rows.push(measure("packed_sample.exe (4M)", &pe_path, &|| {
        let _ = executable::analyze_pe_bytes(&pe_path, "packed_sample.exe", &pe_bytes);
    }));
    rows.push(measure("big_sheet.csv (20k)", &csv_path, &|| {
        let _ = text::analyze_text_and_mismatch("csv", MagicKind::Unknown, &csv_bytes);
    }));

    let bomb_row = measure("flate_bomb.pdf (10M0)", &bomb_path, &|| {
        let _ = pdf::analyze_pdf_bytes(&bomb_pdf);
    });
    assert!(
        bomb_row.total_ms < 5000.0,
        "Flate-bomb abort took too long: {:.1} ms",
        bomb_row.total_ms
    );
    rows.push(bomb_row);

    println!("\n=== DownloadGuard Per-Format Performance Metrics ===");
    println!(
        "{:<24} | {:>7} | {:>8} | {:>9} | {:>9} | {:>10} | {:>9}",
        "Workload", "Size MB", "Hash ms", "Stage ms", "Total ms", "Rate MB/s", "Priv MB"
    );
    println!("{}", "-".repeat(92));
    for r in &rows {
        println!(
            "{:<24} | {:>7.2} | {:>8.2} | {:>9.2} | {:>9.2} | {:>10.1} | {:>9.2}",
            r.workload, r.size_mb, r.hash_ms, r.stage_ms, r.total_ms, r.mb_per_sec, r.priv_mb
        );
    }
}

#[tokio::test]
async fn perf_folder_scan_and_sqlite_throughput() {
    let dir = tempdir().unwrap();
    let folder = dir.path().join("mixed_downloads");
    std::fs::create_dir_all(&folder).unwrap();

    let clean_pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n";
    let clean_docx = build_zip_bytes(
        &[
            ("[Content_Types].xml", b"<Types></Types>"),
            ("word/document.xml", b"<w:document><w:body><w:p><w:r><w:t>Hi</w:t></w:r></w:p></w:body></w:document>"),
        ],
        false,
    );
    let clean_zip = build_zip_bytes(&[("readme.txt", b"hello archive")], false);
    let clean_csv = b"a,b,c\n1,2,3\n4,5,6\n";
    let clean_svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>";

    for i in 0..100 {
        match i % 5 {
            0 => write_fixture(&folder, &format!("doc_{:03}.pdf", i), clean_pdf),
            1 => write_fixture(&folder, &format!("report_{:03}.docx", i), &clean_docx),
            2 => write_fixture(&folder, &format!("pack_{:03}.zip", i), &clean_zip),
            3 => write_fixture(&folder, &format!("sheet_{:03}.csv", i), clean_csv),
            _ => write_fixture(&folder, &format!("icon_{:03}.svg", i), clean_svg),
        };
    }

    let storage = Storage::open(&dir.path().join("perf_scans.db")).unwrap();
    let (events, _) = broadcast::channel::<DashboardEvent>(256);
    let state = AppState {
        storage: storage.clone(),
        events,
        paused: Arc::new(AtomicBool::new(false)),
        watch_dir: Arc::new(Mutex::new(folder.clone())),
        watch_cmd_tx: None,
        gui_cmd_tx: None,
        quarantine_dir: dir.path().join("quarantine"),
        clamav_path: Arc::new(Mutex::new(None)),
        exe_path: PathBuf::from("download-guard.exe"),
        session_token: "perf-token".to_string(),
        port: 17432,
    };

    let (ws_before, priv_before) = current_memory_mb();

    let t_collect = Instant::now();
    let (collected, _) = collect_folder_files(&folder, true, 2000).unwrap();
    let collect_ms = t_collect.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(collected.len(), 100);

    let t_scan = Instant::now();
    let summary = execute_scan_folder(&state, folder.clone(), true)
        .await
        .unwrap();
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(summary.scanned, 100);

    let (ws_after_scan, priv_after_scan) = current_memory_mb();
    platform::trim_working_set();
    let (ws_after_trim, priv_after_trim) = current_memory_mb();

    // Benchmark SQLite list_scans
    let t_query = Instant::now();
    for _ in 0..50 {
        let rows = storage.list_scans(None, None, 250).unwrap();
        assert_eq!(rows.len(), 100);
    }
    let avg_query_ms = (t_query.elapsed().as_secs_f64() * 1000.0) / 50.0;

    let files_per_sec = 100.0 / (scan_ms / 1000.0).max(0.0001);

    println!("\n=== DownloadGuard 100-File Folder & SQLite Metrics ===");
    println!("collect_folder_files (100 files): {:.2} ms", collect_ms);
    println!(
        "execute_scan_folder  (100 files): {:.2} ms ({:.1} files/sec)",
        scan_ms, files_per_sec
    );
    println!("SQLite list_scans (avg of 50):    {:.3} ms", avg_query_ms);
    println!(
        "Memory (WS / Priv MB): before={:.2}/{:.2} -> after_scan={:.2}/{:.2} -> after_trim={:.2}/{:.2}",
        ws_before, priv_before, ws_after_scan, priv_after_scan, ws_after_trim, priv_after_trim
    );
}
