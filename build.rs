use std::env;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

/// Draws the DownloadGuard high-contrast blue-to-cyan padlock shield icon in RGBA.
fn render_shield_padlock_rgba(size: usize) -> Vec<u8> {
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

            // Padlock body & shackle coordinates in normalized [-1..1] / [0..1]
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
                // Bright cyan highlight rim
                rgba[idx..idx + 4].copy_from_slice(&[56, 189, 248, 255]);
            } else {
                // Vibrant electric-blue to deep-cobalt vertical gradient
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

/// Writes a valid multi-size Windows .ico (32x32 + 48x48 uncompressed 32-bit BGRA BMP DIBs).
fn build_ico_bytes(sizes: &[usize]) -> Vec<u8> {
    let mut images: Vec<(usize, Vec<u8>)> = sizes
        .iter()
        .map(|&sz| {
            let rgba = render_shield_padlock_rgba(sz);
            let mask_row_bytes = sz.div_ceil(32) * 4;
            let mut dib = Vec::with_capacity(40 + sz * sz * 4 + sz * mask_row_bytes);
            // BITMAPINFOHEADER (40 bytes)
            dib.extend_from_slice(&40u32.to_le_bytes());
            dib.extend_from_slice(&(sz as i32).to_le_bytes());
            dib.extend_from_slice(&((sz * 2) as i32).to_le_bytes()); // height * 2 (XOR + AND mask)
            dib.extend_from_slice(&1u16.to_le_bytes()); // planes
            dib.extend_from_slice(&32u16.to_le_bytes()); // bpp
            dib.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
            dib.extend_from_slice(&((sz * sz * 4) as u32).to_le_bytes());
            dib.extend_from_slice(&[0u8; 16]); // ppm + colors

            // Bottom-up BGRA pixels
            for y in (0..sz).rev() {
                for x in 0..sz {
                    let i = (y * sz + x) * 4;
                    dib.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
                }
            }
            // 1-bpp AND mask (all zeros since alpha channel carries transparency)
            dib.resize(dib.len() + mask_row_bytes * sz, 0);
            (sz, dib)
        })
        .collect();

    let count = images.len() as u16;
    let mut ico = Vec::new();
    // ICONDIR
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (count as u32) * 16;
    for (sz, dib) in &images {
        ico.push(if *sz >= 256 { 0 } else { *sz as u8 });
        ico.push(if *sz >= 256 { 0 } else { *sz as u8 });
        ico.push(0); // color count
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += dib.len() as u32;
    }

    for (_, dib) in images.drain(..) {
        ico.extend_from_slice(&dib);
    }
    ico
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set"));
    let ico_path = out_dir.join("app.ico");
    let rc_path = out_dir.join("app.rc");
    let res_path = out_dir.join("app.res");

    let ico_bytes = build_ico_bytes(&[32, 48]);
    if let Ok(mut f) = File::create(&ico_path) {
        let _ = f.write_all(&ico_bytes);
    }

    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    if let Ok(mut f) = File::create(&rc_path) {
        let _ = writeln!(f, "1 ICON \"{}\"", ico_escaped);
    }

    // Compile resource object with MinGW windres (GNU) or rc.exe (MSVC) if available
    if let Ok(status) = Command::new("windres")
        .arg(&rc_path)
        .args(["-O", "coff", "-o"])
        .arg(&res_path)
        .status()
    {
        if status.success() && res_path.exists() {
            println!("cargo:rustc-link-arg={}", res_path.display());
            return;
        }
    }

    if let Ok(status) = Command::new("rc.exe")
        .arg("/nologo")
        .arg(format!("/fo{}", res_path.display()))
        .arg(&rc_path)
        .status()
    {
        if status.success() && res_path.exists() {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
    }
}
