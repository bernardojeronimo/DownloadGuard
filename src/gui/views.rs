use crate::analyzers::common::Verdict;
use crate::gui::theme::{
    apply_minimal_theme, format_bytes, severity_color, signature_label, verdict_color, Palette,
};
use crate::gui::{ActiveTab, DownloadGuardApp, PendingConfirm, VerdictFilter};
use crate::integrations::clamav::{
    find_clamav_binary, has_clamav_definitions, ClamAvStatus,
};
use crate::integrations::virustotal::{delete_api_key, has_api_key, save_api_key, VirusTotalStatus};
use crate::platform;
use crate::storage::ScanRecord;
use eframe::egui::{
    self, Color32, CornerRadius, Margin, ProgressBar, RichText, Stroke, Vec2,
};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

fn status_dot(ui: &mut egui::Ui, radius: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(radius * 2.0 + 2.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), radius, color);
}

pub fn render_nav_rail(app: &mut DownloadGuardApp, ctx: &egui::Context, p: &Palette) {
    egui::SidePanel::left("nav_rail")
        .exact_width(196.0)
        .resizable(false)
        .frame(
            egui::Frame::NONE
                .fill(p.sidebar)
                .stroke(Stroke::NONE)
                .inner_margin(Margin::symmetric(14, 16)),
        )
        .show(ctx, |ui| {
            // Minimal brand header
            ui.horizontal(|ui| {
                ui.image((app.logo_tex.id(), Vec2::splat(24.0)));
                ui.label(
                    RichText::new("DownloadGuard")
                        .size(15.5)
                        .strong()
                        .color(p.text),
                );
            });
            ui.add_space(4.0);
            let paused = app.state.paused.load(Ordering::Relaxed);
            let (status_txt, status_clr) = if paused {
                ("Paused", p.warn)
            } else {
                ("Protected", p.clean)
            };
            ui.horizontal(|ui| {
                status_dot(ui, 4.0, status_clr);
                ui.label(RichText::new(status_txt).size(12.0).color(status_clr));
            });

            ui.add_space(18.0);

            let quarantined_cnt = app
                .scans
                .iter()
                .filter(|s| s.quarantined && !s.deleted)
                .count();

            let nav_items = [
                (ActiveTab::Dashboard, "Scans".to_string()),
                (ActiveTab::ScanNow, "Scan Now".to_string()),
                (
                    ActiveTab::Quarantine,
                    if quarantined_cnt > 0 {
                        format!("Quarantine ({})", quarantined_cnt)
                    } else {
                        "Quarantine".to_string()
                    },
                ),
                (ActiveTab::Settings, "Settings".to_string()),
            ];

            for (tab, label) in nav_items {
                let active = app.active_tab == tab;
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(13.5)
                        .strong()
                        .color(if active { p.accent } else { p.text }),
                )
                .fill(if active {
                    p.accent.linear_multiply(0.14)
                } else {
                    Color32::TRANSPARENT
                })
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(7))
                .min_size(Vec2::new(ui.available_width(), 34.0));

                if ui.add(btn).clicked() {
                    app.active_tab = tab;
                }
                ui.add_space(2.0);
            }

            // Minimal bottom actions (top-down layout anchored at bottom)
            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Hide").size(12.5).color(p.muted))
                                .fill(Color32::TRANSPARENT),
                        )
                        .clicked()
                    {
                        app.hide_to_tray(ctx);
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Quit").size(12.5).color(p.danger))
                                .fill(Color32::TRANSPARENT),
                        )
                        .clicked()
                    {
                        app.force_quit.store(true, Ordering::SeqCst);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.add_space(4.0);
                if ui
                    .add_sized(
                        [ui.available_width(), 30.0],
                        egui::Button::new(if paused { "Resume" } else { "Pause" }),
                    )
                    .clicked()
                {
                    app.toggle_pause();
                }
                ui.add_space(8.0);
                let watch_name = app
                    .state
                    .watch_dir
                    .lock()
                    .unwrap()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Folder")
                    .to_string();
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Watching: {}", watch_name))
                            .size(11.5)
                            .color(p.muted),
                    )
                    .truncate(),
                );
            });
        });
}

pub fn render_scans_topbar(app: &mut DownloadGuardApp, ctx: &egui::Context, p: &Palette) {
    let (clean_cnt, susp_cnt, mal_cnt) =
        app.scans
            .iter()
            .fold((0usize, 0usize, 0usize), |(c, s, m), r| match r.verdict {
                Verdict::Clean => (c + 1, s, m),
                Verdict::Suspicious => (c, s + 1, m),
                Verdict::Malicious => (c, s, m + 1),
            });

    egui::TopBottomPanel::top("scans_topbar")
        .frame(
            egui::Frame::NONE
                .fill(p.canvas)
                .stroke(Stroke::new(1.0_f32, p.divider))
                .inner_margin(Margin::symmetric(18, 10)),
        )
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut app.search_query)
                        .hint_text("Search files or SHA-256...")
                        .desired_width(240.0),
                );
                ui.add_space(8.0);

                let filters = [
                    (VerdictFilter::All, format!("All ({})", app.scans.len()), p.text),
                    (VerdictFilter::Malicious, format!("Malicious ({})", mal_cnt), p.danger),
                    (VerdictFilter::Suspicious, format!("Suspicious ({})", susp_cnt), p.warn),
                    (VerdictFilter::Clean, format!("Clean ({})", clean_cnt), p.clean),
                ];

                for (vf, label, clr) in filters {
                    let selected = app.filter_verdict == vf;
                    let btn = egui::Button::new(
                        RichText::new(label)
                            .size(12.5)
                            .color(if selected { clr } else { p.muted }),
                    )
                    .fill(if selected {
                        clr.linear_multiply(0.14)
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(6));
                    if ui.add(btn).clicked() {
                        app.filter_verdict = vf;
                    }
                }

                if !app.scans.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Clear History").size(12.5).color(p.muted),
                                )
                                .fill(Color32::TRANSPARENT),
                            )
                            .clicked()
                        {
                            app.pending_confirm = Some(PendingConfirm::ClearHistory);
                        }
                    });
                }
            });
        });
}

pub fn render_scans_list_panel(app: &mut DownloadGuardApp, ctx: &egui::Context, p: &Palette) {
    let q_lower = app.search_query.trim().to_ascii_lowercase();
    let filtered: Vec<ScanRecord> = app
        .scans
        .iter()
        .filter(|s| match app.filter_verdict {
            VerdictFilter::All => true,
            VerdictFilter::Malicious => s.verdict == Verdict::Malicious,
            VerdictFilter::Suspicious => s.verdict == Verdict::Suspicious,
            VerdictFilter::Clean => s.verdict == Verdict::Clean,
        })
        .filter(|s| {
            q_lower.is_empty()
                || s.file_name.to_ascii_lowercase().contains(&q_lower)
                || s.sha256.to_ascii_lowercase().contains(&q_lower)
                || s.summary.to_ascii_lowercase().contains(&q_lower)
        })
        .cloned()
        .collect();

    egui::SidePanel::left("scans_list_panel")
        .default_width(305.0)
        .width_range(240.0..=420.0)
        .frame(
            egui::Frame::NONE
                .fill(p.canvas)
                .stroke(Stroke::new(1.0_f32, p.divider))
                .inner_margin(Margin::symmetric(10, 10)),
        )
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("scans_list_scroll")
                .show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.add_space(20.0);
                        ui.label(
                            RichText::new("No scans yet.\nDrop a file in your watched folder or use Scan Now.")
                                .size(13.0)
                                .color(p.muted),
                        );
                        return;
                    }

                    for rec in &filtered {
                        let selected = app.selected_id == Some(rec.id);
                        let clr = verdict_color(rec.verdict, p);
                        let tag = if rec.deleted {
                            " · Deleted"
                        } else if rec.quarantined {
                            " · Quarantined"
                        } else {
                            ""
                        };

                        let inner = egui::Frame::NONE
                            .fill(if selected {
                                p.surface
                            } else {
                                Color32::TRANSPARENT
                            })
                            .stroke(if selected {
                                Stroke::new(1.0_f32, p.divider)
                            } else {
                                Stroke::NONE
                            })
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    status_dot(ui, 3.8, clr);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&rec.file_name)
                                                .size(13.5)
                                                .strong()
                                                .color(p.text),
                                        )
                                        .truncate(),
                                    );
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} · {} · {}/100{}",
                                            rec.file_type,
                                            format_bytes(rec.file_size),
                                            rec.risk_score,
                                            tag
                                        ))
                                        .size(11.5)
                                        .color(p.muted),
                                    )
                                    .truncate(),
                                );
                            });

                        let click = ui.interact(
                            inner.response.rect,
                            ui.id().with(("scan_row", rec.id)),
                            egui::Sense::click(),
                        );
                        if click.clicked() {
                            app.selected_id = Some(rec.id);
                        }
                        ui.add_space(2.0);
                    }
                });
        });
}

pub fn render_report_panel(app: &mut DownloadGuardApp, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
    let selected = app
        .selected_id
        .or_else(|| app.scans.first().map(|s| s.id))
        .and_then(|id| app.scans.iter().find(|s| s.id == id))
        .cloned();

    let Some(rec) = selected else {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new("Select a scanned file on the left to view its security report.")
                    .size(15.0)
                    .color(p.muted),
            );
        });
        return;
    };

    app.selected_id = Some(rec.id);

    egui::ScrollArea::vertical()
        .id_salt("report_scroll")
        .show(ui, |ui| {
            let clr = verdict_color(rec.verdict, p);

            // Header
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&rec.file_name).size(22.0).strong().color(p.text));
                egui::Frame::NONE
                    .fill(clr.linear_multiply(0.14))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::symmetric(10, 3))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {}/100",
                                rec.verdict.as_str(),
                                rec.risk_score
                            ))
                            .size(12.5)
                            .strong()
                            .color(clr),
                        );
                    });
            });

            ui.add_space(4.0);
            ui.label(RichText::new(&rec.summary).size(14.0).color(p.muted));
            ui.add_space(8.0);
            ui.add(
                ProgressBar::new((rec.risk_score as f32 / 100.0).clamp(0.0, 1.0))
                    .fill(clr)
                    .desired_height(4.0),
            );

            ui.add_space(14.0);

            // Clean Action Strip
            ui.horizontal_wrapped(|ui| {
                if ui.button("Scan ClamAV").clicked() {
                    app.status_banner = format!("Running local ClamAV on '{}'...", rec.file_name);
                    app.spawn_clamav(rec.id, ctx.clone());
                }
                if ui.button("VirusTotal (Hash)").clicked() {
                    app.status_banner = "Checking VirusTotal SHA-256 hash...".to_string();
                    app.spawn_vt_hash(rec.id, ctx.clone());
                }
                if !rec.deleted && ui.button("Reveal in Folder").clicked() {
                    let target = if rec.quarantined {
                        rec.quarantine_path
                            .as_deref()
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from(&rec.file_path))
                    } else {
                        PathBuf::from(&rec.file_path)
                    };
                    if target.exists() || target.parent().is_some_and(|par| par.is_dir()) {
                        platform::open_in_explorer(&target);
                        app.status_banner = format!("Opened Explorer for '{}'.", rec.file_name);
                    } else {
                        app.status_banner =
                            format!("File and parent folder no longer exist: {}", target.display());
                    }
                }
                if !rec.deleted && !rec.quarantined && ui.button("Quarantine").clicked() {
                    app.pending_confirm = Some(PendingConfirm::Quarantine {
                        id: rec.id,
                        name: rec.file_name.clone(),
                    });
                }
                if rec.quarantined
                    && !rec.deleted
                    && ui.button("Restore (Verify SHA-256)").clicked()
                {
                    app.spawn_restore(rec.id, ctx.clone());
                }
                if !rec.deleted
                    && ui
                        .button(RichText::new("Delete").color(p.danger))
                        .clicked()
                {
                    app.pending_confirm = Some(PendingConfirm::Delete {
                        id: rec.id,
                        name: rec.file_name.clone(),
                    });
                }
            });

            ui.add_space(18.0);
            ui.separator();
            ui.add_space(14.0);

            // Section 1: Findings
            ui.label(
                RichText::new(format!("Findings ({})", rec.findings.len()))
                    .size(15.0)
                    .strong()
                    .color(p.text),
            );
            ui.add_space(8.0);

            if rec.findings.is_empty() {
                ui.horizontal(|ui| {
                    status_dot(ui, 4.0, p.clean);
                    ui.label(
                        RichText::new("All clear — no backdoors, macros, scripts, or structural risks found.")
                            .color(p.clean),
                    );
                });
            } else {
                for f in &rec.findings {
                    let s_clr = severity_color(f.severity, p);
                    ui.horizontal_top(|ui| {
                        status_dot(ui, 4.0, s_clr);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("[{:?}] {}", f.severity, f.title))
                                    .strong()
                                    .color(p.text),
                            );
                            ui.label(RichText::new(&f.detail).size(13.0).color(p.muted));
                            ui.label(RichText::new(&f.code).size(11.5).color(p.muted));
                        });
                    });
                    ui.add_space(8.0);
                }
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);

            // Section 2: Integrity & Signature
            ui.label(
                RichText::new("Integrity & Signature")
                    .size(15.0)
                    .strong()
                    .color(p.text),
            );
            ui.add_space(8.0);

            egui::Grid::new("minimal_meta_grid")
                .num_columns(2)
                .spacing([18.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Path").color(p.muted));
                    ui.label(&rec.file_path);
                    ui.end_row();

                    ui.label(RichText::new("Format").color(p.muted));
                    ui.label(format!("{} · {}", rec.file_type, format_bytes(rec.file_size)));
                    ui.end_row();

                    ui.label(RichText::new("Signature").color(p.muted));
                    if let Some(sig) = &rec.signature_info {
                        let (lbl, s_clr) = signature_label(sig.status, p);
                        ui.label(RichText::new(format!("{} — {}", lbl, sig.detail)).color(s_clr));
                    } else {
                        ui.label("N/A");
                    }
                    ui.end_row();

                    ui.label(RichText::new("SHA-256").color(p.muted));
                    ui.horizontal(|ui| {
                        ui.monospace(&rec.sha256);
                        if ui.small_button("Copy").clicked() {
                            ctx.copy_text(rec.sha256.clone());
                            app.status_banner = "Copied SHA-256.".to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("SHA-512").color(p.muted));
                    ui.horizontal(|ui| {
                        let preview = if rec.sha512.len() > 44 {
                            format!("{}...", &rec.sha512[..44])
                        } else {
                            rec.sha512.clone()
                        };
                        ui.monospace(preview);
                        if ui.small_button("Copy").clicked() {
                            ctx.copy_text(rec.sha512.clone());
                            app.status_banner = "Copied SHA-512.".to_string();
                        }
                    });
                    ui.end_row();
                });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);

            // Section 3: Opt-In External Checks
            ui.label(
                RichText::new("External Checks (Permission-Gated)")
                    .size(15.0)
                    .strong()
                    .color(p.text),
            );
            ui.label(
                RichText::new("Hash-only checks never upload file contents.")
                    .size(12.5)
                    .color(p.muted),
            );
            ui.add_space(6.0);

            if let Some(clam) = &rec.clamav {
                let (txt, c_clr) = match &clam.status {
                    ClamAvStatus::Clean => ("ClamAV: Clean".to_string(), p.clean),
                    ClamAvStatus::Infected(sig) => (format!("ClamAV INFECTED: {}", sig), p.danger),
                    ClamAvStatus::NotInstalled => {
                        ("ClamAV: Not installed (winget install Cisco.ClamAV)".to_string(), p.warn)
                    }
                    ClamAvStatus::Error(e) => (format!("ClamAV Error: {}", e), p.warn),
                };
                ui.label(RichText::new(txt).color(c_clr));
            }

            if let Some(vt) = &rec.virustotal {
                match &vt.status {
                    VirusTotalStatus::Found { stats, gui_url } => {
                        let vt_clr = if stats.malicious > 0 { p.danger } else { p.clean };
                        ui.label(
                            RichText::new(format!(
                                "VirusTotal: {} malicious, {} suspicious, {} harmless, {} undetected",
                                stats.malicious, stats.suspicious, stats.harmless, stats.undetected
                            ))
                            .color(vt_clr),
                        );
                        ui.hyperlink_to("Open VirusTotal Report", gui_url);
                    }
                    VirusTotalStatus::NotFound => {
                        ui.label("VirusTotal: Hash not found (404).");
                        if ui
                            .button(RichText::new("Upload File to VirusTotal...").color(p.danger))
                            .clicked()
                        {
                            app.pending_confirm = Some(PendingConfirm::VtUpload {
                                id: rec.id,
                                name: rec.file_name.clone(),
                                sha256: rec.sha256.clone(),
                            });
                        }
                    }
                    VirusTotalStatus::Error { message } => {
                        ui.label(RichText::new(format!("VirusTotal: {}", message)).color(p.warn));
                    }
                }
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.hyperlink_to(
                    "MalwareBazaar (Hash)",
                    format!("https://bazaar.abuse.ch/sample/{}/", rec.sha256),
                );
                ui.label(RichText::new("·").color(p.muted));
                ui.hyperlink_to(
                    "Hybrid Analysis (Hash)",
                    format!("https://www.hybrid-analysis.com/search?query={}", rec.sha256),
                );
            });
        });
}

pub fn render_scan_now_view(app: &mut DownloadGuardApp, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
    ui.vertical(|ui| {
        ui.set_max_width(640.0);
        ui.label(RichText::new("Scan Any File or Folder").size(22.0).strong().color(p.text));
        ui.label(
            RichText::new("100% local static inspection. Drop files anywhere on the window, or pick below.")
                .color(p.muted),
        );
        ui.add_space(20.0);

        egui::Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.divider))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(24))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Drop a file or folder here")
                            .size(15.5)
                            .strong()
                            .color(p.text),
                    );
                    ui.add_space(10.0);
                    if ui
                        .add_sized([190.0, 34.0], egui::Button::new("Choose File..."))
                        .clicked()
                    {
                        if let Some(file) = platform::pick_file_dialog() {
                            app.status_banner = format!("Scanning '{}'...", file.display());
                            app.spawn_scan_file(file, ctx.clone());
                        }
                    }
                });
            });

        ui.add_space(22.0);
        ui.separator();
        ui.add_space(18.0);

        ui.label(RichText::new("Scan Folder").size(16.0).strong().color(p.text));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut app.folder_path)
                    .hint_text("C:\\path\\to\\any\\folder")
                    .desired_width(430.0),
            );
            if ui.button("Browse...").clicked() {
                if let Some(dir) = platform::pick_folder_dialog() {
                    app.folder_path = dir.to_string_lossy().to_string();
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.checkbox(&mut app.folder_recursive, "Include subfolders");
            if ui.button("Scan Folder").clicked() {
                let trimmed = app.folder_path.trim().to_string();
                if !trimmed.is_empty() {
                    app.status_banner = format!("Scanning '{}'...", trimmed);
                    app.spawn_scan_folder(PathBuf::from(trimmed), app.folder_recursive, ctx.clone());
                }
            }
        });
    });
}

pub fn render_quarantine_view(app: &mut DownloadGuardApp, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
    ui.vertical(|ui| {
        ui.set_max_width(720.0);
        ui.label(RichText::new("Quarantine").size(22.0).strong().color(p.text));
        ui.label(
            RichText::new("Quarantined files are disarmed (.quarantined) and verified by SHA-256 on restore.")
                .color(p.muted),
        );
        ui.add_space(16.0);

        let items: Vec<ScanRecord> = app
            .scans
            .iter()
            .filter(|s| s.quarantined || s.verdict != Verdict::Clean)
            .cloned()
            .collect();

        egui::ScrollArea::vertical().show(ui, |ui| {
            if items.is_empty() {
                ui.label(RichText::new("No quarantined or flagged files.").color(p.muted));
                return;
            }
            for rec in items {
                let clr = verdict_color(rec.verdict, p);
                ui.horizontal_wrapped(|ui| {
                    status_dot(ui, 4.0, clr);
                    ui.label(RichText::new(&rec.file_name).strong().color(p.text));
                    if rec.quarantined {
                        ui.label(RichText::new("(Quarantined)").size(12.0).color(p.warn));
                    } else if rec.deleted {
                        ui.label(RichText::new("(Deleted)").size(12.0).color(p.muted));
                    }
                });
                ui.label(RichText::new(&rec.summary).size(12.5).color(p.muted));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("Open Report").clicked() {
                        app.selected_id = Some(rec.id);
                        app.active_tab = ActiveTab::Dashboard;
                    }
                    if rec.quarantined
                        && !rec.deleted
                        && ui.button("Restore (Verify SHA-256)").clicked()
                    {
                        app.spawn_restore(rec.id, ctx.clone());
                    } else if !rec.quarantined && !rec.deleted && ui.button("Quarantine").clicked() {
                        app.pending_confirm = Some(PendingConfirm::Quarantine {
                            id: rec.id,
                            name: rec.file_name.clone(),
                        });
                    }
                    if !rec.deleted
                        && ui
                            .button(RichText::new("Delete").color(p.danger))
                            .clicked()
                    {
                        app.pending_confirm = Some(PendingConfirm::Delete {
                            id: rec.id,
                            name: rec.file_name.clone(),
                        });
                    }
                });
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(10.0);
            }
        });
    });
}

pub fn render_settings_view(app: &mut DownloadGuardApp, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
    ui.vertical(|ui| {
        ui.set_max_width(600.0);
        ui.label(RichText::new("Settings").size(22.0).strong().color(p.text));
        ui.label(
            RichText::new("Configure folder monitoring, local ClamAV, Windows startup, and appearance.")
                .color(p.muted),
        );
        ui.add_space(18.0);

        ui.label(RichText::new("Watched Folder").strong());
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut app.set_watch_dir).desired_width(420.0));
            if ui.button("Browse...").clicked() {
                if let Some(dir) = platform::pick_folder_dialog() {
                    app.set_watch_dir = dir.to_string_lossy().to_string();
                }
            }
        });

        ui.add_space(14.0);
        ui.label(RichText::new("ClamAV Binary (optional)").strong());
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut app.set_clamav_path)
                    .hint_text("C:\\Program Files\\ClamAV\\clamscan.exe")
                    .desired_width(420.0),
            );
            if ui.button("Browse...").clicked() {
                if let Some(bin) = platform::pick_file_dialog() {
                    app.set_clamav_path = bin.to_string_lossy().to_string();
                }
            }
        });
        let custom_clam = (!app.set_clamav_path.trim().is_empty())
            .then_some(app.set_clamav_path.trim());
        let clam_installed = find_clamav_binary(custom_clam).is_some();
        let clam_defs_ready = has_clamav_definitions();
        ui.horizontal(|ui| {
            let (clam_msg, clam_clr) = match (clam_installed, clam_defs_ready) {
                (true, true) => ("ClamAV installed & definitions ready.", p.clean),
                (true, false) => (
                    "ClamAV installed — virus definitions not downloaded yet.",
                    p.warn,
                ),
                (false, _) => (
                    "Not detected (install via `winget install Cisco.ClamAV`).",
                    p.muted,
                ),
            };
            ui.label(RichText::new(clam_msg).size(12.0).color(clam_clr));
            if clam_installed && ui.button("Update ClamAV Definitions").clicked() {
                app.status_banner = "Updating ClamAV definitions via freshclam...".to_string();
                app.spawn_clamav_update(ctx.clone());
            }
        });
        ui.checkbox(
            &mut app.set_clamav_low_ram,
            "ClamAV Low-RAM mode (recent daily.cvd only: ~640 MB RAM & 2x faster)",
        );

        ui.add_space(14.0);
        ui.label(RichText::new("VirusTotal API Key (Windows Credential Manager)").strong());
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut app.set_vt_key)
                    .password(true)
                    .hint_text("Leave blank to keep existing key")
                    .desired_width(420.0),
            );
            if ui.button("Get Free API Key").clicked() {
                platform::open_url_in_browser("https://www.virustotal.com/gui/join-us");
            }
            if app.set_vt_configured && ui.button("Test Key").clicked() {
                app.status_banner = "Verifying VirusTotal API key (hash-only GET)...".to_string();
                app.spawn_vt_test(ctx.clone());
            }
        });
        ui.label(
            RichText::new(if app.set_vt_configured {
                "Saved in Windows Credential Manager."
            } else {
                "Not configured."
            })
            .size(12.0)
            .color(p.muted),
        );
        ui.checkbox(&mut app.set_vt_clear, "Clear saved VirusTotal key");

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(12.0);

        ui.checkbox(&mut app.set_autostart, "Start automatically with Windows (background tray)");
        if ui.checkbox(&mut app.dark_mode, "Dark mode").changed() {
            apply_minimal_theme(ctx, app.dark_mode);
        }

        ui.add_space(16.0);
        if ui
            .add_sized([140.0, 34.0], egui::Button::new("Save Settings"))
            .clicked()
        {
            let dir = app.set_watch_dir.trim().to_string();
            if !dir.is_empty() {
                let pb = PathBuf::from(&dir);
                if std::fs::create_dir_all(&pb).is_ok() {
                    *app.state.watch_dir.lock().unwrap() = pb.clone();
                    let _ = app.state.storage.set_setting("watch_dir", &dir);
                    if let Some(tx) = &app.state.watch_cmd_tx {
                        let _ = tx.send(pb);
                    }
                }
            }

            let clam = app.set_clamav_path.trim().to_string();
            let clam_opt = (!clam.is_empty()).then_some(clam.clone());
            *app.state.clamav_path.lock().unwrap() = clam_opt;
            let _ = app.state.storage.set_setting("clamav_path", &clam);
            let _ = app.state.storage.set_setting(
                "clamav_low_ram",
                if app.set_clamav_low_ram { "1" } else { "0" },
            );

            if platform::set_autostart(app.set_autostart, &app.state.exe_path).is_ok() {
                app.sync_tray_checks();
            }

            if app.set_vt_clear {
                let _ = delete_api_key();
            } else if !app.set_vt_key.trim().is_empty() {
                let _ = save_api_key(app.set_vt_key.trim());
            }
            app.set_vt_configured = has_api_key();
            app.set_vt_key.clear();
            app.set_vt_clear = false;
            app.status_banner = "Settings saved.".to_string();
        }
    });
}
