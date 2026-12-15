use crate::analyzers::common::{Severity, SignatureStatus, Verdict};
use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, Stroke, Vec2};

pub struct Palette {
    pub canvas: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub hover: Color32,
    pub divider: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub clean: Color32,
    pub warn: Color32,
    pub danger: Color32,
}

impl Palette {
    pub fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                canvas: Color32::from_rgb(15, 17, 23),
                sidebar: Color32::from_rgb(20, 23, 32),
                surface: Color32::from_rgb(26, 30, 41),
                hover: Color32::from_rgb(33, 38, 52),
                divider: Color32::from_rgb(38, 43, 56),
                text: Color32::from_rgb(236, 239, 244),
                muted: Color32::from_rgb(139, 148, 166),
                accent: Color32::from_rgb(59, 130, 246),
                clean: Color32::from_rgb(34, 197, 94),
                warn: Color32::from_rgb(245, 158, 11),
                danger: Color32::from_rgb(239, 68, 68),
            }
        } else {
            Self {
                canvas: Color32::from_rgb(255, 255, 255),
                sidebar: Color32::from_rgb(247, 248, 250),
                surface: Color32::from_rgb(243, 244, 246),
                hover: Color32::from_rgb(235, 238, 242),
                divider: Color32::from_rgb(229, 231, 235),
                text: Color32::from_rgb(17, 24, 39),
                muted: Color32::from_rgb(107, 114, 128),
                accent: Color32::from_rgb(37, 99, 235),
                clean: Color32::from_rgb(22, 163, 74),
                warn: Color32::from_rgb(217, 119, 6),
                danger: Color32::from_rgb(220, 38, 38),
            }
        }
    }
}

pub fn apply_minimal_theme(ctx: &egui::Context, dark: bool) {
    let p = Palette::for_mode(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.sidebar;
    visuals.window_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.faint_bg_color = p.surface;
    visuals.extreme_bg_color = p.surface;
    visuals.selection.bg_fill = p.accent.linear_multiply(0.24);
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    // Clean, flat resting widgets without heavy borders
    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = p.surface;
    visuals.widgets.inactive.bg_stroke = Stroke::NONE;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = p.accent.linear_multiply(0.28);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.window_margin = Margin::same(18);
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::new(13.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::new(20.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        FontId::new(12.5, egui::FontFamily::Monospace),
    );
    ctx.set_style(style);
}

pub fn format_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{} B", b)
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{:.2} MB", b as f64 / (1024.0 * 1024.0))
    }
}

pub fn verdict_color(v: Verdict, p: &Palette) -> Color32 {
    match v {
        Verdict::Clean => p.clean,
        Verdict::Suspicious => p.warn,
        Verdict::Malicious => p.danger,
    }
}

pub fn severity_color(s: Severity, p: &Palette) -> Color32 {
    match s {
        Severity::Critical | Severity::High => p.danger,
        Severity::Medium => p.warn,
        Severity::Low | Severity::Info => p.accent,
    }
}

pub fn signature_label(status: SignatureStatus, p: &Palette) -> (&'static str, Color32) {
    match status {
        SignatureStatus::Valid => ("Valid Authenticode Signature", p.clean),
        SignatureStatus::Invalid => ("Invalid / Tampered Signature", p.danger),
        SignatureStatus::Untrusted => ("Untrusted / Expired Certificate", p.warn),
        SignatureStatus::Unsigned => ("Unsigned Executable", p.muted),
        SignatureStatus::NotApplicable => ("Not Applicable (Non-PE)", p.muted),
    }
}
