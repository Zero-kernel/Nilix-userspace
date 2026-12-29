//! Pure-Rust Graphical Installer UI engine shared by both the direct
//! `/dev/fb0` Framebuffer backend (Netinst Live ISO) and the native Wayland
//! (`wl_shm` + `xdg-shell`) backend (Live Weston Desktop ISO).

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use crate::font8x16::FONT_8X16;
use crate::{payload, run_install_with_progress, InstallOptions};

// Palette (dark midnight slate + sky blue / emerald accents, matching UEFI Boot Manager)
const COL_BG: u32 = 0x000B_1120;
const COL_PANEL: u32 = 0x0013_1C31;
const COL_CARD: u32 = 0x001E_293B;
const COL_CARD_HOVER: u32 = 0x0026_354D;
const COL_CARD_ACTIVE: u32 = 0x0016_3356;
const COL_BORDER: u32 = 0x0033_4155;
const COL_BORDER_FOCUS: u32 = 0x0038_BDF8;
const COL_HEADER_BG: u32 = 0x000F_172A;
const COL_TEXT: u32 = 0x00F8_FAFC;
const COL_MUTED: u32 = 0x0094_A3B8;
const COL_ACCENT: u32 = 0x0002_84C7;
const COL_ACCENT_HOVER: u32 = 0x000E_A5E9;
const COL_SUCCESS: u32 = 0x0016_A34A;
const COL_SUCCESS_HOVER: u32 = 0x0022_C55E;
const COL_WARN: u32 = 0x00D9_7706;
const COL_DANGER: u32 = 0x00DC_2626;
const COL_DANGER_HOVER: u32 = 0x00EF_4444;
const COL_INPUT_BG: u32 = 0x000B_1324;
const COL_LOG_BG: u32 = 0x0008_0E1C;

/// Logical progress event emitted by `run_install_with_progress`.
#[derive(Debug, Clone)]
pub enum InstallProgress {
    Stage {
        step: u8,
        total: u8,
        percent: u8,
        label: String,
    },
    Extract {
        entries: usize,
        bytes: u64,
        est_bytes: u64,
    },
    Log(String),
}

/// Summary returned when installation succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallSummary {
    pub disk: String,
    pub hostname: String,
    pub edition: String,
    pub wants_gui: bool,
    pub items: usize,
}

enum WorkerMsg {
    Progress(InstallProgress),
    Done(Result<InstallSummary, String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiExit {
    ExitToShell,
    Reboot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    PointerMove { x: i32, y: i32 },
    PointerDown { x: i32, y: i32, button: u32 },
    PointerUp { x: i32, y: i32, button: u32 },
    KeyChar(char),
    Backspace,
    Enter,
    Escape,
    Tab,
    ArrowUp,
    ArrowDown,
}

/// Action returned to the platform backend after processing an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameAction {
    Continue,
    StartWindowMove,
    Exit(GuiExit),
}

#[derive(Debug, Clone, Copy)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

/// Simple XRGB8888 software canvas.
pub struct Canvas {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u32>,
}

impl Canvas {
    pub fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            pixels: vec![COL_BG; width.saturating_mul(height)],
        }
    }

    pub fn clear(&mut self, color: u32) {
        self.pixels.fill(color);
    }

    #[inline]
    pub fn put_pixel(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 {
            let ux = x as usize;
            let uy = y as usize;
            if ux < self.width && uy < self.height {
                self.pixels[uy * self.width + ux] = color;
            }
        }
    }

    pub fn fill_rect(&mut self, r: Rect, color: u32) {
        let x0 = r.x.max(0) as usize;
        let y0 = r.y.max(0) as usize;
        let x1 = (r.x + r.w).min(self.width as i32).max(0) as usize;
        let y1 = (r.y + r.h).min(self.height as i32).max(0) as usize;
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for y in y0..y1 {
            let row = y * self.width;
            self.pixels[row + x0..row + x1].fill(color);
        }
    }

    pub fn stroke_rect(&mut self, r: Rect, color: u32) {
        if r.w <= 0 || r.h <= 0 {
            return;
        }
        self.fill_rect(Rect::new(r.x, r.y, r.w, 1), color);
        self.fill_rect(Rect::new(r.x, r.y + r.h - 1, r.w, 1), color);
        self.fill_rect(Rect::new(r.x, r.y, 1, r.h), color);
        self.fill_rect(Rect::new(r.x + r.w - 1, r.y, 1, r.h), color);
    }

    pub fn stroke_rect_thick(&mut self, r: Rect, color: u32, thickness: i32) {
        for i in 0..thickness {
            self.stroke_rect(Rect::new(r.x + i, r.y + i, r.w - 2 * i, r.h - 2 * i), color);
        }
    }

    pub fn draw_char(&mut self, x: i32, y: i32, ch: char, color: u32) {
        let code = ch as u32;
        if !(0x20..=0x7E).contains(&code) {
            return;
        }
        let glyph = &FONT_8X16[(code - 0x20) as usize];
        for (row, &bits) in glyph.iter().enumerate() {
            if bits == 0 {
                continue;
            }
            let py = y + row as i32;
            if py < 0 || py >= self.height as i32 {
                continue;
            }
            for col in 0..8 {
                if (bits & (0x80 >> col)) != 0 {
                    let px = x + col;
                    if px >= 0 && px < self.width as i32 {
                        self.pixels[py as usize * self.width + px as usize] = color;
                    }
                }
            }
        }
    }

    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, color: u32) {
        let mut cx = x;
        for ch in text.chars() {
            self.draw_char(cx, y, ch, color);
            cx += 8;
        }
    }

    pub fn draw_text_clipped(&mut self, x: i32, y: i32, max_chars: usize, text: &str, color: u32) {
        let mut cx = x;
        for (idx, ch) in text.chars().enumerate() {
            if idx >= max_chars {
                break;
            }
            self.draw_char(cx, y, ch, color);
            cx += 8;
        }
    }

    /// Draw a crisp 12x18 white-with-black-outline software pointer cursor (used on `/dev/fb0`).
    pub fn draw_cursor(&mut self, mx: i32, my: i32) {
        const CURSOR: [&str; 16] = [
            "X...........",
            "XX..........",
            "XWX.........",
            "XWWX........",
            "XWWWX.......",
            "XWWWWX......",
            "XWWWWWX.....",
            "XWWWWWWX....",
            "XWWWWWWWX...",
            "XWWWWWWWWX..",
            "XWWWWWXXXXX.",
            "XWWXWWX.....",
            "XWX.XWWX....",
            "XX..XWWX....",
            "X....XWWX...",
            "......XX....",
        ];
        for (dy, row) in CURSOR.iter().enumerate() {
            for (dx, ch) in row.bytes().enumerate() {
                match ch {
                    b'X' => self.put_pixel(mx + dx as i32, my + dy as i32, 0x0000_0000),
                    b'W' => self.put_pixel(mx + dx as i32, my + dy as i32, 0x00FF_FFFF),
                    _ => {}
                }
            }
        }
    }
}

struct EditionInfo {
    profile: &'static str,
    title: &'static str,
    desc: &'static str,
    est_bytes: u64,
}

const EDITIONS: [EditionInfo; 7] = [
    EditionInfo {
        profile: "glibc-gnome",
        title: "GNOME Workstation (Wayland)",
        desc: "GNOME Shell 48, EGL/GBM, Firefox, Apps",
        est_bytes: 1_550_000_000,
    },
    EditionInfo {
        profile: "glibc-kde",
        title: "KDE Plasma 6 (Wayland)",
        desc: "KWin Wayland, Plasma Shell, Konsole",
        est_bytes: 1_850_000_000,
    },
    EditionInfo {
        profile: "glibc-wayland",
        title: "Wayland Desktop (Lightweight)",
        desc: "Weston compositor, Foot terminal, Mesa",
        est_bytes: 724_000_000,
    },
    EditionInfo {
        profile: "glibc-x11",
        title: "X11 Desktop",
        desc: "Xorg, Openbox, Tint2 panel, GTK3",
        est_bytes: 650_000_000,
    },
    EditionInfo {
        profile: "glibc-workstation",
        title: "Wayland Workstation",
        desc: "Wayland Desktop plus all six toolchains",
        est_bytes: 2_400_000_000,
    },
    EditionInfo {
        profile: "glibc-base",
        title: "Server & Minimal CLI (glibc 2.41)",
        desc: "GNU Bash, Coreutils, networking & rescue",
        est_bytes: 125_000_000,
    },
    EditionInfo {
        profile: "live",
        title: "Live Rescue Rootfs (musl)",
        desc: "Lightweight BusyBox + Nilix CLI (~20 MiB)",
        est_bytes: 24_000_000,
    },
];

const TOOLCHAINS: [(&str, &str); 6] = [
    ("gcc", "GCC/C++"),
    ("rust", "Rust"),
    ("python", "Python 3"),
    ("node", "Node.js"),
    ("go", "Go"),
    ("java", "Java"),
];

fn default_toolchains(profile: &str) -> [bool; TOOLCHAINS.len()] {
    [profile == "glibc-workstation"; TOOLCHAINS.len()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusField {
    None,
    Hostname,
    Mirror,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScreenState {
    Setup {
        confirming: bool,
        notice: Option<String>,
    },
    Installing {
        step: u8,
        total: u8,
        percent: u8,
        stage_label: String,
        detail: String,
        logs: Vec<String>,
    },
    Complete {
        summary: InstallSummary,
    },
    Failed {
        error: String,
    },
}

pub struct InstallerGui {
    pub width: i32,
    pub height: i32,
    pub mouse_x: i32,
    pub mouse_y: i32,
    pub is_windowed: bool,
    live_version: String,
    disks: Vec<(String, u64)>,
    selected_disk: usize,
    selected_edition: Option<usize>,
    hostname: String,
    mirror: String,
    payload_dir: Option<PathBuf>,
    esp_mb: Option<u64>,
    boot_timeout: u32,
    target_boot_script: Option<PathBuf>,
    toolchains: [bool; 6],
    initial_toolchains: [bool; 6],
    initial_pkgs: Option<Vec<String>>,
    focus: FocusField,
    offline_status: Vec<Option<String>>,
    screen: ScreenState,
    worker_rx: Option<Receiver<WorkerMsg>>,
    pub dirty: bool,
}

impl InstallerGui {
    pub fn new(
        width: usize,
        height: usize,
        is_windowed: bool,
        opts: &InstallOptions,
        disks: Vec<(String, u64)>,
        live_version: String,
    ) -> Self {
        let selected_edition = EDITIONS.iter().position(|e| e.profile == opts.profile);
        let notice = selected_edition.is_none().then(|| {
            format!(
                "Unsupported profile '{}'. Select a system edition.",
                opts.profile
            )
        });
        let selected_disk = opts
            .disk
            .as_deref()
            .and_then(|d| disks.iter().position(|(p, _)| p == d))
            .unwrap_or(0);

        let toolchains = match &opts.pkgs {
            Some(pkgs) => TOOLCHAINS.map(|(id, _)| pkgs.iter().any(|p| p == id)),
            None => default_toolchains(&opts.profile),
        };

        let mut gui = Self {
            width: width as i32,
            height: height as i32,
            mouse_x: (width as i32) / 2,
            mouse_y: (height as i32) / 2,
            is_windowed,
            live_version,
            disks,
            selected_disk,
            selected_edition,
            hostname: opts.hostname.clone(),
            mirror: opts
                .mirror
                .clone()
                .or_else(payload::read_default_mirror_conf)
                .unwrap_or_default(),
            payload_dir: opts.payload_dir.clone(),
            esp_mb: opts.esp_mb,
            boot_timeout: opts.boot_timeout,
            target_boot_script: opts.target_boot_script.clone(),
            toolchains,
            initial_toolchains: toolchains,
            initial_pkgs: opts.pkgs.clone(),
            focus: FocusField::None,
            offline_status: Vec::new(),
            screen: ScreenState::Setup {
                confirming: false,
                notice,
            },
            worker_rx: None,
            dirty: true,
        };
        gui.refresh_sources();
        gui
    }

    // Keep card badges, the mirror prompt and install preflight on the same
    // payload selection. Probe on package changes, never on redraw.
    fn refresh_sources(&mut self) {
        self.offline_status = EDITIONS
            .iter()
            .map(|ed| {
                if ed.profile == "live" {
                    return Some("Built-in Live initramfs".to_string());
                }
                let pkgs = self.packages_for(ed.profile);
                let effective = payload::resolve_effective_edition(ed.profile, pkgs.as_deref());
                payload::resolve_offline_payload(
                    &self.live_version,
                    ed.profile,
                    &effective,
                    pkgs.as_deref(),
                    self.payload_dir.as_deref(),
                )
                .ok()
                .flatten()
                .map(|r| r.describe())
            })
            .collect();
    }

    fn panel_rect(&self) -> Rect {
        let pw = self.width.min(960);
        let ph = self.height.min(640);
        Rect::new((self.width - pw) / 2, (self.height - ph) / 2, pw, ph)
    }

    fn header_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x, p.y, p.w, 52)
    }

    fn notice_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + 24, p.y + p.h - 104, p.w - 48, 30)
    }

    fn edition_rect(&self, idx: usize) -> Rect {
        let p = self.panel_rect();
        let top = p.y + 92;
        // Reserve the confirmation and action bars even on a 480px framebuffer.
        let stride = (self.notice_rect().y - top) / EDITIONS.len() as i32;
        Rect::new(p.x + 24, top + idx as i32 * stride, 436, stride - 4)
    }

    fn disk_rect(&self, idx: usize) -> Rect {
        let p = self.panel_rect();
        let right_x = p.x + 484;
        let right_w = p.w - 508;
        Rect::new(right_x, p.y + 92 + (idx as i32) * 44, right_w, 38)
    }

    fn hostname_rect(&self) -> Rect {
        let p = self.panel_rect();
        let right_x = p.x + 484;
        let right_w = p.w - 508;
        Rect::new(right_x, p.y + 214, right_w, 36)
    }

    fn mirror_rect(&self) -> Rect {
        let p = self.panel_rect();
        let right_x = p.x + 484;
        let right_w = p.w - 508;
        Rect::new(right_x, p.y + 312, right_w, 36)
    }

    fn mirror_preset_rect(&self) -> Rect {
        let m = self.mirror_rect();
        Rect::new(m.x, m.y + 42, 292, 28)
    }

    fn toolchain_rect(&self, idx: usize) -> Rect {
        let p = self.panel_rect();
        let right_x = p.x + 484;
        let right_w = p.w - 508;
        let col = (idx % 3) as i32;
        let row = (idx / 3) as i32;
        let gap = 8;
        let cw = (right_w - gap * 2) / 3;
        Rect::new(right_x + col * (cw + gap), p.y + 424 + row * 40, cw, 32)
    }

    fn exit_btn_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + 24, p.y + p.h - 62, 160, 40)
    }

    fn install_btn_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + p.w - 234, p.y + p.h - 62, 210, 40)
    }

    fn confirm_cancel_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + p.w - 376, p.y + p.h - 62, 128, 40)
    }

    fn confirm_go_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + p.w - 234, p.y + p.h - 62, 210, 40)
    }

    fn reboot_btn_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + p.w / 2 - 230, p.y + 370, 220, 46)
    }

    fn finish_shell_btn_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + p.w / 2 + 10, p.y + 370, 220, 46)
    }

    fn retry_btn_rect(&self) -> Rect {
        let p = self.panel_rect();
        Rect::new(p.x + p.w / 2 - 110, p.y + 380, 220, 44)
    }

    fn select_edition(&mut self, index: usize) {
        self.selected_edition = Some(index);
        // Preserve edits, but compare them against the selected profile's defaults.
        if self.initial_pkgs.is_none() {
            let was_default = self.toolchains == self.initial_toolchains;
            self.initial_toolchains = default_toolchains(EDITIONS[index].profile);
            if was_default {
                self.toolchains = self.initial_toolchains;
            } else if self.toolchains == self.initial_toolchains {
                // The edited list now resolves to implicit packages on every card.
                self.refresh_sources();
            }
        }
        self.screen = ScreenState::Setup {
            confirming: false,
            notice: None,
        };
        self.dirty = true;
    }

    fn current_offline_source(&self) -> Option<&str> {
        self.offline_status.get(self.selected_edition?)?.as_deref()
    }

    fn current_has_offline(&self) -> bool {
        self.current_offline_source().is_some()
    }

    fn build_install_options(&self) -> Result<InstallOptions, String> {
        let Some((disk_path, _)) = self.disks.get(self.selected_disk) else {
            return Err("No eligible target disk (>= 64 MiB) detected.".to_string());
        };
        let index = self
            .selected_edition
            .ok_or("Select a supported system edition.")?;
        let edition = &EDITIONS[index];
        let hostname = if self.hostname.trim().is_empty() {
            "nilix".to_string()
        } else {
            self.hostname.trim().to_string()
        };
        // The mirror input is hidden for local payloads. Keep its draft for
        // later edits, without letting it block an offline installation.
        let offline = self.current_has_offline();
        let mirror = if offline || self.mirror.trim().is_empty() {
            None
        } else {
            let trimmed = self.mirror.trim().trim_end_matches('/').to_string();
            if !trimmed.starts_with("http://") {
                return Err("HTTP mirror URL must start with http://".to_string());
            }
            Some(trimmed)
        };
        if edition.profile != "live" && !offline && mirror.is_none() {
            return Err(format!(
                "No offline payload for '{}' on this ISO. Click the QEMU host mirror button or enter an http:// URL.",
                self.effective_title()
            ));
        }

        Ok(InstallOptions {
            auto: true,
            disk: Some(disk_path.clone()),
            hostname,
            esp_mb: self.esp_mb,
            boot_timeout: self.boot_timeout,
            target_boot_script: self.target_boot_script.clone(),
            profile: edition.profile.to_string(),
            pkgs: self.selected_pkgs(),
            mirror,
            payload_dir: self.payload_dir.clone(),
        })
    }

    fn selected_pkgs(&self) -> Option<Vec<String>> {
        self.packages_for(EDITIONS[self.selected_edition?].profile)
    }

    fn packages_for(&self, profile: &str) -> Option<Vec<String>> {
        // Untouched and restored selections must preserve None vs an explicit empty list.
        if self.toolchains != self.initial_toolchains {
            let mut list = Vec::new();
            match profile {
                "glibc-wayland" | "glibc-workstation" => list.push("wayland".to_string()),
                "glibc-x11" => list.push("x11".to_string()),
                _ => {}
            }
            for (i, (id, _)) in TOOLCHAINS.iter().enumerate() {
                if self.toolchains[i] {
                    list.push((*id).to_string());
                }
            }
            Some(list)
        } else {
            self.initial_pkgs.clone()
        }
    }

    fn effective_title(&self) -> String {
        let Some(index) = self.selected_edition else {
            return "No edition selected".to_string();
        };
        let profile = EDITIONS[index].profile;
        let pkgs = self.selected_pkgs();
        // A mixed X11 selection may use a Wayland edition as its fallback
        // tarball. That edition's name does not describe the requested overlays.
        if let Some(list) = pkgs.as_deref().filter(|_| profile != "live") {
            if list.len() > 1 && list.iter().any(|id| id == "x11") {
                let display = if list.iter().any(|id| id == "wayland") {
                    "X11 + Wayland"
                } else {
                    "X11"
                };
                return match self.toolchains.iter().filter(|&&on| on).count() {
                    0 => display.to_string(),
                    1 => format!("{display} + 1 toolchain"),
                    n => format!("{display} + {n} toolchains"),
                };
            }
        }
        let effective = payload::resolve_effective_edition(profile, pkgs.as_deref());
        EDITIONS
            .iter()
            .find(|ed| ed.profile == effective)
            .map(|ed| ed.title.to_string())
            .unwrap_or(effective)
    }

    fn start_install(&mut self) {
        match self.build_install_options() {
            Ok(opts) => {
                let (tx, rx) = mpsc::channel();
                let profile =
                    payload::resolve_effective_edition(&opts.profile, opts.pkgs.as_deref());
                let est_bytes = EDITIONS
                    .iter()
                    .find(|ed| ed.profile == profile)
                    .map_or(0, |ed| ed.est_bytes);
                let disk = opts.disk.clone().unwrap_or_default();
                self.screen = ScreenState::Installing {
                    step: 0,
                    total: 6,
                    percent: 2,
                    stage_label: format!("Preparing to install Nilix OS on {}...", disk),
                    detail: "Running preflight verification...".to_string(),
                    logs: vec![format!(
                        "[nilix-install] Starting install: profile={} fallback={} disk={}",
                        opts.profile, profile, disk
                    )],
                };
                self.worker_rx = Some(rx);
                self.dirty = true;
                thread::spawn(move || {
                    let mut on_event = |ev: InstallProgress| {
                        let ev = match ev {
                            InstallProgress::Extract {
                                entries,
                                bytes,
                                est_bytes: _,
                            } => InstallProgress::Extract {
                                entries,
                                bytes,
                                est_bytes,
                            },
                            other => other,
                        };
                        let _ = tx.send(WorkerMsg::Progress(ev));
                    };
                    let res = run_install_with_progress(&opts, &mut on_event);
                    let _ = tx.send(WorkerMsg::Done(res));
                });
            }
            Err(msg) => {
                self.screen = ScreenState::Setup {
                    confirming: false,
                    notice: Some(msg),
                };
                self.dirty = true;
            }
        }
    }

    /// Poll worker progress messages; returns true if the UI state changed.
    pub fn poll_worker(&mut self) -> bool {
        let mut changed = false;
        let mut finish_msg = None;
        if let Some(ref rx) = self.worker_rx {
            while let Ok(msg) = rx.try_recv() {
                changed = true;
                match msg {
                    WorkerMsg::Progress(ev) => {
                        if let ScreenState::Installing {
                            step,
                            total,
                            percent,
                            stage_label,
                            detail,
                            logs,
                        } = &mut self.screen
                        {
                            match ev {
                                InstallProgress::Stage {
                                    step: s,
                                    total: t,
                                    percent: p,
                                    label,
                                } => {
                                    *step = s;
                                    *total = t;
                                    *percent = (*percent).max(p);
                                    *stage_label = label.clone();
                                    logs.push(format!("[{}/{}] {}", s, t, label));
                                }
                                InstallProgress::Extract {
                                    entries,
                                    bytes,
                                    est_bytes,
                                } => {
                                    let mib = bytes / (1024 * 1024);
                                    let frac = (bytes.min(est_bytes) * 70)
                                        .checked_div(est_bytes)
                                        .unwrap_or(35)
                                        as u8;
                                    *percent = (*percent).max(16u8.saturating_add(frac).min(88));
                                    *detail = format!(
                                        "Extracted {} entries ({} MiB written & verifying SHA-256)...",
                                        entries, mib
                                    );
                                }
                                InstallProgress::Log(line) => {
                                    logs.push(line);
                                }
                            }
                            if logs.len() > 14 {
                                let drain = logs.len() - 14;
                                logs.drain(0..drain);
                            }
                        }
                    }
                    WorkerMsg::Done(res) => {
                        finish_msg = Some(res);
                    }
                }
            }
        }
        if let Some(res) = finish_msg {
            self.worker_rx = None;
            self.screen = match res {
                Ok(summary) => ScreenState::Complete { summary },
                Err(error) => ScreenState::Failed { error },
            };
        }
        if changed {
            self.dirty = true;
        }
        changed
    }

    pub fn handle_event(&mut self, ev: InputEvent) -> FrameAction {
        match ev {
            InputEvent::PointerMove { x, y } => {
                let nx = x.clamp(0, self.width.saturating_sub(1));
                let ny = y.clamp(0, self.height.saturating_sub(1));
                if nx != self.mouse_x || ny != self.mouse_y {
                    self.mouse_x = nx;
                    self.mouse_y = ny;
                    self.dirty = true;
                }
                FrameAction::Continue
            }
            InputEvent::PointerDown { x, y, button } => {
                self.mouse_x = x.clamp(0, self.width.saturating_sub(1));
                self.mouse_y = y.clamp(0, self.height.saturating_sub(1));
                self.dirty = true;
                if button != 0x110 {
                    return FrameAction::Continue;
                }
                if self.is_windowed && self.header_rect().contains(x, y) {
                    return FrameAction::StartWindowMove;
                }
                self.handle_click(x, y)
            }
            InputEvent::PointerUp { .. } => FrameAction::Continue,
            InputEvent::KeyChar(ch) => {
                if let ScreenState::Setup { .. } = self.screen {
                    match self.focus {
                        FocusField::Hostname => {
                            if self.hostname.len() < 48
                                && (ch.is_ascii_alphanumeric() || ch == '-' || ch == '.')
                            {
                                self.hostname.push(ch);
                                self.dirty = true;
                            }
                        }
                        FocusField::Mirror => {
                            if self.mirror.len() < 128 && ch.is_ascii_graphic() {
                                self.mirror.push(ch);
                                self.dirty = true;
                            }
                        }
                        FocusField::None => {}
                    }
                }
                FrameAction::Continue
            }
            InputEvent::Backspace => {
                if let ScreenState::Setup { .. } = self.screen {
                    match self.focus {
                        FocusField::Hostname => {
                            self.hostname.pop();
                            self.dirty = true;
                        }
                        FocusField::Mirror => {
                            self.mirror.pop();
                            self.dirty = true;
                        }
                        FocusField::None => {}
                    }
                }
                FrameAction::Continue
            }
            InputEvent::Tab => {
                if let ScreenState::Setup { .. } = self.screen {
                    self.focus = match self.focus {
                        FocusField::None => FocusField::Hostname,
                        FocusField::Hostname => {
                            if self.current_has_offline() {
                                FocusField::None
                            } else {
                                FocusField::Mirror
                            }
                        }
                        FocusField::Mirror => FocusField::None,
                    };
                    self.dirty = true;
                }
                FrameAction::Continue
            }
            InputEvent::ArrowUp | InputEvent::ArrowDown => {
                if let ScreenState::Setup { .. } = self.screen {
                    let count = EDITIONS.len();
                    let next = if ev == InputEvent::ArrowUp {
                        (self.selected_edition.unwrap_or(0) + count - 1) % count
                    } else {
                        self.selected_edition.map_or(0, |i| (i + 1) % count)
                    };
                    self.select_edition(next);
                }
                FrameAction::Continue
            }
            InputEvent::Enter => match &self.screen {
                ScreenState::Setup { confirming, .. } => {
                    if *confirming {
                        self.start_install();
                    } else if let Err(msg) = self.build_install_options() {
                        self.screen = ScreenState::Setup {
                            confirming: false,
                            notice: Some(msg),
                        };
                        self.dirty = true;
                    } else {
                        self.screen = ScreenState::Setup {
                            confirming: true,
                            notice: None,
                        };
                        self.dirty = true;
                    }
                    FrameAction::Continue
                }
                ScreenState::Complete { .. } => FrameAction::Exit(GuiExit::Reboot),
                ScreenState::Failed { .. } => {
                    self.screen = ScreenState::Setup {
                        confirming: false,
                        notice: None,
                    };
                    self.dirty = true;
                    FrameAction::Continue
                }
                ScreenState::Installing { .. } => FrameAction::Continue,
            },
            InputEvent::Escape => match &self.screen {
                ScreenState::Setup {
                    confirming: true, ..
                } => {
                    self.screen = ScreenState::Setup {
                        confirming: false,
                        notice: None,
                    };
                    self.dirty = true;
                    FrameAction::Continue
                }
                ScreenState::Setup { .. }
                | ScreenState::Complete { .. }
                | ScreenState::Failed { .. } => FrameAction::Exit(GuiExit::ExitToShell),
                ScreenState::Installing { .. } => FrameAction::Continue,
            },
        }
    }

    fn handle_click(&mut self, x: i32, y: i32) -> FrameAction {
        match self.screen.clone() {
            ScreenState::Setup { confirming, .. } => {
                self.focus = FocusField::None;
                if self.exit_btn_rect().contains(x, y) {
                    return FrameAction::Exit(GuiExit::ExitToShell);
                }
                if confirming {
                    if self.confirm_go_rect().contains(x, y) {
                        self.start_install();
                        return FrameAction::Continue;
                    }
                    if self.confirm_cancel_rect().contains(x, y) {
                        self.screen = ScreenState::Setup {
                            confirming: false,
                            notice: None,
                        };
                        return FrameAction::Continue;
                    }
                } else if self.install_btn_rect().contains(x, y) {
                    match self.build_install_options() {
                        Ok(_) => {
                            self.screen = ScreenState::Setup {
                                confirming: true,
                                notice: None,
                            };
                        }
                        Err(msg) => {
                            self.screen = ScreenState::Setup {
                                confirming: false,
                                notice: Some(msg),
                            };
                        }
                    }
                    return FrameAction::Continue;
                }

                for i in 0..EDITIONS.len() {
                    if self.edition_rect(i).contains(x, y) {
                        self.select_edition(i);
                        return FrameAction::Continue;
                    }
                }

                for i in 0..self.disks.len().min(2) {
                    if self.disk_rect(i).contains(x, y) {
                        self.selected_disk = i;
                        self.screen = ScreenState::Setup {
                            confirming: false,
                            notice: None,
                        };
                        return FrameAction::Continue;
                    }
                }

                if self.hostname_rect().contains(x, y) {
                    self.focus = FocusField::Hostname;
                    return FrameAction::Continue;
                }

                if !self.current_has_offline() {
                    if self.mirror_rect().contains(x, y) {
                        self.focus = FocusField::Mirror;
                        return FrameAction::Continue;
                    }
                    if self.mirror_preset_rect().contains(x, y) {
                        self.mirror = "http://10.0.2.2:18080".to_string();
                        self.screen = ScreenState::Setup {
                            confirming: false,
                            notice: None,
                        };
                        return FrameAction::Continue;
                    }
                }

                for i in 0..TOOLCHAINS.len() {
                    if self.toolchain_rect(i).contains(x, y) {
                        self.toolchains[i] = !self.toolchains[i];
                        self.refresh_sources();
                        self.screen = ScreenState::Setup {
                            confirming: false,
                            notice: None,
                        };
                        return FrameAction::Continue;
                    }
                }
                FrameAction::Continue
            }
            ScreenState::Installing { .. } => FrameAction::Continue,
            ScreenState::Complete { .. } => {
                if self.reboot_btn_rect().contains(x, y) {
                    FrameAction::Exit(GuiExit::Reboot)
                } else if self.finish_shell_btn_rect().contains(x, y) {
                    FrameAction::Exit(GuiExit::ExitToShell)
                } else {
                    FrameAction::Continue
                }
            }
            ScreenState::Failed { .. } => {
                if self.retry_btn_rect().contains(x, y) {
                    self.screen = ScreenState::Setup {
                        confirming: false,
                        notice: None,
                    };
                }
                FrameAction::Continue
            }
        }
    }

    pub fn render(&self, canvas: &mut Canvas, draw_software_cursor: bool) {
        canvas.clear(COL_BG);
        let p = self.panel_rect();
        canvas.fill_rect(p, COL_PANEL);
        canvas.stroke_rect(p, COL_BORDER);

        // Top Header Bar
        let hdr = self.header_rect();
        canvas.fill_rect(hdr, COL_HEADER_BG);
        canvas.fill_rect(Rect::new(hdr.x, hdr.y + hdr.h - 1, hdr.w, 1), COL_BORDER);
        canvas.draw_text(
            hdr.x + 24,
            hdr.y + 18,
            &format!(
                "Nilix OS {} Graphical Installer  (GNU/glibc 2.41 - x86_64 UEFI)",
                self.live_version
            ),
            COL_TEXT,
        );
        let badge_text = if self.current_has_offline() {
            "OFFLINE READY"
        } else {
            "NETINST HTTP"
        };
        let badge_col = if self.current_has_offline() {
            COL_SUCCESS
        } else {
            COL_WARN
        };
        let badge_r = Rect::new(hdr.x + hdr.w - 156, hdr.y + 13, 132, 26);
        canvas.fill_rect(badge_r, badge_col);
        canvas.draw_text(badge_r.x + 14, badge_r.y + 5, badge_text, COL_TEXT);

        match &self.screen {
            ScreenState::Setup { confirming, notice } => {
                self.render_setup(canvas, p, *confirming, notice.as_deref());
            }
            ScreenState::Installing {
                step,
                total,
                percent,
                stage_label,
                detail,
                logs,
            } => {
                self.render_installing(
                    canvas,
                    p,
                    *step,
                    *total,
                    *percent,
                    stage_label,
                    detail,
                    logs,
                );
            }
            ScreenState::Complete { summary } => {
                self.render_complete(canvas, p, summary);
            }
            ScreenState::Failed { error } => {
                self.render_failed(canvas, p, error);
            }
        }

        if draw_software_cursor {
            canvas.draw_cursor(self.mouse_x, self.mouse_y);
        }
    }

    fn render_setup(&self, canvas: &mut Canvas, p: Rect, confirming: bool, notice: Option<&str>) {
        // Left Column: Editions
        canvas.draw_text(
            p.x + 24,
            p.y + 66,
            "1. Select Desktop / System Edition",
            COL_MUTED,
        );
        for (i, ed) in EDITIONS.iter().enumerate() {
            let r = self.edition_rect(i);
            let selected = Some(i) == self.selected_edition;
            let hovered = r.contains(self.mouse_x, self.mouse_y);
            let bg = if selected {
                COL_CARD_ACTIVE
            } else if hovered {
                COL_CARD_HOVER
            } else {
                COL_CARD
            };
            canvas.fill_rect(r, bg);
            if selected {
                canvas.stroke_rect_thick(r, COL_BORDER_FOCUS, 2);
            } else {
                canvas.stroke_rect(r, COL_BORDER);
            }
            // Radio dot
            let dot = Rect::new(r.x + 14, r.y + (r.h - 14) / 2, 14, 14);
            canvas.stroke_rect(
                dot,
                if selected {
                    COL_BORDER_FOCUS
                } else {
                    COL_MUTED
                },
            );
            if selected {
                canvas.fill_rect(Rect::new(dot.x + 3, dot.y + 3, 8, 8), COL_BORDER_FOCUS);
            }
            let title_y = r.y + (r.h - 32) / 2;
            canvas.draw_text(r.x + 38, title_y, ed.title, COL_TEXT);
            canvas.draw_text(r.x + 38, title_y + 16, ed.desc, COL_MUTED);

            // Offline indicator tag
            let has_off = self
                .offline_status
                .get(i)
                .and_then(|s| s.as_ref())
                .is_some();
            let tag = if has_off { "[Offline]" } else { "[Netinst]" };
            let tcol = if has_off { COL_SUCCESS_HOVER } else { COL_WARN };
            canvas.draw_text(r.x + r.w - 86, title_y, tag, tcol);
        }

        // Right Column: Target Disk
        let rx = p.x + 484;
        canvas.draw_text(rx, p.y + 66, "2. Target Installation Disk", COL_MUTED);
        if self.disks.is_empty() {
            let r = self.disk_rect(0);
            canvas.fill_rect(r, COL_CARD);
            canvas.stroke_rect(r, COL_DANGER);
            canvas.draw_text(
                r.x + 12,
                r.y + 11,
                "No eligible disks >= 64 MiB found",
                COL_DANGER_HOVER,
            );
        } else {
            for (i, (path, bytes)) in self.disks.iter().take(2).enumerate() {
                let r = self.disk_rect(i);
                let selected = i == self.selected_disk;
                let hovered = r.contains(self.mouse_x, self.mouse_y);
                canvas.fill_rect(
                    r,
                    if selected {
                        COL_CARD_ACTIVE
                    } else if hovered {
                        COL_CARD_HOVER
                    } else {
                        COL_CARD
                    },
                );
                canvas.stroke_rect(
                    r,
                    if selected {
                        COL_BORDER_FOCUS
                    } else {
                        COL_BORDER
                    },
                );
                let label = format!("{}  ({} MiB)", path, bytes / (1024 * 1024));
                canvas.draw_text(r.x + 14, r.y + 11, &label, COL_TEXT);
            }
        }

        // Hostname
        canvas.draw_text(rx, p.y + 190, "3. Hostname", COL_MUTED);
        let hr = self.hostname_rect();
        canvas.fill_rect(hr, COL_INPUT_BG);
        canvas.stroke_rect(
            hr,
            if self.focus == FocusField::Hostname {
                COL_BORDER_FOCUS
            } else {
                COL_BORDER
            },
        );
        let host_display = if self.focus == FocusField::Hostname {
            format!("{}_", self.hostname)
        } else {
            self.hostname.clone()
        };
        canvas.draw_text_clipped(hr.x + 12, hr.y + 10, 50, &host_display, COL_TEXT);

        // Installation Source / Netinst Mirror
        canvas.draw_text(rx, p.y + 286, "4. Payload Source", COL_MUTED);
        let mr = self.mirror_rect();
        if let Some(desc) = self.current_offline_source() {
            canvas.fill_rect(mr, COL_CARD);
            canvas.stroke_rect(mr, COL_SUCCESS);
            canvas.draw_text_clipped(mr.x + 12, mr.y + 10, 54, desc, COL_SUCCESS_HOVER);
        } else {
            canvas.fill_rect(mr, COL_INPUT_BG);
            canvas.stroke_rect(
                mr,
                if self.focus == FocusField::Mirror {
                    COL_BORDER_FOCUS
                } else {
                    COL_WARN
                },
            );
            let mdisp = if self.mirror.is_empty() {
                if self.focus == FocusField::Mirror {
                    "_".to_string()
                } else {
                    "Click to enter http://... mirror URL".to_string()
                }
            } else if self.focus == FocusField::Mirror {
                format!("{}_", self.mirror)
            } else {
                self.mirror.clone()
            };
            let mcol = if self.mirror.is_empty() && self.focus != FocusField::Mirror {
                COL_MUTED
            } else {
                COL_TEXT
            };
            canvas.draw_text_clipped(mr.x + 12, mr.y + 10, 54, &mdisp, mcol);

            let pr = self.mirror_preset_rect();
            let phov = pr.contains(self.mouse_x, self.mouse_y);
            canvas.fill_rect(pr, if phov { COL_CARD_HOVER } else { COL_CARD });
            canvas.stroke_rect(pr, COL_BORDER_FOCUS);
            canvas.draw_text(
                pr.x + 10,
                pr.y + 6,
                "Use Local Mirror (10.0.2.2:18080)",
                COL_TEXT,
            );
        }

        // Optional Toolchains
        canvas.draw_text(
            rx,
            p.y + 398,
            "5. Developer Toolchains (click to toggle)",
            COL_MUTED,
        );
        for (i, (_, label)) in TOOLCHAINS.iter().enumerate() {
            let r = self.toolchain_rect(i);
            let on = self.toolchains[i];
            let hov = r.contains(self.mouse_x, self.mouse_y);
            canvas.fill_rect(
                r,
                if on {
                    COL_CARD_ACTIVE
                } else if hov {
                    COL_CARD_HOVER
                } else {
                    COL_CARD
                },
            );
            canvas.stroke_rect(r, if on { COL_BORDER_FOCUS } else { COL_BORDER });
            let mark = if on { "[x]" } else { "[ ]" };
            canvas.draw_text(
                r.x + 10,
                r.y + 8,
                &format!("{} {}", mark, label),
                if on { COL_TEXT } else { COL_MUTED },
            );
        }

        // Inline notice (validation / error)
        if let Some(msg) = notice {
            let nr = self.notice_rect();
            canvas.fill_rect(nr, 0x003B_1518);
            canvas.stroke_rect(nr, COL_DANGER);
            canvas.draw_text_clipped(nr.x + 12, nr.y + 7, 110, msg, COL_TEXT);
        } else if confirming {
            let disk = self
                .disks
                .get(self.selected_disk)
                .map(|(d, _)| d.as_str())
                .unwrap_or("/dev/vda");
            let ed = self.effective_title();
            let nr = self.notice_rect();
            canvas.fill_rect(nr, 0x003B_1F14);
            canvas.stroke_rect(nr, COL_WARN);
            canvas.draw_text_clipped(
                nr.x + 12,
                nr.y + 7,
                110,
                &format!("WARNING! Erase all data on {}? You selected {}.", disk, ed),
                COL_TEXT,
            );
        }

        // Bottom Action Bar
        canvas.fill_rect(Rect::new(p.x, p.y + p.h - 72, p.w, 1), COL_BORDER);
        let ex = self.exit_btn_rect();
        let ex_hov = ex.contains(self.mouse_x, self.mouse_y);
        canvas.fill_rect(ex, if ex_hov { COL_CARD_HOVER } else { COL_CARD });
        canvas.stroke_rect(ex, COL_BORDER);
        canvas.draw_text(ex.x + 30, ex.y + 12, "Exit (Esc)", COL_TEXT);

        if confirming {
            let cr = self.confirm_cancel_rect();
            let c_hov = cr.contains(self.mouse_x, self.mouse_y);
            canvas.fill_rect(cr, if c_hov { COL_CARD_HOVER } else { COL_CARD });
            canvas.stroke_rect(cr, COL_BORDER);
            canvas.draw_text(cr.x + 38, cr.y + 12, "Cancel", COL_TEXT);

            let gr = self.confirm_go_rect();
            let g_hov = gr.contains(self.mouse_x, self.mouse_y);
            canvas.fill_rect(gr, if g_hov { COL_DANGER_HOVER } else { COL_DANGER });
            canvas.draw_text(gr.x + 22, gr.y + 12, "Confirm & Erase Disk", COL_TEXT);
        } else {
            let ir = self.install_btn_rect();
            let i_hov = ir.contains(self.mouse_x, self.mouse_y);
            canvas.fill_rect(ir, if i_hov { COL_ACCENT_HOVER } else { COL_ACCENT });
            canvas.draw_text(ir.x + 38, ir.y + 12, "Install Nilix OS", COL_TEXT);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_installing(
        &self,
        canvas: &mut Canvas,
        p: Rect,
        step: u8,
        total: u8,
        percent: u8,
        stage_label: &str,
        detail: &str,
        logs: &[String],
    ) {
        let ed = self.effective_title();
        canvas.draw_text(
            p.x + 40,
            p.y + 84,
            &format!("Installing Nilix OS. You selected {}.", ed),
            COL_TEXT,
        );
        canvas.draw_text_clipped(
            p.x + 40,
            p.y + 114,
            106,
            &format!("Step [{}/{}]: {}", step, total, stage_label),
            COL_BORDER_FOCUS,
        );

        // Progress bar
        let bar = Rect::new(p.x + 40, p.y + 148, p.w - 80, 32);
        canvas.fill_rect(bar, COL_INPUT_BG);
        canvas.stroke_rect(bar, COL_BORDER);
        let fill_w = ((bar.w - 4) * (percent.min(100) as i32)) / 100;
        if fill_w > 0 {
            canvas.fill_rect(
                Rect::new(bar.x + 2, bar.y + 2, fill_w, bar.h - 4),
                COL_ACCENT_HOVER,
            );
        }
        canvas.draw_text(
            bar.x + bar.w / 2 - 16,
            bar.y + 8,
            &format!("{}%", percent.min(100)),
            COL_TEXT,
        );
        canvas.draw_text_clipped(p.x + 40, p.y + 190, 108, detail, COL_MUTED);

        // Live log box
        let log_box = Rect::new(p.x + 40, p.y + 224, p.w - 80, 340);
        canvas.fill_rect(log_box, COL_LOG_BG);
        canvas.stroke_rect(log_box, COL_BORDER);
        for (i, line) in logs.iter().enumerate() {
            canvas.draw_text_clipped(
                log_box.x + 14,
                log_box.y + 14 + (i as i32) * 22,
                104,
                line,
                COL_MUTED,
            );
        }
    }

    fn render_complete(&self, canvas: &mut Canvas, p: Rect, summary: &InstallSummary) {
        let box_r = Rect::new(p.x + 80, p.y + 120, p.w - 160, 210);
        canvas.fill_rect(box_r, 0x0010_2E20);
        canvas.stroke_rect_thick(box_r, COL_SUCCESS_HOVER, 2);

        canvas.draw_text(
            box_r.x + 32,
            box_r.y + 28,
            "Nilix OS Installation Complete!",
            COL_SUCCESS_HOVER,
        );
        canvas.draw_text(
            box_r.x + 32,
            box_r.y + 68,
            &format!("Target Disk : {}", summary.disk),
            COL_TEXT,
        );
        canvas.draw_text(
            box_r.x + 32,
            box_r.y + 94,
            &format!(
                "Edition     : {} ({} items)",
                summary.edition, summary.items
            ),
            COL_TEXT,
        );
        canvas.draw_text(
            box_r.x + 32,
            box_r.y + 120,
            &format!("Hostname    : {}", summary.hostname),
            COL_TEXT,
        );
        canvas.draw_text(
            box_r.x + 32,
            box_r.y + 146,
            &format!(
                "Default Boot: {}",
                if summary.wants_gui {
                    "Graphical Desktop (nilix.gui=1)"
                } else {
                    "Console CLI"
                }
            ),
            COL_BORDER_FOCUS,
        );

        let rb = self.reboot_btn_rect();
        let rb_hov = rb.contains(self.mouse_x, self.mouse_y);
        canvas.fill_rect(
            rb,
            if rb_hov {
                COL_SUCCESS_HOVER
            } else {
                COL_SUCCESS
            },
        );
        canvas.draw_text(rb.x + 28, rb.y + 15, "Reboot into Nilix OS", COL_TEXT);

        let sb = self.finish_shell_btn_rect();
        let sb_hov = sb.contains(self.mouse_x, self.mouse_y);
        canvas.fill_rect(sb, if sb_hov { COL_CARD_HOVER } else { COL_CARD });
        canvas.stroke_rect(sb, COL_BORDER);
        canvas.draw_text(sb.x + 30, sb.y + 15, "Return to Live Mode", COL_TEXT);
    }

    fn render_failed(&self, canvas: &mut Canvas, p: Rect, error: &str) {
        let box_r = Rect::new(p.x + 80, p.y + 140, p.w - 160, 190);
        canvas.fill_rect(box_r, 0x0033_1317);
        canvas.stroke_rect_thick(box_r, COL_DANGER_HOVER, 2);

        canvas.draw_text(
            box_r.x + 32,
            box_r.y + 28,
            "Installation Failed",
            COL_DANGER_HOVER,
        );
        // Word-wrap error across up to 4 lines
        let chars: Vec<char> = error.chars().collect();
        for (line_idx, chunk) in chars.chunks(92).take(5).enumerate() {
            let s: String = chunk.iter().collect();
            canvas.draw_text(
                box_r.x + 32,
                box_r.y + 68 + (line_idx as i32) * 22,
                &s,
                COL_TEXT,
            );
        }

        let rb = self.retry_btn_rect();
        let rb_hov = rb.contains(self.mouse_x, self.mouse_y);
        canvas.fill_rect(rb, if rb_hov { COL_ACCENT_HOVER } else { COL_ACCENT });
        canvas.draw_text(rb.x + 56, rb.y + 14, "Back to Setup", COL_TEXT);
    }
}

/// Convert a Linux evdev keycode (`KEY_*`) + shift state into a `Gui` `InputEvent`.
pub fn evdev_key_to_event(code: u32, shift: bool) -> Option<InputEvent> {
    match code {
        1 => Some(InputEvent::Escape),
        14 => Some(InputEvent::Backspace),
        15 => Some(InputEvent::Tab),
        28 | 96 => Some(InputEvent::Enter),
        103 => Some(InputEvent::ArrowUp),
        108 => Some(InputEvent::ArrowDown),
        _ => evdev_key_to_ascii(code, shift).map(InputEvent::KeyChar),
    }
}

fn evdev_key_to_ascii(code: u32, shift: bool) -> Option<char> {
    let pair = match code {
        2 => ('1', '!'),
        3 => ('2', '@'),
        4 => ('3', '#'),
        5 => ('4', '$'),
        6 => ('5', '%'),
        7 => ('6', '^'),
        8 => ('7', '&'),
        9 => ('8', '*'),
        10 => ('9', '('),
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        16 => ('q', 'Q'),
        17 => ('w', 'W'),
        18 => ('e', 'E'),
        19 => ('r', 'R'),
        20 => ('t', 'T'),
        21 => ('y', 'Y'),
        22 => ('u', 'U'),
        23 => ('i', 'I'),
        24 => ('o', 'O'),
        25 => ('p', 'P'),
        26 => ('[', '{'),
        27 => (']', '}'),
        30 => ('a', 'A'),
        31 => ('s', 'S'),
        32 => ('d', 'D'),
        33 => ('f', 'F'),
        34 => ('g', 'G'),
        35 => ('h', 'H'),
        36 => ('j', 'J'),
        37 => ('k', 'K'),
        38 => ('l', 'L'),
        39 => (';', ':'),
        40 => ('\'', '"'),
        44 => ('z', 'Z'),
        45 => ('x', 'X'),
        46 => ('c', 'C'),
        47 => ('v', 'V'),
        48 => ('b', 'B'),
        49 => ('n', 'N'),
        50 => ('m', 'M'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        57 => (' ', ' '),
        _ => return None,
    };
    Some(if shift { pair.1 } else { pair.0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_opts() -> InstallOptions {
        InstallOptions {
            auto: false,
            disk: Some("/dev/vda".to_string()),
            hostname: "nilix".to_string(),
            esp_mb: None,
            boot_timeout: 3,
            target_boot_script: None,
            profile: "glibc-wayland".to_string(),
            pkgs: None,
            mirror: Some("http://10.0.2.2:18080".to_string()),
            payload_dir: None,
        }
    }

    #[test]
    fn offline_source_tracks_effective_payload() {
        let dir = std::env::temp_dir().join(format!("nilix-gui-kde-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let tar = "glibc-kde-rootfs.tar.gz";
        std::fs::write(dir.join(tar), []).unwrap();
        std::fs::write(
            dir.join("SHA256SUMS.txt"),
            format!("{}  {tar}\n", "0".repeat(64)),
        )
        .unwrap();
        let mut opts = sample_opts();
        opts.profile = "glibc-kde".to_string();
        opts.payload_dir = Some(dir.clone());
        opts.mirror = None;
        let mut gui = InstallerGui::new(
            1280,
            800,
            false,
            &opts,
            vec![("mock".to_string(), 4 << 30)],
            "1.6.0".to_string(),
        );
        gui.mirror.clear();
        let r = gui.toolchain_rect(3);
        let toggle_node = |gui: &mut InstallerGui| {
            gui.handle_event(InputEvent::PointerDown {
                x: r.x + 5,
                y: r.y + 5,
                button: 0x110,
            });
        };
        assert!(gui.current_has_offline());
        toggle_node(&mut gui);
        assert_eq!(gui.selected_pkgs(), Some(vec!["node".to_string()]));
        assert_eq!(gui.effective_title(), "Wayland Workstation");
        assert!(!gui.current_has_offline());
        assert!(gui.build_install_options().is_err());
        gui.mirror = "http:".to_string();
        assert!(gui.build_install_options().is_err());
        toggle_node(&mut gui);
        assert!(gui.current_has_offline());
        let restored = gui.build_install_options().unwrap();
        assert_eq!(restored.pkgs, None);
        assert_eq!(restored.mirror, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restored_toolchains_preserve_boot_package_selection() {
        for pkgs in [None, Some(vec![]), Some(vec!["rust".to_string()])] {
            let mut opts = sample_opts();
            opts.profile = "glibc-gnome".to_string();
            opts.pkgs = pkgs.clone();
            let mut gui = InstallerGui::new(
                1280,
                800,
                false,
                &opts,
                vec![("mock".to_string(), 4 << 30)],
                "1.6.0".to_string(),
            );
            let r = gui.toolchain_rect(1);
            for _ in 0..2 {
                gui.handle_event(InputEvent::PointerDown {
                    x: r.x + 5,
                    y: r.y + 5,
                    button: 0x110,
                });
            }
            assert_eq!(gui.build_install_options().unwrap().pkgs, pkgs);
        }
    }

    #[test]
    fn gui_renders_and_handles_edition_selection_and_confirm() {
        let opts = sample_opts();
        let mut gui = InstallerGui::new(
            1280,
            800,
            false,
            &opts,
            vec![("/dev/vda".to_string(), 4 * 1024 * 1024 * 1024)],
            "1.4.0".to_string(),
        );
        let mut canvas = Canvas::new(1280, 800);
        gui.render(&mut canvas, true);
        // sample_opts() requests profile="glibc-wayland" (index 2 in EDITIONS)
        assert_eq!(gui.selected_edition, Some(2));

        // Click KDE Plasma 6 edition card (index 1)
        let r = gui.edition_rect(1);
        let act = gui.handle_event(InputEvent::PointerDown {
            x: r.x + 10,
            y: r.y + 10,
            button: 0x110,
        });
        assert_eq!(act, FrameAction::Continue);
        assert_eq!(gui.selected_edition, Some(1));

        // Toggle Rust toolchain chip (index 1)
        let tr = gui.toolchain_rect(1);
        gui.handle_event(InputEvent::PointerDown {
            x: tr.x + 5,
            y: tr.y + 5,
            button: 0x110,
        });
        assert!(gui.toolchains[1]);
        assert_eq!(gui.effective_title(), "Wayland Workstation");
        gui.handle_event(InputEvent::PointerDown {
            x: tr.x + 5,
            y: tr.y + 5,
            button: 0x110,
        });
        let chosen = gui.build_install_options().unwrap();
        assert_eq!(chosen.pkgs, None);
        assert_eq!(gui.effective_title(), EDITIONS[1].title);
        assert_eq!(
            payload::resolve_effective_edition(&chosen.profile, chosen.pkgs.as_deref()),
            "glibc-kde"
        );

        // Click Install button -> enters inline confirmation state
        let ir = gui.install_btn_rect();
        gui.handle_event(InputEvent::PointerDown {
            x: ir.x + 10,
            y: ir.y + 10,
            button: 0x110,
        });
        assert!(matches!(
            gui.screen,
            ScreenState::Setup {
                confirming: true,
                ..
            }
        ));

        // Escape cancels confirmation
        gui.handle_event(InputEvent::Escape);
        assert!(matches!(
            gui.screen,
            ScreenState::Setup {
                confirming: false,
                ..
            }
        ));

        // Second Escape exits to shell
        assert_eq!(
            gui.handle_event(InputEvent::Escape),
            FrameAction::Exit(GuiExit::ExitToShell)
        );
    }

    fn mock_edition_gui(
        profile: &str,
        (width, height, windowed): (usize, usize, bool),
        payload_dir: PathBuf,
    ) -> InstallerGui {
        let mut opts = sample_opts();
        opts.disk = Some("mock".into());
        opts.profile = profile.into();
        opts.mirror = Some("http://test.invalid".into());
        // An explicit directory keeps the fixture from probing host media.
        opts.payload_dir = Some(payload_dir);
        InstallerGui::new(
            width,
            height,
            windowed,
            &opts,
            vec![("mock".into(), 4 << 30)],
            "test".into(),
        )
    }

    fn click(rect: Rect) -> InputEvent {
        InputEvent::PointerDown {
            x: rect.x + rect.w / 2,
            y: rect.y + rect.h / 2,
            button: 0x110,
        }
    }

    fn check_edited_profile_switch(
        from: &str,
        to: &str,
        expected_pkgs: Option<&str>,
        expected_edition: &str,
        expected_title: &str,
    ) {
        let target = EDITIONS.iter().position(|ed| ed.profile == to).unwrap();
        let rust = TOOLCHAINS.iter().position(|(id, _)| *id == "rust").unwrap();
        for mode in [(960, 640, true), (1280, 800, false)] {
            let mut gui = mock_edition_gui(from, mode, PathBuf::new());
            let original = gui.toolchains;
            let toggle = click(gui.toolchain_rect(rust));
            gui.handle_event(toggle);
            let edited = gui.toolchains;
            assert_ne!(edited, original);
            gui.handle_event(click(gui.edition_rect(target)));
            assert_eq!(gui.toolchains, edited);
            gui.handle_event(toggle);
            assert_eq!(gui.toolchains, original);

            let opts = gui.build_install_options().unwrap();
            assert_eq!(opts.profile, to);
            let effective = payload::resolve_effective_edition(&opts.profile, opts.pkgs.as_deref());
            let (_, blocks) = crate::declarative_blocks_for_install(
                std::path::Path::new("mock"),
                &effective,
                opts.pkgs.as_deref(),
            );
            let dev: Vec<_> = blocks
                .iter()
                .filter_map(|b| b.strip_prefix("dev."))
                .collect();
            let checked: Vec<_> = TOOLCHAINS
                .iter()
                .zip(gui.toolchains)
                .filter_map(|((id, _), on)| on.then_some(*id))
                .collect();
            assert_eq!(dev, checked, "{from} -> {to}");
            assert_eq!(
                opts.pkgs,
                expected_pkgs.map(|csv| payload::parse_pkgs_csv(csv).unwrap())
            );
            assert_eq!(effective, expected_edition);
            assert_eq!(gui.effective_title(), expected_title);
            let display = if to == "glibc-x11" {
                "display.x11"
            } else {
                "display.wayland"
            };
            assert!(blocks.contains(&display));
        }
    }

    #[test]
    fn edited_profile_switch_x11_to_workstation_keeps_toolchains_off() {
        check_edited_profile_switch(
            "glibc-x11",
            "glibc-workstation",
            Some("wayland"),
            "glibc-wayland",
            "Wayland Desktop (Lightweight)",
        );
    }

    #[test]
    fn edited_profile_switch_workstation_to_x11_keeps_toolchains_on() {
        check_edited_profile_switch(
            "glibc-workstation",
            "glibc-x11",
            Some("x11,gcc,rust,python,node,go,java"),
            "glibc-workstation",
            "X11 + 6 toolchains",
        );
    }

    #[test]
    fn edited_profile_switch_with_equal_defaults_restores_implicit_packages() {
        check_edited_profile_switch(
            "glibc-x11",
            "glibc-wayland",
            None,
            "glibc-wayland",
            "Wayland Desktop (Lightweight)",
        );
    }

    #[test]
    fn edited_profile_switch_between_wayland_and_workstation() {
        check_edited_profile_switch(
            "glibc-wayland",
            "glibc-workstation",
            Some("wayland"),
            "glibc-wayland",
            "Wayland Desktop (Lightweight)",
        );
        check_edited_profile_switch(
            "glibc-workstation",
            "glibc-wayland",
            Some("wayland,gcc,rust,python,node,go,java"),
            "glibc-workstation",
            "Wayland Workstation",
        );
    }

    #[test]
    fn edited_profile_switch_preserves_explicit_boot_packages() {
        for (csv, title) in [
            ("none", "Server & Minimal CLI (glibc 2.41)"),
            ("x11", "X11 Desktop"),
            ("x11,rust", "X11 + 1 toolchain"),
            ("wayland,x11", "X11 + Wayland"),
            ("node,x11,wayland,rust", "X11 + Wayland + 2 toolchains"),
        ] {
            let mut opts = sample_opts();
            opts.profile = "glibc-x11".into();
            opts.pkgs = Some(payload::parse_pkgs_csv(csv).unwrap());
            opts.payload_dir = Some(PathBuf::new());
            let mut gui = InstallerGui::new(
                960,
                640,
                true,
                &opts,
                vec![("mock".into(), 4 << 30)],
                "test".into(),
            );
            let toggle = click(gui.toolchain_rect(1));
            gui.handle_event(toggle);
            gui.handle_event(InputEvent::ArrowDown);
            gui.handle_event(toggle);
            let exported = gui.build_install_options().unwrap();
            assert_eq!(exported.profile, "glibc-workstation");
            assert_eq!(exported.pkgs, opts.pkgs);
            assert_eq!(gui.effective_title(), title);
        }
    }

    #[test]
    fn x11_confirmation_describes_selected_overlays_instead_of_fallback_edition() {
        let dir = std::env::temp_dir().join(format!("nilix-gui-x11-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("pkgs")).unwrap();
        let base = "glibc-base-rootfs.tar.gz";
        let ids = ["x11", "gcc", "rust", "python", "node", "go", "java"];
        let mut sums = String::new();
        for file in
            std::iter::once(base.to_string()).chain(ids.map(|id| format!("pkgs/{id}.tar.gz")))
        {
            std::fs::write(dir.join(&file), []).unwrap();
            sums.push_str(&format!("{}  {file}\n", "0".repeat(64)));
        }
        std::fs::write(dir.join("SHA256SUMS.txt"), sums).unwrap();

        let mut gui = mock_edition_gui("glibc-workstation", (960, 640, true), dir.clone());
        gui.mirror.clear();
        assert!(!gui.current_has_offline());
        let rust = click(gui.toolchain_rect(1));
        gui.handle_event(rust);
        gui.handle_event(InputEvent::ArrowUp);
        gui.handle_event(rust);
        gui.handle_event(InputEvent::Enter);
        assert!(matches!(
            gui.screen,
            ScreenState::Setup {
                confirming: true,
                ..
            }
        ));
        let opts = gui.build_install_options().unwrap();
        assert_eq!(opts.profile, "glibc-x11");
        assert_eq!(opts.pkgs.as_ref().unwrap(), &ids);
        assert_eq!(opts.mirror, None);
        assert!(gui
            .current_offline_source()
            .unwrap()
            .contains("glibc-base-rootfs.tar.gz + 7 overlays"));
        assert_eq!(
            payload::resolve_effective_edition(&opts.profile, opts.pkgs.as_deref()),
            "glibc-workstation"
        );
        assert_eq!(gui.effective_title(), "X11 + 6 toolchains");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn edited_profile_switch_to_matching_defaults_refreshes_offline_source() {
        let dir = std::env::temp_dir().join(format!("nilix-gui-switch-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let tar = "glibc-gnome-rootfs.tar.gz";
        std::fs::write(dir.join(tar), []).unwrap();
        std::fs::write(
            dir.join("SHA256SUMS.txt"),
            format!("{}  {tar}\n", "0".repeat(64)),
        )
        .unwrap();
        let mut gui = mock_edition_gui("glibc-workstation", (960, 640, true), dir.clone());
        gui.mirror.clear();
        for i in 0..TOOLCHAINS.len() {
            gui.handle_event(click(gui.toolchain_rect(i)));
        }
        assert!(gui.build_install_options().is_err());
        gui.handle_event(click(gui.edition_rect(0)));
        assert!(gui
            .current_offline_source()
            .is_some_and(|source| source.contains(tar)));
        let exported = gui.build_install_options().unwrap();
        assert_eq!(exported.profile, "glibc-gnome");
        assert_eq!(exported.pkgs, None);
        assert_eq!(exported.mirror, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn every_supported_profile_keeps_its_default_payload() {
        assert_eq!(EDITIONS.len(), payload::VALID_PROFILES.len());
        let dir = std::env::temp_dir().join(format!("nilix-gui-editions-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut sums = String::new();
        for &profile in payload::VALID_PROFILES {
            let mut gui = mock_edition_gui(profile, (1280, 800, false), dir.clone());
            let exported = gui.build_install_options().unwrap();
            assert_eq!(exported.profile, profile);
            assert_eq!(exported.pkgs, None);
            assert_eq!(
                payload::resolve_effective_edition(&exported.profile, exported.pkgs.as_deref()),
                profile
            );
            if profile == "live" {
                assert!(gui.current_has_offline());
                assert_eq!(exported.mirror, None);
                continue;
            }
            assert_eq!(exported.mirror.as_deref(), Some("http://test.invalid"));
            gui.mirror.clear();
            assert!(gui
                .build_install_options()
                .is_err_and(|e| e.contains("No offline payload")));

            let tar = format!("{profile}-rootfs.tar.gz");
            std::fs::write(dir.join(&tar), []).unwrap();
            sums.push_str(&format!("{}  {tar}\n", "0".repeat(64)));
            std::fs::write(dir.join("SHA256SUMS.txt"), &sums).unwrap();
            gui.refresh_sources();
            assert!(gui.current_offline_source().unwrap().contains(&tar));
            let offline = gui.build_install_options().unwrap();
            assert_eq!(offline.profile, profile);
            assert_eq!(offline.pkgs, None);
            assert_eq!(offline.mirror, None);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn edition_cards_render_and_select_on_both_backends() {
        for mode in [(960, 640, true), (640, 480, false), (1280, 800, false)] {
            let (width, height, windowed) = mode;
            let mut gui = mock_edition_gui("glibc-wayland", mode, PathBuf::new());
            let mut canvas = Canvas::new(width, height);
            let mut bottom = gui.header_rect().y + gui.header_rect().h;
            for (i, ed) in EDITIONS.iter().enumerate() {
                let r = gui.edition_rect(i);
                assert!(r.y >= bottom && r.h >= 36);
                bottom = r.y + r.h;
                assert!(bottom <= gui.notice_rect().y);
                assert!(r.x + r.w <= gui.disk_rect(0).x);
                gui.handle_event(InputEvent::PointerDown {
                    x: r.x + r.w / 2,
                    y: r.y + r.h / 2,
                    button: 0x110,
                });
                gui.render(&mut canvas, !windowed);
                assert_eq!(
                    canvas.pixels[r.y as usize * width + r.x as usize],
                    COL_BORDER_FOCUS
                );
                assert_eq!(gui.effective_title(), ed.title);
                assert_eq!(gui.toolchains, [ed.profile == "glibc-workstation"; 6]);
                let exported = gui.build_install_options().unwrap();
                assert_eq!(exported.profile, ed.profile);
                assert_eq!(exported.pkgs, None);
                gui.handle_event(InputEvent::ArrowDown);
                assert_eq!(gui.selected_edition, Some((i + 1) % EDITIONS.len()));
                gui.handle_event(InputEvent::ArrowUp);
                assert_eq!(gui.selected_edition, Some(i));
            }
        }
    }

    #[test]
    fn unsupported_profile_requires_an_explicit_edition_choice() {
        let mut gui = mock_edition_gui("unknown", (960, 640, true), PathBuf::new());
        assert!(matches!(
            &gui.screen,
            ScreenState::Setup { notice: Some(msg), .. } if msg.contains("unknown")
        ));
        assert!(gui.build_install_options().is_err());
        gui.handle_event(InputEvent::ArrowDown);
        assert_eq!(
            gui.build_install_options().unwrap().profile,
            EDITIONS[0].profile
        );
    }

    #[test]
    fn evdev_key_mapping_handles_url_and_navigation() {
        assert_eq!(evdev_key_to_event(39, true), Some(InputEvent::KeyChar(':')));
        assert_eq!(
            evdev_key_to_event(53, false),
            Some(InputEvent::KeyChar('/'))
        );
        assert_eq!(evdev_key_to_event(28, false), Some(InputEvent::Enter));
        assert_eq!(evdev_key_to_event(1, false), Some(InputEvent::Escape));
    }
}
