use crate::anticheat_guard::AntiCheatGuardHandle;
use crate::config;
use crate::deep_scanner;
use crate::macro_detector::{self, MacroMonitorHandle};
use crate::models::{
    AntiCheatSnapshot, AppConfig, DeepScanResult, MacroMonitorSnapshot, MemoryScanResult,
    ModuleInfo, MouseAuditReport, ProcessInfo, RiskTier, ScanSnapshot, Severity, SignatureStatus,
    WebhookHealthState, WindowInfo,
};
use crate::mouse_monitor;
use crate::pe_analyzer;
use crate::pe_assets::{self, ExtractedAssets, ExtractedImage};
use crate::scanner;
use crate::ui_widgets::{
    self as w, ACCENT_BLUE, BG_CANVAS, BG_CARD, BG_CARD_ALT, BG_SIDEBAR, BORDER_SUBTLE,
    DANGER_BG, DANGER_FG, DANGER_RED, INFO_BG, INFO_FG, PURPLE_BG, PURPLE_FG, SAFE_BG, SAFE_FG,
    SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARN_AMBER, WARN_BG, WARN_FG,
};
use crate::webhook::{WebhookCommand, WebhookController};
use crate::win_api::{self, SavedWindowState};
use chrono::Local;
use crossbeam_channel::{Receiver, Sender};
use eframe::egui::{self, Color32, ColorImage, CornerRadius, Margin, RichText, Stroke, TextureHandle, TextureOptions, Vec2};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavPage {
    Home,
    Apps,
    IconsAndLogos,
    MouseAndMacro,
    Windows,
    DeepSystem,
    AntiCheat,
    Webhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppFilter {
    Attention,
    RenamedOrUnsigned,
    Background,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetFilter {
    AllRunning,
    SuspiciousOrRenamed,
    WithLogos,
}

enum BgMessage {
    LiveSnapshot {
        snapshot: ScanSnapshot,
        diff: Option<crate::models::ProcessDiff>,
        pending_sigs: usize,
    },
    DeepScanDone(DeepScanResult),
    ProcessModulesDone(u32, Result<Vec<ModuleInfo>, String>),
    ProcessMemoryDone(u32, MemoryScanResult),
    FullAssetsDone(String, ExtractedAssets),
}

struct MonitorControl {
    auto_scan: bool,
    game_mode: bool,
    scan_interval_secs: u64,
}

struct ZoomAsset {
    label: String,
    kind: String,
    tex_key: String,
    light_bg: bool,
}

#[derive(Default)]
struct MouseTestPadState {
    click_times: Vec<std::time::Instant>,
    total_clicks: usize,
    peak_cps: f64,
    last_stddev_ms: Option<f64>,
    hold_start_pos: Option<egui::Pos2>,
    hold_downward_px: f32,
    hold_horiz_px: f32,
    recoil_pull_detected: bool,
    macro_cadence_detected: bool,
}

impl MouseTestPadState {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn record_click(&mut self) {
        let now = std::time::Instant::now();
        self.click_times.push(now);
        self.total_clicks += 1;
        if self.click_times.len() > 64 {
            self.click_times.remove(0);
        }
        // Current 1-second rolling CPS
        let recent_1s = self
            .click_times
            .iter()
            .filter(|t| now.duration_since(**t).as_secs_f64() <= 1.0)
            .count() as f64;
        if recent_1s > self.peak_cps {
            self.peak_cps = recent_1s;
        }
        // Compute click interval StdDev over last 10 clicks (macro clicks have near-zero variance!)
        if self.click_times.len() >= 8 {
            let tail = &self.click_times[self.click_times.len().saturating_sub(14)..];
            let mut intervals_ms = Vec::new();
            for pair in tail.windows(2) {
                let dt = pair[1].duration_since(pair[0]).as_secs_f64() * 1000.0;
                if dt < 600.0 {
                    intervals_ms.push(dt);
                }
            }
            if intervals_ms.len() >= 6 {
                let mean = intervals_ms.iter().sum::<f64>() / intervals_ms.len() as f64;
                let var = intervals_ms
                    .iter()
                    .map(|x| (x - mean).powi(2))
                    .sum::<f64>()
                    / intervals_ms.len() as f64;
                let sd = var.sqrt();
                self.last_stddev_ms = Some(sd);
                if (sd < 4.5 && mean < 180.0) || self.peak_cps >= 17.0 {
                    self.macro_cadence_detected = true;
                }
            }
        }
    }

    fn current_cps(&self) -> f64 {
        let now = std::time::Instant::now();
        self.click_times
            .iter()
            .filter(|t| now.duration_since(**t).as_secs_f64() <= 1.0)
            .count() as f64
    }
}

pub struct PcCheckApp {
    config: AppConfig,
    webhook: WebhookController,
    monitor_ctrl: Arc<Mutex<MonitorControl>>,
    manual_scan_trigger: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    bg_rx: Receiver<BgMessage>,
    bg_tx: Sender<BgMessage>,

    snapshot: ScanSnapshot,
    deep_result: Option<DeepScanResult>,
    mouse_report: MouseAuditReport,
    macro_monitor: MacroMonitorHandle,
    macro_snapshot: MacroMonitorSnapshot,
    ac_guard: AntiCheatGuardHandle,
    ac_snapshot: AntiCheatSnapshot,
    last_mouse_alert_sig: String,
    mouse_test: MouseTestPadState,
    is_deep_scanning: bool,
    pending_sigs_count: usize,

    page: NavPage,
    app_filter: AppFilter,
    asset_filter: AssetFilter,
    search_query: String,
    asset_search: String,
    hide_windows_system: bool,
    hide_ime_windows: bool,

    selected_pid: Option<u32>,
    inspected_modules: HashMap<u32, Result<Vec<ModuleInfo>, String>>,
    inspected_memory: HashMap<u32, MemoryScanResult>,
    loading_modules_pid: Option<u32>,
    loading_memory_pid: Option<u32>,

    // Icon & Logo Inspector state & GPU texture caches
    selected_asset_path: Option<String>,
    loaded_full_assets: HashMap<String, ExtractedAssets>,
    loading_assets_path: Option<String>,
    main_icon_textures: HashMap<String, Option<TextureHandle>>,
    detail_asset_textures: HashMap<String, TextureHandle>,
    zoom_modal: Option<ZoomAsset>,

    unhidden_windows: Vec<SavedWindowState>,
    auto_unhide_done: bool,
    session_start_sent: bool,

    webhook_url_mask: bool,
    webhook_dirty: bool,
    toast_msg: String,
}

impl PcCheckApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        w::install_vietnamese_fonts(&cc.egui_ctx);
        w::apply_modern_theme(&cc.egui_ctx);

        let _ = win_api::enable_se_debug_privilege();
        let cfg = config::load_config();
        let webhook = WebhookController::spawn(cfg.clone());
        let macro_monitor = MacroMonitorHandle::start();
        let ac_guard = AntiCheatGuardHandle::start();
        let ac_snapshot = ac_guard.get_snapshot();
        let (ac_pulse_tick, ac_pulse_start) = ac_guard.clone_monitor_pulse();

        let (bg_tx, bg_rx) = crossbeam_channel::bounded::<BgMessage>(64);
        let monitor_ctrl = Arc::new(Mutex::new(MonitorControl {
            auto_scan: cfg.auto_scan,
            game_mode: cfg.game_mode,
            scan_interval_secs: cfg.scan_interval_secs,
        }));
        let manual_scan_trigger = Arc::new(AtomicBool::new(true));
        let shutdown_flag = Arc::new(AtomicBool::new(false));

        {
            let tx = bg_tx.clone();
            let wh_tx = webhook.sender();
            let ctrl = Arc::clone(&monitor_ctrl);
            let trigger = Arc::clone(&manual_scan_trigger);
            let stop = Arc::clone(&shutdown_flag);
            let ctx = cc.egui_ctx.clone();
            thread::Builder::new()
                .name("live-process-monitor".to_string())
                .spawn(move || {
                    live_monitor_loop(
                        tx,
                        wh_tx,
                        ctrl,
                        trigger,
                        stop,
                        ac_pulse_tick,
                        ac_pulse_start,
                        ctx,
                    )
                })
                .expect("Failed to spawn live monitor");
        }

        Self {
            config: cfg,
            webhook,
            monitor_ctrl,
            manual_scan_trigger,
            shutdown_flag,
            bg_rx,
            bg_tx,
            snapshot: ScanSnapshot::default(),
            deep_result: None,
            mouse_report: MouseAuditReport::default(),
            macro_monitor,
            macro_snapshot: MacroMonitorSnapshot::default(),
            ac_guard,
            ac_snapshot,
            last_mouse_alert_sig: String::new(),
            mouse_test: MouseTestPadState::default(),
            is_deep_scanning: false,
            pending_sigs_count: 0,
            page: NavPage::Home,
            app_filter: AppFilter::Attention,
            asset_filter: AssetFilter::AllRunning,
            search_query: String::new(),
            asset_search: String::new(),
            hide_windows_system: true,
            hide_ime_windows: true,
            selected_pid: None,
            inspected_modules: HashMap::new(),
            inspected_memory: HashMap::new(),
            loading_modules_pid: None,
            loading_memory_pid: None,
            selected_asset_path: None,
            loaded_full_assets: HashMap::new(),
            loading_assets_path: None,
            main_icon_textures: HashMap::new(),
            detail_asset_textures: HashMap::new(),
            zoom_modal: None,
            unhidden_windows: Vec::new(),
            auto_unhide_done: false,
            session_start_sent: false,
            webhook_url_mask: true,
            webhook_dirty: false,
            toast_msg: "Sẵn sàng giám sát ứng dụng đang chạy — Chế độ Chơi Game đang BẬT.".to_string(),
        }
    }

    fn sync_monitor_ctrl(&self) {
        if let Ok(mut ctrl) = self.monitor_ctrl.lock() {
            ctrl.auto_scan = self.config.auto_scan;
            ctrl.game_mode = self.config.game_mode;
            ctrl.scan_interval_secs = self.config.scan_interval_secs;
        }
    }

    fn save_and_apply_config(&mut self) {
        self.sync_monitor_ctrl();
        self.webhook
            .send(WebhookCommand::UpdateConfig(self.config.clone()));
        self.webhook_dirty = false;
        match config::save_config(&self.config) {
            Ok(()) => self.toast_msg = "Đã lưu cài đặt thành công.".to_string(),
            Err(e) => self.toast_msg = format!("Lỗi lưu cài đặt: {}", e),
        }
    }

    fn trigger_full_live_scan(&mut self, ctx: &egui::Context) {
        self.manual_scan_trigger.store(true, Ordering::Relaxed);
        self.trigger_deep_scan(ctx);
        self.toast_msg = "Đang quét lại toàn bộ ứng dụng đang chạy, danh tính PE, Handle RAM & Driver...".to_string();
    }

    fn trigger_deep_scan(&mut self, ctx: &egui::Context) {
        if self.is_deep_scanning {
            return;
        }
        self.is_deep_scanning = true;
        let procs = self.snapshot.processes.clone();
        let tx = self.bg_tx.clone();
        let ctx_c = ctx.clone();
        thread::Builder::new()
            .name("deep-system-scan".to_string())
            .spawn(move || {
                let res = deep_scanner::run_deep_system_scan(&procs);
                let _ = tx.send(BgMessage::DeepScanDone(res));
                ctx_c.request_repaint();
            })
            .ok();
    }

    fn inspect_process_deep_async(&mut self, pid: u32, ctx: &egui::Context) {
        if self.loading_modules_pid != Some(pid) {
            self.loading_modules_pid = Some(pid);
            let tx = self.bg_tx.clone();
            let ctx_c = ctx.clone();
            thread::spawn(move || {
                win_api::set_thread_low_priority();
                let res = deep_scanner::enumerate_process_modules(pid, true);
                let _ = tx.send(BgMessage::ProcessModulesDone(pid, res));
                ctx_c.request_repaint();
            });
        }
        if self.loading_memory_pid != Some(pid) {
            self.loading_memory_pid = Some(pid);
            let tx = self.bg_tx.clone();
            let ctx_c = ctx.clone();
            thread::spawn(move || {
                win_api::set_thread_low_priority();
                let res = deep_scanner::scan_process_memory(pid);
                let _ = tx.send(BgMessage::ProcessMemoryDone(pid, res));
                ctx_c.request_repaint();
            });
        }
    }

    fn load_full_assets_async(&mut self, path: &str, ctx: &egui::Context) {
        let key = path.to_lowercase();
        if self.loaded_full_assets.contains_key(&key) {
            return;
        }
        if let Some(cached) = pe_assets::get_cached_full_assets_only(path) {
            self.upload_detail_textures(ctx, &key, &cached);
            self.loaded_full_assets.insert(key, cached);
            return;
        }
        if self.loading_assets_path.as_deref() == Some(path) {
            return;
        }
        self.loading_assets_path = Some(path.to_string());
        let p_owned = path.to_string();
        let tx = self.bg_tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            win_api::set_thread_low_priority();
            let assets = pe_assets::extract_all_icons_and_logos_cached(&p_owned);
            let _ = tx.send(BgMessage::FullAssetsDone(p_owned, assets));
            ctx_c.request_repaint();
        });
    }

    fn ensure_main_icon_texture(&mut self, ctx: &egui::Context, path: &str) -> Option<TextureHandle> {
        if path.is_empty() {
            return None;
        }
        let key = path.to_lowercase();
        if let Some(entry) = self.main_icon_textures.get(&key) {
            return entry.clone();
        }
        // Only pull from non-blocking memory cache (populated by background worker — 0 lag!)
        if let Some(maybe_img) = pe_assets::get_cached_main_icon_only(path) {
            let tex = maybe_img.map(|img| upload_rgba_texture(ctx, &format!("ico_{}", key), &img));
            if self.main_icon_textures.len() > 400 {
                self.main_icon_textures.clear();
            }
            self.main_icon_textures.insert(key, tex.clone());
            return tex;
        }
        None
    }

    fn upload_detail_textures(&mut self, ctx: &egui::Context, path_key: &str, assets: &ExtractedAssets) {
        if self.detail_asset_textures.len() > 160 {
            self.detail_asset_textures.clear();
        }
        for (i, img) in assets.images.iter().enumerate() {
            let tkey = format!("asset_{}_{}", path_key, i);
            if !self.detail_asset_textures.contains_key(&tkey) {
                let tex = upload_rgba_texture(ctx, &tkey, img);
                self.detail_asset_textures.insert(tkey, tex);
            }
        }
    }

    fn drain_bg_messages(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                BgMessage::LiveSnapshot {
                    snapshot,
                    diff,
                    pending_sigs,
                } => {
                    let is_first = self.snapshot.total_processes == 0;
                    self.pending_sigs_count = pending_sigs;
                    self.snapshot = snapshot;

                    // Ultra-fast (< 2ms, 0 disk I/O!) live Mouse Software, Driver & USB/HID check!
                    self.mouse_report = mouse_monitor::run_live_mouse_audit(&self.snapshot.processes);
                    let mouse_sig = format!(
                        "{}|{}|{}",
                        self.mouse_report
                            .running_mouse_apps
                            .iter()
                            .filter(|a| a.severity >= Severity::High)
                            .map(|a| a.brand_or_tool.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                        self.mouse_report
                            .virtual_input_drivers
                            .iter()
                            .filter(|d| d.severity >= Severity::High)
                            .map(|d| d.name.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                        self.mouse_report.total_virtual_or_spoof_mice
                    );
                    let has_serious_mouse = self
                        .mouse_report
                        .running_mouse_apps
                        .iter()
                        .any(|a| a.severity == Severity::Critical)
                        || self
                            .mouse_report
                            .virtual_input_drivers
                            .iter()
                            .any(|d| d.severity >= Severity::High)
                        || self
                            .mouse_report
                            .connected_mice
                            .iter()
                            .any(|m| m.is_hardware_spoof_risk);
                    if has_serious_mouse && mouse_sig != self.last_mouse_alert_sig {
                        self.last_mouse_alert_sig = mouse_sig;
                        self.webhook
                            .send(WebhookCommand::NotifyMouseAlert(self.mouse_report.clone()));
                    }

                    if is_first && !self.session_start_sent {
                        self.session_start_sent = true;
                        self.webhook.send(WebhookCommand::NotifySession {
                            started: true,
                            is_admin: self.snapshot.is_admin,
                            game: self.snapshot.game_detected.clone(),
                        });
                        self.trigger_deep_scan(ctx);
                    }

                    if is_first && self.config.auto_unhide && !self.auto_unhide_done {
                        self.auto_unhide_done = true;
                        let count = self.unhide_all_user_windows();
                        if count > 0 {
                            self.toast_msg =
                                format!("Đã tự động kéo {} cửa sổ ẩn lên màn hình!", count);
                        }
                    }

                    if let Some(d) = diff {
                        if self.config.webhook_enabled && !self.config.webhook_url.is_empty() {
                            if !d.opened.is_empty() {
                                let to_notify: Vec<ProcessInfo> = if self.config.notify_all_new_apps
                                    && !self.config.notify_suspicious_new_apps_only
                                {
                                    d.opened.clone()
                                } else {
                                    d.opened
                                        .iter()
                                        .filter(|p| {
                                            p.max_severity >= Severity::Medium
                                                || !matches!(p.signature, SignatureStatus::SignedValid)
                                                || p.pe_identity.as_ref().map(|id| id.is_renamed).unwrap_or(false)
                                                || p.pe_analysis
                                                    .as_ref()
                                                    .map(|pe| pe.is_suspicious())
                                                    .unwrap_or(false)
                                        })
                                        .cloned()
                                        .collect()
                                };
                                if !to_notify.is_empty() {
                                    self.webhook
                                        .send(WebhookCommand::NotifyProcessesOpened(to_notify));
                                }
                            }

                            if self.config.notify_app_closed && !d.closed.is_empty() {
                                let closed_list: Vec<ProcessInfo> = d
                                    .closed
                                    .into_iter()
                                    .filter(|p| {
                                        self.config.notify_all_new_apps
                                            || p.max_severity >= Severity::Medium
                                    })
                                    .collect();
                                if !closed_list.is_empty() {
                                    self.webhook
                                        .send(WebhookCommand::NotifyProcessesClosed(closed_list));
                                }
                            }

                            if self.config.notify_high_risk_threats {
                                for threat in d.newly_flagged_threats {
                                    self.webhook.send(WebhookCommand::NotifyThreat(threat));
                                }
                            }
                        }
                    }
                }
                BgMessage::DeepScanDone(res) => {
                    self.is_deep_scanning = false;
                    let n = res.handle_threats.len()
                        + res.suspicious_drivers.len()
                        + res.process_findings.len();
                    self.toast_msg = if n == 0 {
                        format!(
                            "Quét sâu hoàn tất ({} ms) — Không thấy Handle RAM hay Driver bất thường.",
                            res.duration_ms
                        )
                    } else {
                        format!("Quét sâu phát hiện {} bất thường (Handle / Driver / PE)!", n)
                    };
                    if n > 0
                        || res.system_integrity.test_signing_enabled
                        || res.system_integrity.debug_mode_enabled
                    {
                        self.webhook.send(WebhookCommand::NotifyDeepScan(res.clone()));
                    }
                    self.deep_result = Some(res);
                }
                BgMessage::ProcessModulesDone(pid, res) => {
                    if self.loading_modules_pid == Some(pid) {
                        self.loading_modules_pid = None;
                    }
                    self.inspected_modules.insert(pid, res);
                }
                BgMessage::ProcessMemoryDone(pid, res) => {
                    if self.loading_memory_pid == Some(pid) {
                        self.loading_memory_pid = None;
                    }
                    self.inspected_memory.insert(pid, res);
                }
                BgMessage::FullAssetsDone(path, assets) => {
                    if self.loading_assets_path.as_deref() == Some(path.as_str()) {
                        self.loading_assets_path = None;
                    }
                    let key = path.to_lowercase();
                    self.upload_detail_textures(ctx, &key, &assets);
                    self.loaded_full_assets.insert(key, assets);
                }
            }
        }
    }

    fn unhide_all_user_windows(&mut self) -> usize {
        let mut count = 0usize;
        let already: HashSet<usize> = self.unhidden_windows.iter().map(|s| s.hwnd).collect();
        for w in &self.snapshot.windows {
            if w.is_system_process || w.is_system_helper {
                continue;
            }
            if !w.is_visible || w.is_minimized || w.is_offscreen || w.is_zero_alpha {
                if w.width < 40 && w.height < 40 && w.title.is_empty() {
                    continue;
                }
                if already.contains(&w.hwnd) {
                    continue;
                }
                let st = SavedWindowState {
                    hwnd: w.hwnd,
                    was_visible: w.is_visible,
                    was_minimized: w.is_minimized,
                    prev_rect: w.rect,
                    was_zero_alpha: w.is_zero_alpha,
                    prev_alpha: w.alpha,
                };
                if win_api::unhide_window(w.hwnd, &st) {
                    self.unhidden_windows.push(st);
                    count += 1;
                }
            }
        }
        count
    }

    fn restore_unhidden_windows(&mut self) -> usize {
        let mut count = 0usize;
        for st in self.unhidden_windows.drain(..) {
            if win_api::restore_window_state(&st) {
                count += 1;
            }
        }
        count
    }

    fn total_deep_alerts(&self) -> usize {
        self.deep_result
            .as_ref()
            .map(|d| {
                d.handle_threats.len()
                    + d.suspicious_drivers.len()
                    + d.process_findings.len()
                    + usize::from(d.system_integrity.test_signing_enabled)
                    + usize::from(d.system_integrity.debug_mode_enabled)
            })
            .unwrap_or(0)
    }

    fn total_mouse_alerts(&self) -> usize {
        self.macro_snapshot.alerts.len()
            + self.mouse_report.running_mouse_apps.len()
            + self.mouse_report.virtual_input_drivers.len()
            + self
                .mouse_report
                .connected_mice
                .iter()
                .filter(|m| m.is_hardware_spoof_risk || m.is_virtual || m.is_onboard_macro_brand)
                .count()
    }

    fn has_critical_mouse_alert(&self) -> bool {
        self.macro_snapshot
            .alerts
            .iter()
            .any(|a| a.severity >= Severity::High)
            || self
                .mouse_report
                .running_mouse_apps
                .iter()
                .any(|a| a.severity >= Severity::High)
            || self
                .mouse_report
                .virtual_input_drivers
                .iter()
                .any(|d| d.severity >= Severity::High)
            || self
                .mouse_report
                .connected_mice
                .iter()
                .any(|m| m.is_hardware_spoof_risk || m.is_virtual)
    }

    fn export_report_to_desktop(&mut self) {
        let desktop = std::env::var("USERPROFILE")
            .map(|p| PathBuf::from(p).join("Desktop"))
            .unwrap_or_else(|_| PathBuf::from("."));
        let ts = Local::now().format("%Y%m%d_%H%M%S");
        let txt_path = desktop.join(format!("PC_Check_Report_{}.txt", ts));
        let json_path = desktop.join(format!("PC_Check_Report_{}.json", ts));

        let mut txt = String::new();
        txt.push_str("====================================================================\n");
        txt.push_str("       PC CHECK PRO v2.4 - BÁO CÁO GIÁM SÁT ANTI-CHEAT\n");
        txt.push_str("====================================================================\n");
        txt.push_str(&format!("Thời gian quét  : {}\n", self.snapshot.scanned_at));
        txt.push_str(&format!("HWID Fingerprint: {}\n", self.ac_snapshot.hwid.composite_hwid));
        txt.push_str(&format!(
            "Risk Score      : {}/100 ({})\n",
            self.ac_snapshot.risk_score,
            self.ac_snapshot.risk_tier.label_vi()
        ));
        txt.push_str(&format!(
            "Tự bảo vệ       : .text={} | LoaderHookClean={} | Watchdog={} | Debugger={}\n",
            self.ac_snapshot.integrity.text_intact,
            self.ac_snapshot.integrity.loader_apis_clean,
            self.ac_snapshot.integrity.watchdog_healthy,
            self.ac_snapshot.integrity.debugger_detected || self.ac_snapshot.integrity.hw_breakpoint_detected
        ));
        txt.push_str(&format!(
            "Quyền chạy      : {}\n",
            if self.snapshot.is_admin { "Administrator" } else { "User thường" }
        ));
        txt.push_str(&format!("Tổng tiến trình : {}\n", self.snapshot.total_processes));
        txt.push_str(&format!("Cảnh báo cao    : {}\n", self.snapshot.high_risk_count));
        txt.push_str(&format!("App bị đổi tên  : {}\n", self.snapshot.renamed_app_count));
        txt.push_str(&format!("Sửa RAM/Inject  : {}\n", self.snapshot.memory_rewrite_count));
        txt.push_str(&format!("Chống quay MH   : {}\n", self.snapshot.stream_proof_count));
        txt.push_str(&format!("Overlay ESP     : {}\n", self.snapshot.overlay_count));
        txt.push_str(&format!("File tự xóa     : {}\n\n", self.snapshot.deleted_exe_count));

        txt.push_str("--- [1] ỨNG DỤNG ĐANG CHẠY CẦN CHÚ Ý ---\n");
        for p in self.snapshot.processes.iter().filter(|p| p.risk_score >= 15) {
            txt.push_str(&format!(
                "[Điểm {:>3}/100] {} (PID {}) | {} ({}) | {:.1} MB\n  Đường dẫn: {}\n",
                p.risk_score,
                p.name,
                p.pid,
                p.signature.label_vi(),
                if p.signer_name.is_empty() { "Không rõ" } else { &p.signer_name },
                p.memory_mb,
                if p.path.is_empty() { "<Cần quyền Admin>" } else { &p.path }
            ));
            if let Some(ref id) = p.pe_identity {
                if !id.original_filename.is_empty() {
                    txt.push_str(&format!(
                        "  Danh tính PE: Tên gốc='{}' | SP='{}' | PDB='{}'\n",
                        id.original_filename, id.product_name, id.pdb_path
                    ));
                }
            }
            for f in &p.flags {
                txt.push_str(&format!("    - {}: {}\n", f.label, f.detail));
            }
        }

        if let Some(ref deep) = self.deep_result {
            txt.push_str("\n--- [2] HANDLE RAM, DRIVER & TOÀN VẸN WINDOWS ---\n");
            for n in &deep.system_integrity.notes {
                txt.push_str(&format!("  [HỆ THỐNG] {}\n", n));
            }
            for h in &deep.handle_threats {
                txt.push_str(&format!("  [HANDLE] {}\n", h.detail));
            }
            for d in &deep.suspicious_drivers {
                txt.push_str(&format!(
                    "  [DRIVER] {} -> {}\n",
                    d.name,
                    d.suspicious_reasons.join("; ")
                ));
            }
            for pf in &deep.process_findings {
                txt.push_str(&format!("  [SOI SÂU] {} ({}) -> {}\n", pf.name, pf.category, pf.detail));
            }
        }

        if !self.macro_snapshot.alerts.is_empty() {
            txt.push_str("\n--- [3] PHÁT HIỆN MACRO SPAM PHÍM & CHUỘT (RAW INPUT) ---\n");
            for a in &self.macro_snapshot.alerts {
                txt.push_str(&format!(
                    "  [{}] {} | Đỉnh {:.1}/s | TB {:.1}ms ± {:.2}ms (MAD {:.2}ms) | x{} | {}\n",
                    a.detected_at,
                    a.key_name,
                    a.peak_rate_per_sec,
                    a.avg_interval_ms,
                    a.stddev_ms,
                    a.mad_ms,
                    a.repeat_hits,
                    a.detail
                ));
            }
        }

        let json_bundle = serde_json::json!({
            "snapshot": self.snapshot,
            "deep_scan": self.deep_result,
            "mouse_audit": self.mouse_report,
            "macro_spam": self.macro_snapshot,
            "anticheat": self.ac_snapshot,
        });

        let r1 = fs::write(&txt_path, txt);
        let r2 = serde_json::to_string_pretty(&json_bundle)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
            .and_then(|s| fs::write(&json_path, s));

        match (r1, r2) {
            (Ok(()), Ok(())) => self.toast_msg = "Đã lưu báo cáo (.txt & .json) lên Desktop!".to_string(),
            (Err(e), _) | (_, Err(e)) => self.toast_msg = format!("Không xuất được báo cáo: {}", e),
        }
    }
}

impl eframe::App for PcCheckApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shutdown_flag.store(true, Ordering::Relaxed);
        self.macro_monitor.shutdown();
        self.ac_guard.shutdown();
        self.webhook.send(WebhookCommand::Shutdown {
            send_close_notice: true,
            is_admin: self.snapshot.is_admin,
        });
        if self.config.webhook_enabled
            && self.config.notify_session_events
            && !self.config.webhook_url.is_empty()
        {
            thread::sleep(Duration::from_millis(650));
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_bg_messages(ctx);
        let prev_macro_total = self.macro_snapshot.total_alerts_count;
        self.macro_snapshot = self.macro_monitor.snapshot();
        if self.macro_snapshot.total_alerts_count > prev_macro_total {
            if let Some(latest) = self.macro_snapshot.alerts.first() {
                self.toast_msg = format!(
                    "CẢNH BÁO MACRO SPAM: {} ({:.1}/s, ±{:.1}ms) — {}!",
                    latest.key_name,
                    latest.peak_rate_per_sec,
                    latest.stddev_ms,
                    latest.trigger_kind.label_vi()
                );
            }
        }
        self.ac_snapshot = self.ac_guard.sync_live_telemetry(
            &self.snapshot,
            self.deep_result.as_ref(),
            &self.mouse_report,
            &self.macro_snapshot,
        );

        let is_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let is_focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if !is_minimized {
            let poll_ms = if is_focused && self.page == NavPage::MouseAndMacro {
                180
            } else if self.is_deep_scanning || self.loading_assets_path.is_some() {
                350
            } else if is_focused {
                1000
            } else if self.config.game_mode {
                3500
            } else {
                2000
            };
            ctx.request_repaint_after(Duration::from_millis(poll_ms));
        }

        // Left Sidebar
        egui::SidePanel::left("left_sidebar")
            .resizable(false)
            .exact_width(234.0)
            .frame(
                egui::Frame::default()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::same(12)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui);
            });

        // Footer Bar
        egui::TopBottomPanel::bottom("status_footer")
            .frame(
                egui::Frame::default()
                    .fill(Color32::from_rgb(12, 17, 26))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(24, 33, 50)))
                    .inner_margin(Margin::symmetric(14, 6)),
            )
            .show(ctx, |ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let perf = format!(
                        "Quét: {} ms  •  Cache: {}  •  Cập nhật: {}",
                        self.snapshot.scan_duration_ms,
                        pe_analyzer::pe_cache_size() + win_api::sig_cache_size(),
                        self.snapshot.scanned_at
                    );
                    ui.label(RichText::new(perf).size(11.5).color(TEXT_MUTED));
                    if self.pending_sigs_count > 0 {
                        ui.label(
                            RichText::new(format!("Đang soi {} app...", self.pending_sigs_count))
                                .size(11.5)
                                .color(WARN_FG),
                        );
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.toast_msg).size(12.0).color(TEXT_SECONDARY),
                            )
                            .truncate(),
                        );
                    });
                });
            });

        // Right Detail Drawer on Apps page
        if self.page == NavPage::Apps && self.selected_pid.is_some() {
            egui::SidePanel::right("app_detail_drawer")
                .resizable(true)
                .default_width(440.0)
                .min_width(350.0)
                .frame(
                    egui::Frame::default()
                        .fill(Color32::from_rgb(16, 22, 34))
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .inner_margin(Margin::same(14)),
                )
                .show(ctx, |ui| {
                    self.render_process_drawer(ui, ctx);
                });
        }

        // Main Content Area
        egui::CentralPanel::default()
            .frame(egui::Frame::default().fill(BG_CANVAS).inner_margin(Margin::same(18)))
            .show(ctx, |ui| match self.page {
                NavPage::Home => self.render_home_page(ui, ctx),
                NavPage::Apps => self.render_apps_page(ui, ctx),
                NavPage::IconsAndLogos => self.render_icons_and_logos_page(ui, ctx),
                NavPage::MouseAndMacro => self.render_mouse_and_macro_page(ui, ctx),
                NavPage::Windows => self.render_windows_page(ui),
                NavPage::DeepSystem => self.render_deep_system_page(ui, ctx),
                NavPage::AntiCheat => self.render_anticheat_page(ui),
                NavPage::Webhook => self.render_webhook_page(ui),
            });

        // Optional Zoom Modal for inspecting a logo/icon up close!
        self.render_zoom_modal(ctx);
    }
}

impl PcCheckApp {
    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let high_apps = self.snapshot.high_risk_count;
        let renamed_n = self.snapshot.renamed_app_count;
        let mouse_n = self.total_mouse_alerts();
        let mouse_crit = self.has_critical_mouse_alert();
        let hidden_wins = self.snapshot.hidden_user_windows;
        let deep_n = self.total_deep_alerts();
        let wh_status = self.webhook.get_status();

        // Bottom Dock FIRST using TopBottomPanel::bottom inside SidePanel
        // (uses normal top_down layout so multi-line cards never overlap buttons below!)
        egui::TopBottomPanel::bottom("sidebar_bottom_dock")
            .show_separator_line(false)
            .frame(egui::Frame::default().fill(BG_SIDEBAR).inner_margin(Margin::ZERO))
            .show_inside(ui, |ui| {
                let dock_w = ui.available_width();
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(8.0);

                if let Some(ref game) = self.snapshot.game_detected {
                    egui::Frame::default()
                        .fill(PURPLE_BG)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width((dock_w - 20.0).max(80.0));
                            ui.label(
                                RichText::new(format!("Đang chơi: {}", game))
                                    .color(PURPLE_FG)
                                    .strong()
                                    .size(11.5),
                            );
                        });
                    ui.add_space(6.0);
                }

                let (wh_bg, wh_fg, wh_txt) = match wh_status.state {
                    WebhookHealthState::Online => (
                        SAFE_BG,
                        SAFE_FG,
                        format!("Webhook sống ({}ms)", wh_status.latency_ms),
                    ),
                    WebhookHealthState::Checking => {
                        (WARN_BG, WARN_FG, "Đang kiểm tra Webhook...".to_string())
                    }
                    WebhookHealthState::Error | WebhookHealthState::InvalidUrl => {
                        (DANGER_BG, DANGER_FG, "Webhook LỖI / Ngưng!".to_string())
                    }
                    WebhookHealthState::Unconfigured => {
                        (BG_CARD, TEXT_MUTED, "Chưa dán link Webhook".to_string())
                    }
                };
                let wh_btn = egui::Button::new(RichText::new(wh_txt).color(wh_fg).strong().size(12.0))
                    .fill(wh_bg)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(dock_w, 30.0));
                if ui.add(wh_btn).on_hover_text(&wh_status.message).clicked() {
                    self.page = NavPage::Webhook;
                }

                ui.add_space(6.0);

                egui::Frame::default()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width((dock_w - 20.0).max(80.0));
                        let mut gm = self.config.game_mode;
                        let gm_desc = if gm {
                            "Siêu mượt • 0% GPU nền"
                        } else {
                            "Đang tắt tối ưu FPS"
                        };
                        if w::toggle_row(ui, &mut gm, "Chế độ Chơi Game", Some(gm_desc)) {
                            self.config.game_mode = gm;
                            self.save_and_apply_config();
                        }
                    });

                ui.add_space(6.0);

                let btn_gap = ui.spacing().item_spacing.x;
                let half_w = ((dock_w - btn_gap) * 0.5).floor().max(60.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Xuất báo cáo").size(11.5))
                                .min_size(Vec2::new(half_w, 30.0)),
                        )
                        .clicked()
                    {
                        self.export_report_to_desktop();
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Discord").size(11.5))
                                .min_size(Vec2::new(half_w, 30.0)),
                        )
                        .on_hover_text(&self.config.discord_invite_url)
                        .clicked()
                    {
                        win_api::open_url(&self.config.discord_invite_url);
                    }
                });
                ui.add_space(2.0);
            });

        // Top Header + Navigation List fills the remaining space cleanly (scrollable on small windows)
        egui::CentralPanel::default()
            .frame(egui::Frame::default().fill(BG_SIDEBAR).inner_margin(Margin::ZERO))
            .show_inside(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_nav_scroll")
                    .auto_shrink([false; 2])
                    .show(ui, |ui| {
                        let nav_w = ui.available_width();
                        ui.horizontal(|ui| {
                            egui::Frame::default()
                                .fill(ACCENT_BLUE)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("PC").strong().size(14.0).color(Color32::WHITE),
                                    );
                                });
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("PC CHECK PRO")
                                        .strong()
                                        .size(15.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.label(
                                    RichText::new("Anti-Cheat & Macro v2.4")
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                            });
                        });

                        ui.add_space(10.0);

                        if self.snapshot.is_admin {
                            egui::Frame::default()
                                .fill(SAFE_BG)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.set_width((nav_w - 20.0).max(80.0));
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("●").color(SAFE_GREEN).size(11.0));
                                        ui.label(
                                            RichText::new("Đang chạy quyền Admin")
                                                .color(SAFE_FG)
                                                .strong()
                                                .size(12.0),
                                        );
                                    });
                                });
                        } else {
                            egui::Frame::default()
                                .fill(WARN_BG)
                                .stroke(Stroke::new(1.0_f32, WARN_AMBER))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(8))
                                .show(ui, |ui| {
                                    ui.set_width((nav_w - 16.0).max(80.0));
                                    ui.label(
                                        RichText::new("Chưa có quyền Admin")
                                            .color(WARN_FG)
                                            .strong()
                                            .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new("Bật Admin để soi sâu toàn bộ app")
                                            .color(TEXT_SECONDARY)
                                            .size(11.0),
                                    );
                                    ui.add_space(4.0);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("Bật quyền Admin")
                                                    .color(Color32::BLACK)
                                                    .strong()
                                                    .size(12.0),
                                            )
                                            .fill(WARN_AMBER)
                                            .min_size(Vec2::new(ui.available_width(), 26.0)),
                                        )
                                        .clicked()
                                    {
                                        match win_api::relaunch_as_admin() {
                                            Ok(()) => std::process::exit(0),
                                            Err(e) => self.toast_msg = e,
                                        }
                                    }
                                });
                        }

                        ui.add_space(8.0);
                        ui.label(RichText::new("DANH MỤC").size(10.5).strong().color(TEXT_MUTED));
                        ui.add_space(2.0);
                        ui.spacing_mut().item_spacing.y = 4.0;

                        if w::sidebar_nav_item(ui, self.page == NavPage::Home, None, "Tổng Quan", None) {
                            self.page = NavPage::Home;
                        }
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::Apps,
                            if high_apps > 0 { Some(DANGER_RED) } else { None },
                            "Ứng Dụng Đang Chạy",
                            Some((
                                if high_apps > 0 {
                                    high_apps
                                } else {
                                    self.snapshot.hidden_background_apps
                                },
                                high_apps > 0,
                            )),
                        ) {
                            self.page = NavPage::Apps;
                        }
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::IconsAndLogos,
                            if renamed_n > 0 { Some(WARN_AMBER) } else { None },
                            "Soi Icon & Logo",
                            if renamed_n > 0 { Some((renamed_n, true)) } else { None },
                        ) {
                            self.page = NavPage::IconsAndLogos;
                        }
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::MouseAndMacro,
                            if mouse_crit {
                                Some(DANGER_RED)
                            } else if mouse_n > 0 {
                                Some(WARN_AMBER)
                            } else {
                                None
                            },
                            "Macro Phím & Chuột",
                            if mouse_n > 0 { Some((mouse_n, mouse_crit)) } else { None },
                        ) {
                            self.page = NavPage::MouseAndMacro;
                        }
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::Windows,
                            if self.snapshot.stream_proof_count > 0 || self.snapshot.overlay_count > 0 {
                                Some(DANGER_RED)
                            } else {
                                None
                            },
                            "Cửa Sổ Ẩn & Overlay",
                            Some((
                                hidden_wins,
                                self.snapshot.stream_proof_count > 0 || self.snapshot.overlay_count > 0,
                            )),
                        ) {
                            self.page = NavPage::Windows;
                        }
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::DeepSystem,
                            if deep_n > 0 { Some(DANGER_RED) } else { None },
                            "Soi Sâu RAM & Driver",
                            Some((deep_n, deep_n > 0)),
                        ) {
                            self.page = NavPage::DeepSystem;
                        }
                        let ac_score = self.ac_snapshot.risk_score;
                        let ac_dot = match self.ac_snapshot.risk_tier {
                            RiskTier::Disconnect => Some(DANGER_RED),
                            RiskTier::Challenge => Some(Color32::from_rgb(249, 115, 22)),
                            RiskTier::SilentLog => Some(WARN_AMBER),
                            RiskTier::Clean => None,
                        };
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::AntiCheat,
                            ac_dot,
                            "Anti-Cheat & HWID",
                            if ac_score >= 30 {
                                Some((ac_score as usize, ac_score >= 61))
                            } else {
                                None
                            },
                        ) {
                            self.page = NavPage::AntiCheat;
                        }
                        let wh_dot = match wh_status.state {
                            WebhookHealthState::Online => Some(SAFE_GREEN),
                            WebhookHealthState::Error | WebhookHealthState::InvalidUrl => {
                                Some(DANGER_RED)
                            }
                            WebhookHealthState::Checking => Some(WARN_AMBER),
                            WebhookHealthState::Unconfigured => None,
                        };
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::Webhook,
                            wh_dot,
                            "Discord Webhook",
                            None,
                        ) {
                            self.page = NavPage::Webhook;
                        }
                    });
            });
    }

    // ==================== SCREEN 1: TỔNG QUAN ====================
    fn render_home_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::ScrollArea::vertical()
            .id_salt("home_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                let critical_running = self.snapshot.high_risk_count
                    + self.snapshot.stream_proof_count
                    + self.snapshot.deleted_exe_count
                    + self.snapshot.memory_rewrite_count
                    + self.snapshot.renamed_app_count;
                let deep_alerts = self.total_deep_alerts();
                let macro_spam_alerts = self.macro_snapshot.alerts.len();

                let (v_bg, v_border, v_title, v_desc, v_color) = if critical_running > 0 || deep_alerts > 0 || macro_spam_alerts > 0 {
                    (
                        DANGER_BG,
                        DANGER_RED,
                        if macro_spam_alerts > 0 && critical_running == 0 && deep_alerts == 0 {
                            "PHÁT HIỆN MACRO SPAM PHÍM / CHUỘT BẤT THƯỜNG!"
                        } else {
                            "PHÁT HIỆN ỨNG DỤNG NGHI VẤN HACK / MACRO / SỬA RAM!"
                        },
                        format!(
                            "Có {} ứng dụng rủi ro cao, {} app nghi đổi tên, {} cảnh báo Macro spam phím/chuột và {} bất thường RAM/Driver.",
                            self.snapshot.high_risk_count, self.snapshot.renamed_app_count, macro_spam_alerts, deep_alerts
                        ),
                        DANGER_FG,
                    )
                } else if self.is_deep_scanning && self.deep_result.is_none() {
                    (
                        INFO_BG,
                        ACCENT_BLUE,
                        "ĐANG KIỂM TRA SÂU CÁC ỨNG DỤNG ĐANG CHẠY...",
                        "Đang đối chiếu tên gốc trong PE, trích xuất Icon/Logo, kiểm tra sửa RAM, Handle vào Game và Driver."
                            .to_string(),
                        INFO_FG,
                    )
                } else if self.snapshot.overlay_count > 0 {
                    (
                        WARN_BG,
                        WARN_AMBER,
                        "CẦN XEM LẠI CỬA SỔ ĐÈ MÀN HÌNH",
                        format!(
                            "Phát hiện {} cửa sổ lớp phủ Overlay đang chạy — hãy kiểm tra ở mục Cửa Sổ Ẩn.",
                            self.snapshot.overlay_count
                        ),
                        WARN_FG,
                    )
                } else {
                    (
                        SAFE_BG,
                        SAFE_GREEN,
                        "MÁY SẠCH — AN TOÀN CHƠI GAME",
                        "Toàn bộ ứng dụng đang hoạt động đều sạch: không có app bị đổi tên giả dạng, không sửa RAM, không chống quay màn hình.".to_string(),
                        SAFE_FG,
                    )
                };

                let hero_inner_w = (ui.available_width() - 38.0).max(200.0);
                egui::Frame::default()
                    .fill(v_bg)
                    .stroke(Stroke::new(1.5_f32, v_border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(hero_inner_w);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(v_title).strong().size(19.0).color(v_color));
                        });
                        ui.add_space(4.0);
                        ui.label(RichText::new(v_desc).size(13.0).color(TEXT_PRIMARY));
                        ui.add_space(8.0);

                        // Integrated Anti-Cheat Risk Score Gauge (0-100) + Self-Integrity & HWID strip
                        let eff_risk = self.ac_snapshot.risk_score;
                        let (r_bg, r_fg, r_bar) = match self.ac_snapshot.risk_tier {
                            RiskTier::Clean => (SAFE_BG, SAFE_FG, SAFE_GREEN),
                            RiskTier::SilentLog => (WARN_BG, WARN_FG, WARN_AMBER),
                            RiskTier::Challenge => (
                                Color32::from_rgb(74, 33, 12),
                                Color32::from_rgb(253, 186, 116),
                                Color32::from_rgb(249, 115, 22),
                            ),
                            RiskTier::Disconnect => (DANGER_BG, DANGER_FG, DANGER_RED),
                        };
                        ui.horizontal_wrapped(|ui| {
                            w::pill_badge(
                                ui,
                                &format!("RISK SCORE: {}/100 • {}", eff_risk, self.ac_snapshot.risk_tier.label_vi()),
                                r_bg,
                                r_fg,
                            );
                            let self_ok = self.ac_snapshot.integrity.text_intact
                                && self.ac_snapshot.integrity.loader_apis_clean
                                && self.ac_snapshot.integrity.watchdog_healthy
                                && !self.ac_snapshot.integrity.debugger_detected
                                && !self.ac_snapshot.integrity.hw_breakpoint_detected;
                            if self_ok {
                                w::pill_badge(ui, "● Tự bảo vệ & Watchdog OK", SAFE_BG, SAFE_FG);
                            } else {
                                w::pill_badge(ui, "⚠ PHÁT HIỆN CAN THIỆP ANTI-CHEAT!", DANGER_RED, Color32::WHITE);
                            }
                            let hwid_s = &self.ac_snapshot.hwid.composite_hwid;
                            let hwid_short = &hwid_s[..hwid_s.len().min(14)];
                            ui.label(
                                RichText::new(format!(
                                    "HWID: {}...  •  CPU {:.1}%  •  RAM {:.1} MB",
                                    hwid_short, self.ac_snapshot.cpu_percent, self.ac_snapshot.ram_mb
                                ))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                            );
                            if ui.small_button("Chi tiết Anti-Cheat →").clicked() {
                                self.page = NavPage::AntiCheat;
                            }
                        });
                        draw_risk_gauge_bar(ui, eff_risk, r_bar, hero_inner_w.min(540.0), 7.0);
                        ui.add_space(10.0);
                        ui.horizontal_wrapped(|ui| {
                            let scan_txt = if self.is_deep_scanning {
                                "Đang quét..."
                            } else {
                                "↻ Quét Lại Ngay"
                            };
                            if w::primary_button(ui, scan_txt, ACCENT_BLUE, !self.is_deep_scanning) {
                                self.trigger_full_live_scan(ctx);
                            }

                            if w::primary_button(
                                ui,
                                "Soi Lưới Icon & Logo App",
                                Color32::from_rgb(14, 116, 144),
                                true,
                            ) {
                                self.page = NavPage::IconsAndLogos;
                            }

                            if w::primary_button(
                                ui,
                                "Gửi Báo Cáo Discord",
                                Color32::from_rgb(79, 70, 229),
                                true,
                            ) {
                                if self.config.webhook_url.trim().is_empty() {
                                    self.page = NavPage::Webhook;
                                    self.toast_msg =
                                        "Hãy dán link Discord Webhook vào Bước 1 để gửi báo cáo!".to_string();
                                } else {
                                    self.webhook.send(WebhookCommand::SendFullReport {
                                        snapshot: self.snapshot.clone(),
                                        deep: self.deep_result.clone(),
                                        mouse: Some(self.mouse_report.clone()),
                                    });
                                    self.toast_msg = "Đang gửi báo cáo về kênh Discord...".to_string();
                                }
                            }

                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!(
                                            "Hiện cửa sổ ẩn ({})",
                                            self.snapshot.hidden_user_windows
                                        ))
                                        .size(13.0),
                                    )
                                    .min_size(Vec2::new(0.0, 34.0)),
                                )
                                .clicked()
                            {
                                let n = self.unhide_all_user_windows();
                                self.toast_msg = if n > 0 {
                                    format!("Đã kéo {} cửa sổ ẩn lên màn hình!", n)
                                } else {
                                    "Không có cửa sổ ẩn nào cần kéo ra.".to_string()
                                };
                            }
                        });
                    });

                ui.add_space(14.0);

                // 4 Live KPI Summary Tiles
                let mut jump_page: Option<NavPage> = None;
                ui.columns(4, |cols| {
                    if summary_tile(
                        &mut cols[0],
                        "App rủi ro / Sửa RAM",
                        &self.snapshot.high_risk_count.to_string(),
                        if self.snapshot.high_risk_count > 0 { "Có app cảnh báo cao" } else { "Đang chạy ổn định" },
                        if self.snapshot.high_risk_count > 0 { DANGER_RED } else { SAFE_GREEN },
                    ) {
                        jump_page = Some(NavPage::Apps);
                    }

                    if summary_tile(
                        &mut cols[1],
                        "App nghi bị Đổi Tên",
                        &self.snapshot.renamed_app_count.to_string(),
                        if self.snapshot.renamed_app_count > 0 { "Tên gốc PE không khớp!" } else { "Khớp danh tính gốc" },
                        if self.snapshot.renamed_app_count > 0 { DANGER_RED } else { SAFE_GREEN },
                    ) {
                        jump_page = Some(NavPage::IconsAndLogos);
                    }

                    if summary_tile(
                        &mut cols[2],
                        "Macro Phím & Chuột",
                        &self.total_mouse_alerts().to_string(),
                        if !self.macro_snapshot.alerts.is_empty() {
                            "Bắt được Macro spam phím!"
                        } else if self.has_critical_mouse_alert() {
                            "Có app/driver Macro!"
                        } else if self.total_mouse_alerts() > 0 {
                            "Có phần mềm hãng chuột"
                        } else {
                            "Nhịp bấm & chuột sạch"
                        },
                        if self.has_critical_mouse_alert() {
                            DANGER_RED
                        } else if self.total_mouse_alerts() > 0 {
                            WARN_AMBER
                        } else {
                            SAFE_GREEN
                        },
                    ) {
                        jump_page = Some(NavPage::MouseAndMacro);
                    }

                    if summary_tile(
                        &mut cols[3],
                        "Handle RAM & Driver",
                        &deep_alerts.to_string(),
                        if self.is_deep_scanning {
                            "Đang kiểm tra..."
                        } else if deep_alerts > 0 {
                            "Có kết nối/Driver lạ!"
                        } else {
                            "Hệ thống sạch"
                        },
                        if deep_alerts > 0 { DANGER_RED } else { SAFE_GREEN },
                    ) {
                        jump_page = Some(NavPage::DeepSystem);
                    }
                });

                if let Some(p) = jump_page {
                    self.page = p;
                }

                ui.add_space(14.0);

                // Live Priority Findings Feed
                w::titled_card(
                    ui,
                    "Cảnh báo trực tiếp từ ứng dụng đang chạy",
                    Some("Tự động cập nhật khi có app mở mới, đổi tên giả dạng, sửa RAM, tiêm DLL hay mở Handle vào game."),
                    |ui| {
                        let mut shown = 0usize;

                        for ma in self.macro_snapshot.alerts.iter().take(4) {
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                let (bg, fg) = w::severity_badge_colors(ma.severity);
                                w::pill_badge(ui, ma.trigger_kind.label_vi(), bg, fg);
                                ui.label(RichText::new(&ma.key_name).strong().color(TEXT_PRIMARY));
                                ui.label(
                                    RichText::new(format!(
                                        "— {:.1}/s • TB {:.1}ms (±{:.1}ms) • lúc {}",
                                        ma.peak_rate_per_sec, ma.avg_interval_ms, ma.stddev_ms, ma.detected_at
                                    ))
                                    .color(DANGER_FG)
                                    .size(12.5),
                                );
                                if ui.small_button("Xem biểu đồ nhịp").clicked() {
                                    self.page = NavPage::MouseAndMacro;
                                }
                            });
                        }

                        if let Some(ref deep) = self.deep_result {
                            for h in deep.handle_threats.iter().take(4) {
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, "ĐỌC/GHI RAM", Color32::from_rgb(153, 27, 27), Color32::WHITE);
                                    ui.label(RichText::new(&h.detail).color(TEXT_PRIMARY).size(12.5));
                                    if ui.small_button("Xem").clicked() {
                                        self.page = NavPage::DeepSystem;
                                    }
                                });
                            }
                            for d in deep.suspicious_drivers.iter().take(3) {
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, "DRIVER LẠ", Color32::from_rgb(153, 27, 27), Color32::WHITE);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} — {}",
                                            d.name,
                                            d.suspicious_reasons.first().map(|s| s.as_str()).unwrap_or("")
                                        ))
                                        .color(TEXT_PRIMARY)
                                        .size(12.5),
                                    );
                                });
                            }
                        }

                        let risky_procs: Vec<ProcessInfo> = self
                            .snapshot
                            .processes
                            .iter()
                            .filter(|p| p.max_severity >= Severity::High)
                            .take(6)
                            .cloned()
                            .collect();
                        for p in risky_procs {
                            shown += 1;
                            let first_reason = p
                                .flags
                                .first()
                                .map(|f| f.label.as_str())
                                .unwrap_or("Có dấu hiệu bất thường");
                            ui.horizontal_wrapped(|ui| {
                                if let Some(tex) = self.ensure_main_icon_texture(ctx, &p.path) {
                                    ui.image((tex.id(), Vec2::splat(18.0)));
                                }
                                let (bg, fg) = w::severity_badge_colors(p.max_severity);
                                w::pill_badge(ui, w::severity_friendly_vi(p.max_severity), bg, fg);
                                ui.label(RichText::new(&p.name).strong().color(TEXT_PRIMARY));
                                ui.label(RichText::new(format!("— {}", first_reason)).color(TEXT_SECONDARY).size(12.5));
                                if ui.small_button("Soi chi tiết").clicked() {
                                    self.selected_pid = Some(p.pid);
                                    self.page = NavPage::Apps;
                                }
                                if !p.path.is_empty() && ui.small_button("Soi Icon/Logo").clicked() {
                                    self.selected_asset_path = Some(p.path.clone());
                                    self.load_full_assets_async(&p.path, ctx);
                                    self.page = NavPage::IconsAndLogos;
                                }
                            });
                        }

                        if shown == 0 {
                            ui.label(
                                RichText::new("✓ Tuyệt vời! Không phát hiện ứng dụng hack, app bị đổi tên hay sửa RAM nào đang hoạt động.")
                                    .color(SAFE_FG)
                                    .size(13.0),
                            );
                        }
                    },
                );

                ui.add_space(12.0);

                if self.config.webhook_url.trim().is_empty() {
                    let callout_w = (ui.available_width() - 26.0).max(200.0);
                    egui::Frame::default()
                        .fill(INFO_BG)
                        .stroke(Stroke::new(1.0_f32, ACCENT_BLUE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(callout_w);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Mẹo: Dán link Discord Webhook để tự động báo về phòng chat mỗi khi máy mở thêm app mới hoặc phát hiện hack!")
                                        .color(INFO_FG)
                                        .size(12.5),
                                );
                                if ui.button("Cài đặt Discord Webhook ngay →").clicked() {
                                    self.page = NavPage::Webhook;
                                }
                            });
                        });
                }
            });
    }

    // ==================== SCREEN 2: ỨNG DỤNG ĐANG CHẠY ====================
    fn render_apps_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        w::page_header(
            ui,
            "Ứng Dụng & Tiến Trình Đang Hoạt Động",
            "Hiển thị trực tiếp biểu tượng (.ico), tên gốc bên trong file (chống đổi tên), chữ ký số và dấu hiệu sửa RAM.",
        );

        ui.horizontal_wrapped(|ui| {
            if w::filter_pill(
                ui,
                self.app_filter == AppFilter::Attention,
                &format!("Cần chú ý ({})", self.snapshot.hidden_background_apps),
            ) {
                self.app_filter = AppFilter::Attention;
            }
            if w::filter_pill(
                ui,
                self.app_filter == AppFilter::RenamedOrUnsigned,
                "Đổi tên / Chưa ký số",
            ) {
                self.app_filter = AppFilter::RenamedOrUnsigned;
            }
            if w::filter_pill(ui, self.app_filter == AppFilter::Background, "Chạy ngầm") {
                self.app_filter = AppFilter::Background;
            }
            if w::filter_pill(
                ui,
                self.app_filter == AppFilter::All,
                &format!("Tất cả ({})", self.snapshot.total_processes),
            ) {
                self.app_filter = AppFilter::All;
            }

            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text("Tìm tên app, tên gốc PE, nhà phát hành...")
                    .desired_width(220.0),
            );
            if !self.search_query.is_empty() && ui.button("✕").clicked() {
                self.search_query.clear();
            }

            ui.checkbox(&mut self.hide_windows_system, "Ẩn app Windows");

            if ui.button("↻ Làm mới").clicked() {
                self.manual_scan_trigger.store(true, Ordering::Relaxed);
                self.toast_msg = "Đang làm mới danh sách ứng dụng...".to_string();
            }
        });

        ui.add_space(10.0);

        let q = self.search_query.trim().to_lowercase();
        let filtered: Vec<ProcessInfo> = self
            .snapshot
            .processes
            .iter()
            .filter(|p| {
                if self.hide_windows_system && p.is_system_process && p.risk_score < 30 {
                    return false;
                }
                match self.app_filter {
                    AppFilter::Attention => {
                        if !p.is_background_hidden_app && p.risk_score < 20 {
                            return false;
                        }
                    }
                    AppFilter::RenamedOrUnsigned => {
                        let is_ren = p.pe_identity.as_ref().map(|i| i.is_renamed).unwrap_or(false);
                        let is_uns = matches!(
                            p.signature,
                            SignatureStatus::Unsigned | SignatureStatus::InvalidSignature
                        );
                        if !is_ren && !is_uns {
                            return false;
                        }
                    }
                    AppFilter::Background => {
                        if p.visible_window_count > 0 || p.is_system_process {
                            return false;
                        }
                    }
                    AppFilter::All => {}
                }
                if !q.is_empty() {
                    let orig = p
                        .pe_identity
                        .as_ref()
                        .map(|i| format!("{} {} {}", i.original_filename, i.product_name, i.pdb_path))
                        .unwrap_or_default();
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        p.name.to_lowercase(),
                        p.pid,
                        p.path.to_lowercase(),
                        p.signer_name.to_lowercase(),
                        orig.to_lowercase(),
                        p.window_titles.join(" ").to_lowercase()
                    );
                    if !hay.contains(&q) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        if filtered.is_empty() {
            w::card_frame(ui, |ui| {
                ui.label(RichText::new("✓ Không có ứng dụng nào nằm trong bộ lọc này.").color(SAFE_FG).size(13.0));
            });
            return;
        }

        egui::ScrollArea::vertical()
            .id_salt("apps_list_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                for p in &filtered {
                    let selected = self.selected_pid == Some(p.pid);
                    let border = if selected {
                        ACCENT_BLUE
                    } else if p.max_severity == Severity::Critical {
                        DANGER_RED
                    } else if p.max_severity == Severity::High {
                        WARN_AMBER
                    } else {
                        BORDER_SUBTLE
                    };
                    let fill = if selected { BG_CARD_ALT } else { BG_CARD };
                    let inner_w = (ui.available_width() - 26.0).max(160.0);
                    let icon_tex = self.ensure_main_icon_texture(ctx, &p.path);

                    let resp = egui::Frame::default()
                        .fill(fill)
                        .stroke(Stroke::new(if selected { 1.6_f32 } else { 1.0_f32 }, border))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.horizontal(|ui| {
                                // Live .ico thumbnail!
                                draw_icon_slot(ui, icon_tex.as_ref(), 28.0);
                                ui.add_space(6.0);
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        let (bg, fg) = w::severity_badge_colors(p.max_severity);
                                        w::pill_badge(ui, w::severity_friendly_vi(p.max_severity), bg, fg);
                                        ui.label(RichText::new(&p.name).strong().size(14.0).color(TEXT_PRIMARY));
                                        if !p.signer_name.is_empty() {
                                            ui.label(
                                                RichText::new(format!("• {}", p.signer_name))
                                                    .size(11.5)
                                                    .color(SAFE_FG),
                                            );
                                        } else if matches!(p.signature, SignatureStatus::Unsigned) {
                                            ui.label(RichText::new("• Chưa ký số").size(11.5).color(WARN_FG));
                                        }
                                        ui.label(
                                            RichText::new(format!("• {:.0} MB", p.memory_mb))
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );

                                        if let Some(ref id) = p.pe_identity {
                                            if id.is_renamed && !id.original_filename.is_empty() {
                                                w::pill_badge(
                                                    ui,
                                                    &format!("ĐỔI TÊN! Gốc: {}", id.original_filename),
                                                    DANGER_RED,
                                                    Color32::WHITE,
                                                );
                                            }
                                        }
                                        if p.stream_proof_count > 0 {
                                            w::pill_badge(ui, "CHỐNG QUAY MH", DANGER_RED, Color32::WHITE);
                                        }
                                        if p.overlay_window_count > 0 {
                                            w::pill_badge(ui, "ĐÈ MÀN HÌNH (ESP)", Color32::from_rgb(194, 65, 12), Color32::WHITE);
                                        }
                                        if !p.file_exists {
                                            w::pill_badge(ui, "FILE ĐÃ BỊ XÓA", DANGER_RED, Color32::WHITE);
                                        }
                                        if let Some(ref pe) = p.pe_analysis {
                                            for cap in pe.capabilities.iter().take(2) {
                                                w::pill_badge(ui, w::capability_vi_short(*cap), PURPLE_BG, PURPLE_FG);
                                            }
                                        }
                                    });
                                    if let Some(first) = p.flags.first() {
                                        ui.label(
                                            RichText::new(&first.label)
                                                .size(12.0)
                                                .color(if p.max_severity >= Severity::High { DANGER_FG } else { TEXT_SECONDARY }),
                                        );
                                    }
                                    if !p.path.is_empty() {
                                        ui.label(RichText::new(&p.path).size(11.0).color(TEXT_MUTED));
                                    }
                                });
                            });
                        });

                    if resp.response.interact(egui::Sense::click()).clicked() {
                        self.selected_pid = Some(p.pid);
                    }
                    ui.add_space(6.0);
                }
            });
    }

    fn render_process_drawer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(pid) = self.selected_pid else {
            return;
        };

        ui.horizontal(|ui| {
            ui.label(RichText::new("Chi tiết & Danh tính thật").strong().size(15.0).color(TEXT_PRIMARY));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("✕ Đóng").clicked() {
                    self.selected_pid = None;
                }
            });
        });
        ui.separator();

        let Some(proc) = self.snapshot.processes.iter().find(|p| p.pid == pid).cloned() else {
            ui.label(RichText::new("Ứng dụng này vừa được đóng.").color(WARN_FG));
            return;
        };

        let main_icon = self.ensure_main_icon_texture(ctx, &proc.path);

        egui::ScrollArea::vertical()
            .id_salt("drawer_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    draw_icon_slot(ui, main_icon.as_ref(), 44.0);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&proc.name).strong().size(16.5).color(Color32::WHITE));
                        ui.horizontal_wrapped(|ui| {
                            let (bg, fg) = w::severity_badge_colors(proc.max_severity);
                            w::pill_badge(
                                ui,
                                &format!("{} ({}/100)", w::severity_friendly_vi(proc.max_severity), proc.risk_score),
                                bg,
                                fg,
                            );
                            if let Some(ref id) = proc.pe_identity {
                                if id.is_renamed {
                                    w::pill_badge(ui, "BỊ ĐỔI TÊN!", DANGER_RED, Color32::WHITE);
                                }
                            }
                        });
                    });
                });

                ui.add_space(8.0);
                let is_checking =
                    self.loading_modules_pid == Some(pid) || self.loading_memory_pid == Some(pid);
                ui.horizontal_wrapped(|ui| {
                    if w::primary_button(
                        ui,
                        if is_checking {
                            "Đang soi DLL & RAM..."
                        } else {
                            "Kiểm tra sâu (DLL + RAM)"
                        },
                        ACCENT_BLUE,
                        !is_checking,
                    ) {
                        self.inspect_process_deep_async(pid, ctx);
                    }
                    if !proc.path.is_empty()
                        && w::primary_button(
                            ui,
                            "Soi toàn bộ Icon & Logo",
                            Color32::from_rgb(14, 116, 144),
                            true,
                        )
                    {
                        self.selected_asset_path = Some(proc.path.clone());
                        self.load_full_assets_async(&proc.path, ctx);
                        self.page = NavPage::IconsAndLogos;
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if !proc.path.is_empty() && ui.button("Mở thư mục").clicked() {
                        win_api::open_folder_and_select(&proc.path);
                    }
                    if !proc.path.is_empty() && ui.button("Copy đường dẫn").clicked() {
                        if win_api::clipboard_set_text(&proc.path) {
                            self.toast_msg = "Đã copy đường dẫn vào Clipboard.".to_string();
                        }
                    }
                    if !self.config.webhook_url.is_empty() && ui.button("Báo Discord").clicked() {
                        self.webhook.send(WebhookCommand::NotifyThreat(proc.clone()));
                        self.toast_msg = format!("Đã gửi cảnh báo '{}' về Discord.", proc.name);
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Đóng app này").color(Color32::WHITE))
                                .fill(Color32::from_rgb(153, 27, 27)),
                        )
                        .clicked()
                    {
                        match win_api::terminate_process_by_pid(pid) {
                            Ok(()) => {
                                self.toast_msg = format!("Đã đóng ứng dụng {}.", proc.name);
                                self.selected_pid = None;
                                self.manual_scan_trigger.store(true, Ordering::Relaxed);
                            }
                            Err(e) => self.toast_msg = e,
                        }
                    }
                });

                ui.add_space(10.0);

                // TRUE PE IDENTITY CARD (Anti-Rename!)
                w::titled_card(
                    ui,
                    "Danh tính thật bên trong file (Chống đổi tên)",
                    Some("Đọc trực tiếp từ cấu trúc PE (.rsrc / Debug PDB / Chữ ký số) — không thể che giấu bằng cách đổi tên file."),
                    |ui| {
                        render_identity_grid(ui, &proc);
                    },
                );

                ui.add_space(8.0);

                w::titled_card(ui, &format!("Lý do phát hiện ({})", proc.flags.len()), None, |ui| {
                    if proc.flags.is_empty() {
                        ui.label(RichText::new("✓ Chưa thấy dấu hiệu đáng ngờ nào trên ứng dụng này.").color(SAFE_FG));
                    } else {
                        for f in &proc.flags {
                            let (bg, fg) = w::severity_badge_colors(f.severity);
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, w::severity_friendly_vi(f.severity), bg, fg);
                                ui.label(RichText::new(&f.label).strong().color(TEXT_PRIMARY));
                            });
                            ui.label(RichText::new(&f.detail).size(12.0).color(TEXT_SECONDARY));
                            ui.add_space(4.0);
                        }
                    }
                });

                if let Some(ref pe) = proc.pe_analysis {
                    if pe.is_pe {
                        ui.add_space(8.0);
                        w::titled_card(
                            ui,
                            "Phân tích mã máy (Khả năng sửa RAM / Tiêm Code)",
                            Some(&pe.summary),
                            |ui| {
                                if pe.capabilities.is_empty() {
                                    ui.label(RichText::new("✓ Không phát hiện hàm sửa RAM hay tiêm DLL bất thường.").color(SAFE_FG));
                                } else {
                                    for cap in &pe.capabilities {
                                        ui.horizontal_wrapped(|ui| {
                                            w::pill_badge(ui, w::capability_vi_short(*cap), PURPLE_BG, PURPLE_FG);
                                            ui.label(RichText::new(cap.label_vi()).size(12.0).color(TEXT_PRIMARY));
                                        });
                                    }
                                }
                                if !pe.matched_apis.is_empty() {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!("Hàm hệ thống phát hiện: {}", pe.matched_apis.join(", ")))
                                            .size(11.5)
                                            .color(WARN_FG),
                                    );
                                }
                                if !pe.matched_strings.is_empty() {
                                    ui.label(
                                        RichText::new(format!("Định danh hack: {}", pe.matched_strings.join(", ")))
                                            .size(11.5)
                                            .color(DANGER_FG),
                                    );
                                }
                            },
                        );
                    }
                }

                if let Some(mem) = self.inspected_memory.get(&pid) {
                    ui.add_space(8.0);
                    w::titled_card(ui, "Kết quả soi bộ nhớ RAM ẩn", None, |ui| {
                        if let Some(ref err) = mem.error {
                            ui.label(RichText::new(err).color(WARN_FG));
                        } else if mem.warnings.is_empty() {
                            ui.label(RichText::new("✓ Không thấy vùng nhớ RWX hay Manual-Map bất thường.").color(SAFE_FG));
                        } else {
                            for warn in &mem.warnings {
                                ui.label(RichText::new(format!("⚠ {}", warn)).color(DANGER_FG).size(12.0));
                            }
                        }
                    });
                }

                if let Some(mod_res) = self.inspected_modules.get(&pid) {
                    ui.add_space(8.0);
                    w::titled_card(ui, "Thư viện DLL đang nạp vào ứng dụng", None, |ui| match mod_res {
                        Err(e) => {
                            ui.label(RichText::new(e).color(WARN_FG));
                        }
                        Ok(mods) => {
                            let susp: Vec<&ModuleInfo> = mods
                                .iter()
                                .filter(|m| !m.suspicious_reasons.is_empty())
                                .collect();
                            if susp.is_empty() {
                                ui.label(
                                    RichText::new(format!("✓ Đã kiểm tra {} DLL — Tất cả đều sạch.", mods.len()))
                                        .color(SAFE_FG),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!(
                                        "Có {} DLL chưa ký số / đáng chú ý (trong tổng {} DLL):",
                                        susp.len(),
                                        mods.len()
                                    ))
                                    .color(WARN_FG),
                                );
                                for m in susp.iter().take(20) {
                                    ui.label(RichText::new(format!("• {} ({} KB)", m.name, m.size_kb)).strong().color(DANGER_FG).size(12.0));
                                    for r in &m.suspicious_reasons {
                                        ui.label(RichText::new(format!("    ↳ {}", r)).color(TEXT_SECONDARY).size(11.5));
                                    }
                                }
                            }
                        }
                    });
                }
            });
    }

    // ==================== SCREEN 3: SOI ICON & LOGO (ANTI-RENAME GALLERY) ====================
    fn render_icons_and_logos_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        w::page_header(
            ui,
            "Soi Icon (.ico) & Logo Bên Trong Ứng Dụng Đang Mở",
            "Bóc tách trực tiếp toàn bộ icon, bitmap, logo PNG và tên gốc PE của từng app đang chạy — phát hiện ngay file hack đổi tên giả dạng.",
        );

        ui.horizontal_wrapped(|ui| {
            if w::filter_pill(ui, self.asset_filter == AssetFilter::AllRunning, "Tất cả app đang chạy") {
                self.asset_filter = AssetFilter::AllRunning;
            }
            if w::filter_pill(
                ui,
                self.asset_filter == AssetFilter::SuspiciousOrRenamed,
                "Bị đổi tên / Chưa ký số",
            ) {
                self.asset_filter = AssetFilter::SuspiciousOrRenamed;
            }
            if w::filter_pill(ui, self.asset_filter == AssetFilter::WithLogos, "Có nhiều Icon / Logo") {
                self.asset_filter = AssetFilter::WithLogos;
            }

            ui.add_space(8.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.asset_search)
                    .hint_text("Tìm tên app, tên gốc, PDB, nhà phát hành...")
                    .desired_width(240.0),
            );
            if !self.asset_search.is_empty() && ui.button("✕").clicked() {
                self.asset_search.clear();
            }
        });

        ui.add_space(10.0);

        // Deduplicate running non-system apps by exe path so each unique running binary has 1 crisp card
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut counts_by_path: HashMap<String, usize> = HashMap::new();
        for p in &self.snapshot.processes {
            if !p.path.is_empty() && p.file_exists {
                *counts_by_path.entry(p.path.to_lowercase()).or_insert(0) += 1;
            }
        }

        let q = self.asset_search.trim().to_lowercase();
        let mut unique_apps: Vec<ProcessInfo> = Vec::new();
        for p in &self.snapshot.processes {
            if p.is_system_process || p.path.is_empty() || !p.file_exists {
                continue;
            }
            let pl = p.path.to_lowercase();
            if !seen_paths.insert(pl) {
                continue;
            }
            let is_renamed = p.pe_identity.as_ref().map(|i| i.is_renamed).unwrap_or(false);
            let is_unsigned = matches!(
                p.signature,
                SignatureStatus::Unsigned | SignatureStatus::InvalidSignature
            );
            let total_assets = p
                .pe_identity
                .as_ref()
                .map(|i| i.icon_count + i.embedded_logo_count)
                .unwrap_or(0);

            match self.asset_filter {
                AssetFilter::AllRunning => {}
                AssetFilter::SuspiciousOrRenamed => {
                    if !is_renamed && !is_unsigned && p.risk_score < 25 {
                        continue;
                    }
                }
                AssetFilter::WithLogos => {
                    if total_assets < 2 {
                        continue;
                    }
                }
            }

            if !q.is_empty() {
                let id_blob = p
                    .pe_identity
                    .as_ref()
                    .map(|i| {
                        format!(
                            "{} {} {} {} {}",
                            i.original_filename,
                            i.product_name,
                            i.company_name,
                            i.pdb_path,
                            i.manifest_name
                        )
                    })
                    .unwrap_or_default();
                let hay = format!(
                    "{} {} {} {}",
                    p.name.to_lowercase(),
                    p.path.to_lowercase(),
                    p.signer_name.to_lowercase(),
                    id_blob.to_lowercase()
                );
                if !hay.contains(&q) {
                    continue;
                }
            }
            unique_apps.push(p.clone());
        }

        // Auto-select first app if none selected yet
        if self.selected_asset_path.is_none() {
            if let Some(first) = unique_apps.first() {
                self.selected_asset_path = Some(first.path.clone());
                self.load_full_assets_async(&first.path, ctx);
            }
        }

        // Split view: Left list of running apps with icons | Right full Icon & Logo + Identity viewer
        let avail_h = ui.available_height().max(320.0);
        ui.columns(2, |cols| {
            // LEFT: Visual App Icon List
            cols[0].set_min_height(avail_h);
            cols[0].label(
                RichText::new(format!("Ứng dụng đang mở ({} file thực thi)", unique_apps.len()))
                    .strong()
                    .size(13.0)
                    .color(TEXT_SECONDARY),
            );
            cols[0].add_space(4.0);

            egui::ScrollArea::vertical()
                .id_salt("asset_apps_list")
                .auto_shrink([false; 2])
                .show(&mut cols[0], |ui| {
                    for app in &unique_apps {
                        let pl = app.path.to_lowercase();
                        let selected = self
                            .selected_asset_path
                            .as_ref()
                            .map(|s| s.eq_ignore_ascii_case(&app.path))
                            .unwrap_or(false);
                        let is_renamed = app.pe_identity.as_ref().map(|i| i.is_renamed).unwrap_or(false);
                        let border = if selected {
                            ACCENT_BLUE
                        } else if is_renamed || app.max_severity == Severity::Critical {
                            DANGER_RED
                        } else {
                            BORDER_SUBTLE
                        };
                        let icon_tex = self.ensure_main_icon_texture(ctx, &app.path);
                        let count = counts_by_path.get(&pl).copied().unwrap_or(1);
                        let card_w = (ui.available_width() - 24.0).max(160.0);

                        let resp = egui::Frame::default()
                            .fill(if selected { BG_CARD_ALT } else { BG_CARD })
                            .stroke(Stroke::new(if selected { 1.6_f32 } else { 1.0_f32 }, border))
                            .corner_radius(CornerRadius::same(9))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(card_w);
                                ui.horizontal(|ui| {
                                    draw_icon_slot(ui, icon_tex.as_ref(), 42.0);
                                    ui.add_space(8.0);
                                    ui.vertical(|ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new(&app.name).strong().size(13.5).color(TEXT_PRIMARY));
                                            if count > 1 {
                                                w::pill_badge(ui, &format!("×{}", count), INFO_BG, INFO_FG);
                                            }
                                            if is_renamed {
                                                w::pill_badge(ui, "ĐỔI TÊN!", DANGER_RED, Color32::WHITE);
                                            }
                                        });
                                        if let Some(ref id) = app.pe_identity {
                                            if !id.original_filename.is_empty() {
                                                ui.label(
                                                    RichText::new(format!("Tên gốc PE: {}", id.original_filename))
                                                        .size(11.5)
                                                        .color(if id.is_renamed { DANGER_FG } else { TEXT_SECONDARY }),
                                                );
                                            }
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} icon  •  {} logo/bitmap  •  {}",
                                                    id.icon_count,
                                                    id.embedded_logo_count,
                                                    if !app.signer_name.is_empty() {
                                                        app.signer_name.as_str()
                                                    } else {
                                                        app.signature.label_vi()
                                                    }
                                                ))
                                                .size(11.0)
                                                .color(TEXT_MUTED),
                                            );
                                        }
                                    });
                                });
                            });

                        if resp.response.interact(egui::Sense::click()).clicked() {
                            self.selected_asset_path = Some(app.path.clone());
                            self.load_full_assets_async(&app.path, ctx);
                        }
                        ui.add_space(6.0);
                    }
                });

            // RIGHT: Full Identity + All Extracted Icons & Logos Inspector
            cols[1].set_min_height(avail_h);
            let sel_path = self.selected_asset_path.clone();
            let Some(path) = sel_path else {
                cols[1].label(RichText::new("Bấm vào một ứng dụng bên trái để soi toàn bộ Icon, Logo và danh tính gốc.").color(TEXT_MUTED));
                return;
            };

            let sel_proc = unique_apps
                .iter()
                .find(|p| p.path.eq_ignore_ascii_case(&path))
                .or_else(|| self.snapshot.processes.iter().find(|p| p.path.eq_ignore_ascii_case(&path)))
                .cloned();

            egui::ScrollArea::vertical()
                .id_salt("asset_detail_panel")
                .auto_shrink([false; 2])
                .show(&mut cols[1], |ui| {
                    if let Some(ref p) = sel_proc {
                        w::titled_card(
                            ui,
                            &format!("Danh tính thật: {}", p.name),
                            Some("Đối chiếu tên file đang mở với thông tin gốc nhúng bên trong tệp thực thi."),
                            |ui| {
                                render_identity_grid(ui, p);
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    if ui.button("Mở thư mục file").clicked() {
                                        win_api::open_folder_and_select(&p.path);
                                    }
                                    if ui.button("Xem chi tiết tiến trình").clicked() {
                                        self.selected_pid = Some(p.pid);
                                        self.page = NavPage::Apps;
                                    }
                                });
                            },
                        );
                        ui.add_space(10.0);
                    }

                    let path_key = path.to_lowercase();
                    let is_loading = self.loading_assets_path.as_deref() == Some(path.as_str());
                    let assets_opt = self.loaded_full_assets.get(&path_key).cloned();

                    w::titled_card(
                        ui,
                        "Toàn bộ Icon (.ico) & Logo (.png / .bmp) tìm thấy trong app",
                        Some("Bấm vào bất kỳ hình ảnh nào để phóng to kiểm tra chi tiết (nền trung tính giúp nhìn rõ cả logo trắng và logo đen)."),
                        |ui| {
                            if is_loading {
                                ui.label(RichText::new("Đang bóc tách toàn bộ Icon & Logo từ tài nguyên PE...").color(INFO_FG));
                            } else if let Some(assets) = assets_opt {
                                if assets.images.is_empty() {
                                    ui.label(
                                        RichText::new("Ứng dụng này không chứa Icon (.ico) hoặc Logo ảnh nhúng trực tiếp trong tài nguyên PE.")
                                            .color(TEXT_MUTED),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(format!(
                                            "Tìm thấy {} hình ảnh độc lập ({} Icon • {} Logo/Bitmap nhúng):",
                                            assets.images.len(),
                                            assets.total_icons_found,
                                            assets.total_logos_found
                                        ))
                                        .color(INFO_FG)
                                        .size(12.0),
                                    );
                                    ui.add_space(8.0);

                                    ui.horizontal_wrapped(|ui| {
                                        for (idx, img) in assets.images.iter().enumerate() {
                                            let tkey = format!("asset_{}_{}", path_key, idx);
                                            let tex_opt = self.detail_asset_textures.get(&tkey).cloned();

                                            let card_resp = egui::Frame::default()
                                                .fill(Color32::from_rgb(30, 39, 56))
                                                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                                                .corner_radius(CornerRadius::same(8))
                                                .inner_margin(Margin::same(8))
                                                .show(ui, |ui| {
                                                    ui.set_width(126.0);
                                                    ui.vertical_centered(|ui| {
                                                        // Neutral mid-slate preview box so white AND dark logos stand out!
                                                        egui::Frame::default()
                                                            .fill(Color32::from_rgb(55, 65, 81))
                                                            .corner_radius(CornerRadius::same(6))
                                                            .inner_margin(Margin::same(6))
                                                            .show(ui, |ui| {
                                                                if let Some(ref tex) = tex_opt {
                                                                    let aspect = img.width as f32 / img.height.max(1) as f32;
                                                                    let (dw, dh) = if aspect >= 1.0 {
                                                                        (88.0, (88.0 / aspect).clamp(24.0, 88.0))
                                                                    } else {
                                                                        ((88.0 * aspect).clamp(24.0, 88.0), 88.0)
                                                                    };
                                                                    ui.image((tex.id(), Vec2::new(dw, dh)));
                                                                } else {
                                                                    ui.allocate_space(Vec2::splat(72.0));
                                                                }
                                                            });
                                                        ui.add_space(4.0);
                                                        w::pill_badge(
                                                            ui,
                                                            &img.source_kind,
                                                            if img.source_kind.contains("Logo") {
                                                                PURPLE_BG
                                                            } else {
                                                                INFO_BG
                                                            },
                                                            if img.source_kind.contains("Logo") {
                                                                PURPLE_FG
                                                            } else {
                                                                INFO_FG
                                                            },
                                                        );
                                                        ui.label(
                                                            RichText::new(&img.label)
                                                                .size(10.5)
                                                                .color(TEXT_SECONDARY),
                                                        );
                                                    });
                                                });

                                            if card_resp
                                                .response
                                                .interact(egui::Sense::click())
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                            {
                                                self.zoom_modal = Some(ZoomAsset {
                                                    label: img.label.clone(),
                                                    kind: img.source_kind.clone(),
                                                    tex_key: tkey,
                                                    light_bg: false,
                                                });
                                            }
                                        }
                                    });
                                }
                            } else {
                                if ui.button("Bóc tách Icon & Logo ngay").clicked() {
                                    self.load_full_assets_async(&path, ctx);
                                }
                            }
                        },
                    );
                });
        });
    }

    fn render_zoom_modal(&mut self, ctx: &egui::Context) {
        let Some(mut z) = self.zoom_modal.take() else {
            return;
        };
        let mut keep_open = true;
        egui::Window::new(format!("Phóng to: {}", z.label))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep_open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    w::pill_badge(ui, &z.kind, PURPLE_BG, PURPLE_FG);
                    if ui
                        .button(if z.light_bg { "Đổi sang nền tối" } else { "Đổi sang nền sáng" })
                        .clicked()
                    {
                        z.light_bg = !z.light_bg;
                    }
                });
                ui.add_space(8.0);
                let bg = if z.light_bg {
                    Color32::from_rgb(235, 240, 248)
                } else {
                    Color32::from_rgb(25, 32, 46)
                };
                egui::Frame::default()
                    .fill(bg)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(16))
                    .show(ui, |ui| {
                        if let Some(tex) = self.detail_asset_textures.get(&z.tex_key) {
                            let sz = tex.size_vec2();
                            let scale = (260.0 / sz.x.max(sz.y).max(1.0)).min(4.0);
                            ui.image((tex.id(), sz * scale));
                        }
                    });
            });
        if keep_open {
            self.zoom_modal = Some(z);
        }
    }

    // ==================== SCREEN: MACRO PHÍM & CHUỘT (ZERO DISK SCAN!) ====================
    fn render_mouse_and_macro_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        w::page_header(
            ui,
            "Phát Hiện Macro Spam Phím (R, Space, Combo...), Phần Mềm Chuột & Input Ảo",
            "Giám sát nhịp bấm bàn phím/chuột trực tiếp qua Windows Raw Input (0% lag game, không dùng Hook tránh báo nhầm AV) + soi phần mềm hãng chuột & USB/HID.",
        );

        ui.horizontal_wrapped(|ui| {
            if w::primary_button(ui, "↻ Kiểm tra lại Chuột & Macro", ACCENT_BLUE, true) {
                self.mouse_report = mouse_monitor::run_live_mouse_audit(&self.snapshot.processes);
                self.toast_msg = format!(
                    "Đã kiểm tra Chuột & Macro ({} ms) — {} cảnh báo spam phím, {} app chuột/macro, {} driver ảo.",
                    self.mouse_report.duration_ms,
                    self.macro_snapshot.alerts.len(),
                    self.mouse_report.running_mouse_apps.len(),
                    self.mouse_report.virtual_input_drivers.len()
                );
            }
            if !self.config.webhook_url.is_empty()
                && w::primary_button(
                    ui,
                    "Gửi kết quả Chuột/Macro lên Discord",
                    Color32::from_rgb(79, 70, 229),
                    true,
                )
            {
                self.webhook
                    .send(WebhookCommand::NotifyMouseAlert(self.mouse_report.clone()));
                if let Some(latest) = self.macro_snapshot.alerts.first() {
                    self.webhook
                        .send(WebhookCommand::NotifyMacroSpam(latest.clone()));
                }
                self.toast_msg = "Đã gửi báo cáo Macro Phím & Chuột về Discord!".to_string();
            }
            ui.label(
                RichText::new(format!(
                    "Phát hiện spam phím: {}  •  Tín hiệu SendInput: {}  •  Chuột vật lý: {}  •  Chuột ảo/Spoof: {}",
                    self.macro_snapshot.alerts.len(),
                    self.macro_snapshot.total_injected_events,
                    self.mouse_report.total_physical_mice,
                    self.mouse_report.total_virtual_or_spoof_mice
                ))
                .size(12.0)
                .color(TEXT_MUTED),
            );
        });

        ui.add_space(10.0);

        let report = self.mouse_report.clone();
        let macro_snap = self.macro_snapshot.clone();

        egui::ScrollArea::vertical()
            .id_salt("mouse_macro_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                // Warning Summary Banner
                if !report.warnings.is_empty() || !macro_snap.alerts.is_empty() {
                    let banner_w = (ui.available_width() - 30.0).max(200.0);
                    let is_crit = self.has_critical_mouse_alert();
                    egui::Frame::default()
                        .fill(if is_crit { DANGER_BG } else { WARN_BG })
                        .stroke(Stroke::new(
                            1.5_f32,
                            if is_crit { DANGER_RED } else { WARN_AMBER },
                        ))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(banner_w);
                            for a in macro_snap.alerts.iter().take(3) {
                                ui.label(
                                    RichText::new(format!(
                                        "⚠ [{}] {} — {}",
                                        a.trigger_kind.label_vi(),
                                        a.key_name,
                                        a.detail
                                    ))
                                    .color(DANGER_FG)
                                    .strong()
                                    .size(12.5),
                                );
                            }
                            for warn in &report.warnings {
                                ui.label(
                                    RichText::new(format!("⚠ {}", warn))
                                        .color(if is_crit { DANGER_FG } else { WARN_FG })
                                        .strong()
                                        .size(12.5),
                                );
                            }
                        });
                    ui.add_space(10.0);
                }

                // 1. LIVE REAL-TIME KEYBOARD & MOUSE MACRO SPAM DETECTOR (Spam R, Space, Click, Combo...)
                w::titled_card(
                    ui,
                    &format!(
                        "1. Phát hiện Macro Spam Phím & Chuột Thời Gian Thực ({} cảnh báo)",
                        macro_snap.alerts.len()
                    ),
                    Some("Bắt trực tiếp spam phím R hoặc bất kỳ phím/chuột/combo nào ngay cả khi đang chơi game toàn màn hình: vượt giới hạn tốc độ con người (≥16–20 phím/s), nhịp đều bất thường kiểu máy (StdDev/MAD < 3–5ms), xung nhấn siêu ngắn (≤14ms) hoặc phím giả lập SendInput/AHK."),
                    |ui| {
                        // Control bar
                        ui.horizontal_wrapped(|ui| {
                            if macro_snap.active && macro_snap.hook_ready {
                                w::pill_badge(ui, "● ĐANG GIÁM SÁT NỀN (RAW INPUT)", SAFE_BG, SAFE_FG);
                            } else if !macro_snap.active {
                                w::pill_badge(ui, "ĐANG TẠM DỪNG", WARN_BG, WARN_FG);
                            } else {
                                w::pill_badge(ui, "CHƯA SẴN SÀNG", DANGER_BG, DANGER_FG);
                            }

                            let toggle_lbl = if self.macro_monitor.is_enabled() {
                                "Tạm dừng nghe phím"
                            } else {
                                "Bật lại giám sát phím"
                            };
                            if ui.small_button(toggle_lbl).clicked() {
                                let next = !self.macro_monitor.is_enabled();
                                self.macro_monitor.set_enabled(next);
                                self.toast_msg = if next {
                                    "Đã bật giám sát Macro spam phím & chuột nền.".to_string()
                                } else {
                                    "Đã tạm dừng giám sát Macro spam phím & chuột.".to_string()
                                };
                            }
                            if ui.small_button("Xóa lịch sử cảnh báo").clicked() {
                                self.macro_monitor.clear();
                                self.toast_msg = "Đã xóa lịch sử đo nhịp spam phím & chuột.".to_string();
                            }
                            ui.label(
                                RichText::new("Tự lọc giữ lì phím (Windows auto-repeat) • Không lưu văn bản/mật khẩu")
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        });

                        ui.add_space(8.0);

                        // Live Active Spam Telemetry Box + Tap-Interval Bar Graph
                        let box_w = (ui.available_width() - 24.0).max(240.0);
                        egui::Frame::default()
                            .fill(Color32::from_rgb(13, 19, 31))
                            .stroke(Stroke::new(
                                1.2_f32,
                                match macro_snap.live_key.as_ref().map(|k| k.severity) {
                                    Some(Severity::Critical) => DANGER_RED,
                                    Some(Severity::High | Severity::Medium) => WARN_AMBER,
                                    _ => BORDER_SUBTLE,
                                },
                            ))
                            .corner_radius(CornerRadius::same(9))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(box_w);
                                if let Some(ref lk) = macro_snap.live_key {
                                    let (bg, fg) = w::severity_badge_colors(lk.severity);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(format!("Phím đang spam gần nhất: {}", lk.key_name))
                                                .strong()
                                                .size(14.0)
                                                .color(TEXT_PRIMARY),
                                        );
                                        w::pill_badge(ui, &lk.status_text, bg, fg);
                                        if lk.is_software_injected {
                                            w::pill_badge(ui, "GIẢ LẬP SendInput (hDevice=0)", DANGER_RED, Color32::WHITE);
                                        }
                                    });
                                    ui.add_space(4.0);
                                    let sd_str = lk
                                        .stddev_ms
                                        .map(|v| format!("±{:.2} ms", v))
                                        .unwrap_or_else(|| "Đang đo...".to_string());
                                    let mad_str = lk
                                        .mad_ms
                                        .map(|v| format!("±{:.2} ms", v))
                                        .unwrap_or_else(|| "-".to_string());
                                    let ent_str = lk
                                        .entropy_bits
                                        .map(|v| format!("{:.2} bit", v))
                                        .unwrap_or_else(|| "-".to_string());
                                    let hold_str = match (lk.avg_hold_ms, lk.hold_stddev_ms) {
                                        (Some(hm), Some(hs)) => format!("{:.1} ms (±{:.1} ms)", hm, hs),
                                        _ => "Đang đo...".to_string(),
                                    };
                                    ui.label(
                                        RichText::new(format!(
                                            "Tốc độ: {:.1} lần/s (Đỉnh: {:.1}/s)  •  Khoảng cách TB: {:.1} ms  •  StdDev: {}  •  MAD: {}  •  Entropy: {}  •  Giữ phím: {}  •  Mẫu: {}",
                                            lk.current_rate_per_sec,
                                            lk.peak_rate_per_sec,
                                            lk.avg_interval_ms,
                                            sd_str,
                                            mad_str,
                                            ent_str,
                                            hold_str,
                                            lk.burst_taps
                                        ))
                                        .size(12.0)
                                        .color(TEXT_SECONDARY),
                                    );
                                    ui.add_space(6.0);
                                    let bar_col = match lk.severity {
                                        Severity::Critical => DANGER_RED,
                                        Severity::High => WARN_AMBER,
                                        Severity::Medium => Color32::from_rgb(250, 204, 21),
                                        _ => SAFE_GREEN,
                                    };
                                    draw_interval_bars(
                                        ui,
                                        &lk.recent_intervals_ms,
                                        bar_col,
                                        (box_w - 4.0).max(200.0),
                                        58.0,
                                    );
                                    ui.label(
                                        RichText::new("Biểu đồ khoảng cách giữa các lần nhấn (ms): Người thật có các cột cao thấp lệch nhau tự nhiên • Macro tạo các cột bằng phẳng như thước kẻ hoặc thấp dưới vạch đỏ 50ms (20 phím/s).")
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new("Chưa ghi nhận chuỗi spam phím/chuột nào — hãy thử bấm liên tục phím R (hoặc bất kỳ phím/chuột nào, kể cả khi đang mở game).")
                                            .size(12.5)
                                            .color(TEXT_SECONDARY),
                                    );
                                    ui.label(
                                        RichText::new("Ngưỡng cảnh báo: Spam ≥ 16–20 phím/s (vượt giới hạn con người), hoặc nhịp lặp đều tăm tắp (StdDev ≤ 3.2–5.2ms / MAD ≤ 1.6ms qua ≥ 10 nhịp), xung nhấn ≤ 14ms, combo lặp đều, hoặc tín hiệu giả lập SendInput.")
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                }
                            });

                        ui.add_space(8.0);

                        // Alert History List
                        if macro_snap.alerts.is_empty() {
                            ui.label(
                                RichText::new("✓ Sạch: Chưa phát hiện hành vi Macro spam phím R hay spam phím/chuột bất thường nào.")
                                    .color(SAFE_FG),
                            );
                        } else {
                            for alert in &macro_snap.alerts {
                                let (bg, fg) = w::severity_badge_colors(alert.severity);
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, alert.trigger_kind.label_vi(), bg, fg);
                                    ui.label(
                                        RichText::new(&alert.key_name)
                                            .strong()
                                            .size(13.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Đỉnh {:.1}/s  •  TB {:.1}ms (±{:.2}ms, MAD ±{:.2}ms)  •  Lặp x{}  •  Lúc {}",
                                            alert.peak_rate_per_sec,
                                            alert.avg_interval_ms,
                                            alert.stddev_ms,
                                            alert.mad_ms,
                                            alert.repeat_hits,
                                            alert.detected_at
                                        ))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                    );
                                    if !self.config.webhook_url.is_empty()
                                        && ui.small_button("Gửi Discord").clicked()
                                    {
                                        self.webhook
                                            .send(WebhookCommand::NotifyMacroSpam(alert.clone()));
                                        self.toast_msg = format!(
                                            "Đã gửi cảnh báo Macro {} về Discord!",
                                            alert.key_name
                                        );
                                    }
                                });
                                ui.label(
                                    RichText::new(&alert.detail)
                                        .size(12.0)
                                        .color(if alert.severity == Severity::Critical {
                                            DANGER_FG
                                        } else {
                                            WARN_FG
                                        }),
                                );
                                if !alert.recent_intervals_ms.is_empty() {
                                    let spark_w = (ui.available_width() - 10.0).clamp(180.0, 420.0);
                                    draw_interval_bars(
                                        ui,
                                        &alert.recent_intervals_ms,
                                        if alert.severity == Severity::Critical {
                                            DANGER_RED
                                        } else {
                                            WARN_AMBER
                                        },
                                        spark_w,
                                        34.0,
                                    );
                                }
                                ui.separator();
                            }
                        }
                    },
                );

                ui.add_space(10.0);

                // 2. Running Mouse Brand Suites & Macro / AutoClick Tools
                w::titled_card(
                    ui,
                    &format!(
                        "2. Phần mềm Chuột Hãng & Công cụ Macro / AutoClick đang chạy ({})",
                        report.running_mouse_apps.len()
                    ),
                    Some("Bắt cả phần mềm chính hãng (Logitech G HUB Lua, Razer Synapse, Bloody 7, Glorious, VXE/ATK, Attack Shark...) lẫn AutoHotkey, X-Mouse, reWASD, AutoClicker — kể cả khi bị đổi tên file!"),
                    |ui| {
                        if report.running_mouse_apps.is_empty() {
                            ui.label(
                                RichText::new("✓ Sạch: Không có phần mềm chuột hãng hay công cụ Macro / Auto-Click nào đang chạy.")
                                    .color(SAFE_FG),
                            );
                        } else {
                            for app in &report.running_mouse_apps {
                                let icon_tex = self.ensure_main_icon_texture(ctx, &app.path);
                                ui.horizontal(|ui| {
                                    draw_icon_slot(ui, icon_tex.as_ref(), 26.0);
                                    ui.vertical(|ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            let (bg, fg) = w::severity_badge_colors(app.severity);
                                            w::pill_badge(ui, &app.category, bg, fg);
                                            ui.label(RichText::new(&app.brand_or_tool).strong().size(13.5).color(TEXT_PRIMARY));
                                            ui.label(
                                                RichText::new(format!("({} • PID {})", app.process_name, app.pid))
                                                    .size(11.5)
                                                    .color(TEXT_MUTED),
                                            );
                                            if !app.path.is_empty() && ui.small_button("Mở thư mục").clicked() {
                                                win_api::open_folder_and_select(&app.path);
                                            }
                                            if !app.path.is_empty() && ui.small_button("Soi Icon/Logo").clicked() {
                                                self.selected_asset_path = Some(app.path.clone());
                                                self.load_full_assets_async(&app.path, ctx);
                                                self.page = NavPage::IconsAndLogos;
                                            }
                                            if ui.small_button("Đóng app này").clicked() {
                                                match win_api::terminate_process_by_pid(app.pid) {
                                                    Ok(()) => {
                                                        self.toast_msg = format!("Đã đóng {}.", app.process_name);
                                                        self.manual_scan_trigger.store(true, Ordering::Relaxed);
                                                    }
                                                    Err(e) => self.toast_msg = e,
                                                }
                                            }
                                        });
                                        ui.label(
                                            RichText::new(&app.risk_note)
                                                .size(12.0)
                                                .color(if app.severity >= Severity::High { DANGER_FG } else { WARN_FG }),
                                        );
                                    });
                                });
                                ui.separator();
                            }
                        }
                    },
                );

                ui.add_space(10.0);

                // 3. Kernel Virtual Input / Macro Drivers (Interception / ViGEmBus / HidHide / reWASD / DD / G HUB Virtual)
                w::titled_card(
                    ui,
                    &format!("3. Driver Chuột Ảo & Kernel Input đang nạp ({})", report.virtual_input_drivers.len()),
                    Some("Phát hiện Interception (mouse.sys/keyboard.sys), DD Virtual, reWASD, ViGEmBus, HidHide, RawAccel và driver chuột ảo của hãng."),
                    |ui| {
                        if report.virtual_input_drivers.is_empty() {
                            ui.label(
                                RichText::new("✓ Sạch: Không phát hiện Driver chuột ảo hay Interception kernel input nào.")
                                    .color(SAFE_FG),
                            );
                        } else {
                            for d in &report.virtual_input_drivers {
                                let (bg, fg) = w::severity_badge_colors(d.severity);
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, w::severity_friendly_vi(d.severity), bg, fg);
                                    ui.label(RichText::new(&d.label).strong().color(TEXT_PRIMARY));
                                    ui.label(RichText::new(format!("({})", d.name)).size(11.5).color(TEXT_MUTED));
                                });
                                ui.label(RichText::new(&d.detail).size(12.0).color(TEXT_SECONDARY));
                                ui.separator();
                            }
                        }
                    },
                );

                ui.add_space(10.0);

                // 4. Live Connected USB/HID Mice & Hardware Spoof (Arduino / Teensy / Pico / Bloody)
                w::titled_card(
                    ui,
                    &format!("4. Thiết bị Chuột USB / HID đang cắm vào máy ({})", report.connected_mice.len()),
                    Some("Đọc trực tiếp từ Windows Raw Input — nhận diện hãng chuột thật, chuột Bloody có chip nhớ ghìm tâm, chuột ảo và mạch Arduino/Teensy/Pico giả lập chuột."),
                    |ui| {
                        if report.connected_mice.is_empty() {
                            ui.label(RichText::new("Không đọc được thiết bị chuột HID.").color(TEXT_MUTED));
                        } else {
                            for m in &report.connected_mice {
                                let (bg, fg) = w::severity_badge_colors(m.severity);
                                ui.horizontal_wrapped(|ui| {
                                    let tag = if m.is_hardware_spoof_risk {
                                        "PHẦN CỨNG CHEAT/SPOOF!"
                                    } else if m.is_virtual {
                                        "CHUỘT ẢO"
                                    } else if m.is_onboard_macro_brand {
                                        "CHIP NHỚ MACRO"
                                    } else {
                                        "Chuột chuẩn"
                                    };
                                    w::pill_badge(ui, tag, bg, fg);
                                    ui.label(RichText::new(&m.vendor_name).strong().color(TEXT_PRIMARY));
                                    if !m.vid.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "VID:{} PID:{}  •  {} nút",
                                                m.vid, m.pid_hex, m.button_count
                                            ))
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                        );
                                    }
                                });
                                ui.label(
                                    RichText::new(&m.note)
                                        .size(12.0)
                                        .color(if m.severity >= Severity::High { DANGER_FG } else { TEXT_SECONDARY }),
                                );
                                ui.separator();
                            }
                        }
                    },
                );

                ui.add_space(10.0);

                // 5. Interactive Live Onboard Macro / CPS Consistency & No-Recoil Pull Test Pad!
                w::titled_card(
                    ui,
                    "5. Kiểm tra trực tiếp Macro lưu trong chip chuột (Test CPS & Chống Ghìm Tâm)",
                    Some("Bắt được cả Macro lưu cứng trong bộ nhớ chuột (Bloody Core 3/4, Logitech Onboard...) khi người chơi đã tắt phần mềm hãng! Yêu cầu người chơi bấm liên tục hoặc bấm giữ chuột trái vào ô bên dưới."),
                    |ui| {
                        let pad_w = (ui.available_width() - 4.0).max(260.0);
                        let (rect, resp) = ui.allocate_exact_size(
                            Vec2::new(pad_w, 118.0),
                            egui::Sense::click_and_drag(),
                        );

                        if resp.clicked() || (resp.hovered() && ui.input(|i| i.pointer.primary_pressed())) {
                            self.mouse_test.record_click();
                        }

                        // Detect straight-down automatic recoil pull while holding left mouse button!
                        if resp.hovered() && ui.input(|i| i.pointer.primary_down()) {
                            if let Some(pos) = ui.input(|i| i.pointer.interact_pos()) {
                                match self.mouse_test.hold_start_pos {
                                    None => {
                                        self.mouse_test.hold_start_pos = Some(pos);
                                        self.mouse_test.hold_downward_px = 0.0;
                                        self.mouse_test.hold_horiz_px = 0.0;
                                    }
                                    Some(start) => {
                                        let dy = pos.y - start.y;
                                        let dx = (pos.x - start.x).abs();
                                        if dy > self.mouse_test.hold_downward_px {
                                            self.mouse_test.hold_downward_px = dy;
                                            self.mouse_test.hold_horiz_px = dx;
                                        }
                                        if dy >= 22.0 && dx <= (dy * 0.25).max(3.0) {
                                            self.mouse_test.recoil_pull_detected = true;
                                        }
                                    }
                                }
                            }
                        } else {
                            self.mouse_test.hold_start_pos = None;
                        }

                        let pad_border = if self.mouse_test.macro_cadence_detected
                            || self.mouse_test.recoil_pull_detected
                        {
                            DANGER_RED
                        } else if resp.hovered() {
                            ACCENT_BLUE
                        } else {
                            BORDER_SUBTLE
                        };

                        ui.painter().rect(
                            rect,
                            CornerRadius::same(10),
                            Color32::from_rgb(13, 19, 31),
                            Stroke::new(1.5_f32, pad_border),
                            egui::StrokeKind::Inside,
                        );

                        let cps = self.mouse_test.current_cps();
                        let verdict_txt = if self.mouse_test.recoil_pull_detected {
                            "CẢNH BÁO: PHÁT HIỆN CHUỘT TỰ KÉO XUỐNG THẲNG TẮP KHI GIỮ NÚT (NO-RECOIL MACRO)!"
                        } else if self.mouse_test.macro_cadence_detected {
                            "CẢNH BÁO: NHỊP CLICK ĐỀU TĂM TẮP HOẶC CPS QUÁ CAO (NGHI VẤN AUTO-CLICK / MACRO)!"
                        } else if self.mouse_test.total_clicks >= 8 {
                            "✓ Nhịp click tự nhiên — chưa thấy dấu hiệu Auto-Click hay Ghìm tâm tự động."
                        } else {
                            "BẤM LIÊN TỤC (hoặc BẤM GIỮ CHUỘT TRÁI ĐỨNG YÊN) VÀO KHUNG NÀY ĐỂ KIỂM TRA MACRO"
                        };
                        let verdict_col = if self.mouse_test.macro_cadence_detected
                            || self.mouse_test.recoil_pull_detected
                        {
                            DANGER_FG
                        } else if self.mouse_test.total_clicks >= 8 {
                            SAFE_FG
                        } else {
                            TEXT_SECONDARY
                        };

                        ui.painter().text(
                            egui::pos2(rect.center().x, rect.top() + 34.0),
                            egui::Align2::CENTER_CENTER,
                            verdict_txt,
                            egui::FontId::proportional(13.0),
                            verdict_col,
                        );

                        let sd_txt = match self.mouse_test.last_stddev_ms {
                            Some(sd) => format!("±{:.1} ms", sd),
                            None => "Cần ≥ 8 click".to_string(),
                        };
                        let stats_line = format!(
                            "CPS hiện tại: {:.0}   •   CPS cao nhất: {:.0}   •   Tổng click: {}   •   Độ lệch nhịp: {}   •   Kéo xuống khi giữ: {:.0} px",
                            cps,
                            self.mouse_test.peak_cps,
                            self.mouse_test.total_clicks,
                            sd_txt,
                            self.mouse_test.hold_downward_px
                        );
                        ui.painter().text(
                            egui::pos2(rect.center().x, rect.top() + 74.0),
                            egui::Align2::CENTER_CENTER,
                            stats_line,
                            egui::FontId::proportional(12.5),
                            TEXT_PRIMARY,
                        );

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Đặt lại bài test").clicked() {
                                self.mouse_test.reset();
                            }
                            ui.label(
                                RichText::new("Mẹo: Người thật click có độ lệch tự nhiên (> 10 ms). Auto-Click / Macro phần cứng thường lặp đều tăm tắp (< 4.5 ms) hoặc kéo chuột thẳng xuống khi giữ.")
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        });
                    },
                );
            });
    }

    // ==================== SCREEN 4: CỬA SỔ ẨN & OVERLAY ====================
    fn render_windows_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(
            ui,
            "Cửa Sổ Ẩn & Lớp Phủ Đè Màn Hình",
            "Phát hiện menu hack bị giấu khỏi màn hình, cửa sổ chống quay OBS/Discord hoặc lớp phủ ESP trong suốt.",
        );

        ui.horizontal_wrapped(|ui| {
            if w::primary_button(
                ui,
                &format!("Kéo tất cả cửa sổ ẩn ra màn hình ({})", self.snapshot.hidden_user_windows),
                ACCENT_BLUE,
                true,
            ) {
                let n = self.unhide_all_user_windows();
                self.toast_msg = if n > 0 {
                    format!("Đã hiện {} cửa sổ ẩn lên màn hình!", n)
                } else {
                    "Không tìm thấy cửa sổ ẩn nào cần kéo ra.".to_string()
                };
            }
            if !self.unhidden_windows.is_empty()
                && ui
                    .add(
                        egui::Button::new(format!("Thu gọn lại ({})", self.unhidden_windows.len()))
                            .min_size(Vec2::new(0.0, 34.0)),
                    )
                    .clicked()
            {
                let n = self.restore_unhidden_windows();
                self.toast_msg = format!("Đã thu gọn lại {} cửa sổ.", n);
            }
            ui.checkbox(&mut self.hide_windows_system, "Ẩn cửa sổ Windows");
            ui.checkbox(&mut self.hide_ime_windows, "Ẩn bộ gõ IME");
            let mut auto_uh = self.config.auto_unhide;
            if ui.checkbox(&mut auto_uh, "Tự hiện cửa sổ ẩn khi mở app").changed() {
                self.config.auto_unhide = auto_uh;
                self.save_and_apply_config();
            }
        });

        ui.add_space(10.0);

        let filtered: Vec<WindowInfo> = self
            .snapshot
            .windows
            .iter()
            .filter(|w| {
                if self.hide_windows_system && w.is_system_process {
                    return false;
                }
                if self.hide_ime_windows && w.is_system_helper {
                    return false;
                }
                !w.is_visible
                    || w.is_cloaked
                    || w.is_offscreen
                    || w.is_zero_alpha
                    || w.is_stream_proof
                    || w.is_suspicious_overlay
                    || !w.flags.is_empty()
            })
            .cloned()
            .collect();

        if filtered.is_empty() {
            w::card_frame(ui, |ui| {
                ui.label(
                    RichText::new("✓ Sạch! Không thấy cửa sổ ẩn, cửa sổ chống quay màn hình hay lớp phủ ESP nào.")
                        .color(SAFE_FG)
                        .size(13.0),
                );
            });
            return;
        }

        egui::ScrollArea::vertical()
            .id_salt("windows_page_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                for win in &filtered {
                    let danger = win.is_stream_proof || win.is_suspicious_overlay;
                    let inner_w = (ui.available_width() - 28.0).max(160.0);
                    egui::Frame::default()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, if danger { DANGER_RED } else { BORDER_SUBTLE }))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(if win.title.is_empty() { "Cửa sổ không tên" } else { &win.title })
                                        .strong()
                                        .size(14.0)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.label(RichText::new(format!("của {}", win.process_name)).color(TEXT_MUTED).size(12.0));
                                if win.is_stream_proof {
                                    w::pill_badge(ui, "CHỐNG QUAY MÀN HÌNH", DANGER_RED, Color32::WHITE);
                                }
                                if win.is_suspicious_overlay {
                                    w::pill_badge(ui, "LỚP PHỦ ESP / OVERLAY", Color32::from_rgb(194, 65, 12), Color32::WHITE);
                                }
                                if !win.is_visible {
                                    w::pill_badge(ui, "ĐANG BỊ ẨN", Color32::from_rgb(51, 65, 85), TEXT_PRIMARY);
                                }
                                if win.is_offscreen {
                                    w::pill_badge(ui, "ĐẨY RA NGOÀI MÀN HÌNH", WARN_BG, WARN_FG);
                                }
                                if win.is_zero_alpha {
                                    w::pill_badge(ui, "TÀNG HÌNH (ĐỘ MỜ 0%)", WARN_BG, WARN_FG);
                                }
                            });
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("Kích thước: {} × {} px", win.width, win.height)).size(11.5).color(TEXT_MUTED));
                                ui.add_space(8.0);
                                if ui.button("Kéo ra màn hình").clicked() {
                                    let st = SavedWindowState {
                                        hwnd: win.hwnd,
                                        was_visible: win.is_visible,
                                        was_minimized: win.is_minimized,
                                        prev_rect: win.rect,
                                        was_zero_alpha: win.is_zero_alpha,
                                        prev_alpha: win.alpha,
                                    };
                                    if win_api::unhide_window(win.hwnd, &st) {
                                        self.unhidden_windows.push(st);
                                        self.toast_msg = format!("Đã kéo cửa sổ của '{}' ra màn hình!", win.process_name);
                                    }
                                }
                                if ui.button("Xem ứng dụng").clicked() {
                                    self.selected_pid = Some(win.pid);
                                    self.page = NavPage::Apps;
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            });
    }

    // ==================== SCREEN 5: SOI SÂU RAM & DRIVER ====================
    fn render_deep_system_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        w::page_header(
            ui,
            "Soi Sâu Hệ Thống Trực Tiếp (RAM & Driver)",
            "Bắt sống phần mềm mở kết nối đọc/ghi RAM vào Game, kiểm tra Driver nhân BYOVD và ứng dụng sửa RAM đang chạy.",
        );

        ui.horizontal_wrapped(|ui| {
            if w::primary_button(
                ui,
                if self.is_deep_scanning {
                    "Đang quét sâu..."
                } else {
                    "↻ Quét Sâu Hệ Thống Ngay"
                },
                ACCENT_BLUE,
                !self.is_deep_scanning,
            ) {
                self.trigger_deep_scan(ctx);
            }
            if let Some(ref d) = self.deep_result {
                ui.label(
                    RichText::new(format!(
                        "Quét lúc {} ({} ms) • Đã kiểm tra {} Kernel Driver",
                        d.scanned_at, d.duration_ms, d.total_drivers_checked
                    ))
                    .color(TEXT_MUTED),
                );
            }
        });

        ui.add_space(10.0);

        let Some(deep) = self.deep_result.clone() else {
            w::card_frame(ui, |ui| {
                ui.label("Đang kiểm tra kết nối RAM giữa các ứng dụng và danh sách Kernel Driver...");
            });
            return;
        };

        egui::ScrollArea::vertical()
            .id_salt("deep_sys_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                w::titled_card(
                    ui,
                    "1. Tình trạng bảo vệ Windows",
                    Some("Kiểm tra máy có bật Test-Signing hoặc Kernel Debug để nạp driver hack không."),
                    |ui| {
                        if deep.system_integrity.notes.is_empty() {
                            ui.label(RichText::new("✓ An toàn: Test-Signing TẮT, Kernel Debug TẮT.").color(SAFE_FG));
                        } else {
                            for note in &deep.system_integrity.notes {
                                ui.label(RichText::new(format!("⚠ {}", note)).color(DANGER_FG).strong());
                            }
                        }
                    },
                );
                ui.add_space(10.0);

                w::titled_card(
                    ui,
                    &format!("2. Ứng dụng đang mở kết nối đọc/ghi RAM tiến trình khác ({})", deep.handle_threats.len()),
                    Some("Phát hiện trực tiếp External Cheat / Cheat Engine đang mở Handle đọc hoặc ghi vào bộ nhớ Game."),
                    |ui| {
                        if deep.handle_threats.is_empty() {
                            ui.label(RichText::new("✓ Sạch: Không có ứng dụng lạ nào đang kết nối vào RAM Game.").color(SAFE_FG));
                        } else {
                            for h in &deep.handle_threats {
                                ui.horizontal_wrapped(|ui| {
                                    let (bg, fg) = w::severity_badge_colors(h.severity);
                                    w::pill_badge(ui, w::severity_friendly_vi(h.severity), bg, fg);
                                    ui.label(RichText::new(&h.detail).color(TEXT_PRIMARY));
                                });
                                ui.horizontal(|ui| {
                                    if !h.source_path.is_empty() && ui.small_button("Mở thư mục").clicked() {
                                        win_api::open_folder_and_select(&h.source_path);
                                    }
                                    if ui.small_button("Đóng app này").clicked() {
                                        match win_api::terminate_process_by_pid(h.source_pid) {
                                            Ok(()) => {
                                                self.toast_msg = format!("Đã đóng {}.", h.source_name);
                                                self.manual_scan_trigger.store(true, Ordering::Relaxed);
                                            }
                                            Err(e) => self.toast_msg = e,
                                        }
                                    }
                                });
                                ui.separator();
                            }
                        }
                    },
                );
                ui.add_space(10.0);

                w::titled_card(
                    ui,
                    &format!("3. Driver nhân nghi vấn / BYOVD ({} / {} driver)", deep.suspicious_drivers.len(), deep.total_drivers_checked),
                    Some("Kiểm tra driver chưa ký số, nạp từ đường dẫn lạ hoặc driver có lỗ hổng thường bị hack kernel lợi dụng."),
                    |ui| {
                        if deep.suspicious_drivers.is_empty() {
                            ui.label(RichText::new("✓ Sạch: Toàn bộ Kernel Driver đang chạy đều hợp lệ.").color(SAFE_FG));
                        } else {
                            for d in &deep.suspicious_drivers {
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, "DRIVER NGUY HIỂM", DANGER_RED, Color32::WHITE);
                                    ui.label(RichText::new(&d.name).strong().color(TEXT_PRIMARY));
                                    ui.label(RichText::new(&d.path).size(11.5).color(TEXT_MUTED));
                                });
                                for r in &d.suspicious_reasons {
                                    ui.label(RichText::new(format!("  • {}", r)).color(DANGER_FG).size(12.0));
                                }
                                ui.separator();
                            }
                        }
                    },
                );
                ui.add_space(10.0);

                w::titled_card(
                    ui,
                    &format!("4. Ứng dụng đang chạy có khả năng sửa RAM / DLL lạ ({})", deep.process_findings.len()),
                    Some("Phát hiện app chưa ký số chứa hàm sửa bộ nhớ tiến trình khác hoặc DLL lạ nạp vào Game."),
                    |ui| {
                        if deep.process_findings.is_empty() {
                            ui.label(RichText::new("✓ Sạch: Không thấy ứng dụng sửa RAM bất thường hay DLL tiêm lạ.").color(SAFE_FG));
                        } else {
                            for pf in &deep.process_findings {
                                ui.horizontal_wrapped(|ui| {
                                    let (bg, fg) = w::severity_badge_colors(pf.severity);
                                    w::pill_badge(ui, &pf.category, bg, fg);
                                    ui.label(RichText::new(&pf.name).strong().color(TEXT_PRIMARY));
                                    if !pf.path.is_empty() && ui.small_button("Mở thư mục").clicked() {
                                        win_api::open_folder_and_select(&pf.path);
                                    }
                                });
                                ui.label(RichText::new(&pf.detail).color(TEXT_SECONDARY).size(12.0));
                                ui.separator();
                            }
                        }
                    },
                );
            });
    }

    // ==================== SCREEN: ANTI-CHEAT, RISK SCORE & HWID ====================
    fn render_anticheat_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(
            ui,
            "Lõi Anti-Cheat, Risk Score & Tự Bảo Vệ Chống Vượt Mặt",
            "Chấm điểm rủi ro 0–100 chuẩn 4 ngưỡng, kiểm tra toàn vẹn mã .text, Anti-Debug (Dr0–Dr3), Dual Watchdog chống treo luồng và định danh phần cứng HWID.",
        );

        let ac = self.ac_snapshot.clone();
        let (tier_bg, tier_fg, tier_bar) = match ac.risk_tier {
            RiskTier::Clean => (SAFE_BG, SAFE_FG, SAFE_GREEN),
            RiskTier::SilentLog => (WARN_BG, WARN_FG, WARN_AMBER),
            RiskTier::Challenge => (
                Color32::from_rgb(74, 33, 12),
                Color32::from_rgb(253, 186, 116),
                Color32::from_rgb(249, 115, 22),
            ),
            RiskTier::Disconnect => (DANGER_BG, DANGER_FG, DANGER_RED),
        };

        egui::ScrollArea::vertical()
            .id_salt("anticheat_page_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                // 1. Risk Score 0-100 Engine Card
                w::titled_card(
                    ui,
                    &format!("1. Thang Điểm Rủi Ro Tổng Hợp (Risk Score: {}/100)", ac.risk_score),
                    Some("0–29: An toàn  •  30–60: Cảnh báo ngầm (tránh báo nhầm)  •  61–89: Nghi vấn cao cần kiểm tra kỹ  •  ≥ 90: Rủi ro nghiêm trọng / Bằng chứng gian lận."),
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("{}/100", ac.risk_score))
                                    .strong()
                                    .size(28.0)
                                    .color(tier_bar),
                            );
                            w::pill_badge(ui, ac.risk_tier.label_vi(), tier_bg, tier_fg);
                            ui.label(
                                RichText::new(format!(
                                    "Tài nguyên PC Check: CPU {:.2}%  •  RAM {:.1} MB",
                                    ac.cpu_percent, ac.ram_mb
                                ))
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                            );
                        });
                        ui.add_space(6.0);
                        draw_risk_gauge_bar(ui, ac.risk_score, tier_bar, (ui.available_width() - 8.0).max(200.0), 10.0);
                        ui.add_space(8.0);

                        if ac.risk_breakdown.is_empty() {
                            ui.label(
                                RichText::new("✓ Sạch 0/100: Chưa ghi nhận dấu hiệu can thiệp bộ nhớ, macro hay vượt mặt Anti-Cheat.")
                                    .color(SAFE_FG),
                            );
                        } else {
                            for (label, pts) in &ac.risk_breakdown {
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(
                                        ui,
                                        &format!("+{} điểm", pts),
                                        if *pts >= 50 { DANGER_BG } else { WARN_BG },
                                        if *pts >= 50 { DANGER_FG } else { WARN_FG },
                                    );
                                    ui.label(RichText::new(label).size(12.5).color(TEXT_PRIMARY));
                                });
                            }
                        }
                    },
                );

                ui.add_space(10.0);

                // 2. HWID Fingerprinting & Self-Protection Anti-Bypass
                w::titled_card(
                    ui,
                    "2. Định Danh Phần Cứng (HWID) & Tự Bảo Vệ Anti-Bypass",
                    Some("Chống lách luật bằng tài khoản mới (SMBIOS Mainboard UUID + Disk Serial → SHA-256) và bảo vệ chính PC Check Pro khỏi bị sửa mã, gắn Debugger hay Suspend luồng."),
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("HWID SHA-256:").strong().color(TEXT_SECONDARY));
                            ui.label(
                                RichText::new(&ac.hwid.composite_hwid)
                                    .monospace()
                                    .size(12.0)
                                    .color(INFO_FG),
                            );
                            if ui.small_button("Sao chép HWID").clicked() {
                                let _ = win_api::clipboard_set_text(&ac.hwid.composite_hwid);
                                self.toast_msg = "Đã sao chép HWID SHA-256 vào Clipboard!".to_string();
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "Thành phần băm: Mainboard `{}`  •  Disk `{}`  •  Machine `{}`",
                                ac.hwid.mainboard_hash, ac.hwid.disk_hash, ac.hwid.machine_hash
                            ))
                            .size(11.5)
                            .color(TEXT_MUTED),
                        );
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);

                        let checks: [(&str, bool, String); 5] = [
                            (
                                "Toàn vẹn vùng mã .text (CRC32 + SHA-256)",
                                ac.integrity.text_intact,
                                format!(
                                    "{} KB • CRC32 {:08x} • SHA256 {}...",
                                    ac.integrity.text_size / 1024,
                                    ac.integrity.text_crc32,
                                    ac.integrity.text_sha256_short
                                ),
                            ),
                            (
                                "Kiểm tra Inline Hook (LoadLibraryA/W, LdrLoadDll)",
                                ac.integrity.loader_apis_clean,
                                if ac.integrity.loader_apis_clean {
                                    "Prologue sạch, không bị chèn JMP hook".to_string()
                                } else {
                                    "CẢNH BÁO: Phát hiện mã nhảy JMP hook!".to_string()
                                },
                            ),
                            (
                                "Anti-Debugging (IsDebuggerPresent & Dr0–Dr3)",
                                !ac.integrity.debugger_detected && !ac.integrity.hw_breakpoint_detected,
                                if !ac.integrity.debugger_detected && !ac.integrity.hw_breakpoint_detected {
                                    "Không có Debugger hay Hardware Breakpoint".to_string()
                                } else {
                                    "CẢNH BÁO: Phát hiện Debugger hoặc Dr0–Dr3 hoạt động!".to_string()
                                },
                            ),
                            (
                                "Dual Watchdog Thread (Chống Suspend / Freeze)",
                                ac.integrity.watchdog_healthy,
                                if ac.integrity.watchdog_healthy {
                                    "Watchdog A ↔ Watchdog B & Monitor hoạt động bình thường".to_string()
                                } else {
                                    "CẢNH BÁO: Có luồng bị đóng băng bằng tool ngoài!".to_string()
                                },
                            ),
                            (
                                "Giám sát nạp DLL trực tiếp (LdrRegisterDllNotification)",
                                ac.integrity.unsigned_injected_dlls.is_empty(),
                                if ac.integrity.unsigned_injected_dlls.is_empty() {
                                    "Không phát hiện DLL không chữ ký nạp vào PC Check Pro".to_string()
                                } else {
                                    format!("DLL lạ: {}", ac.integrity.unsigned_injected_dlls.join(", "))
                                },
                            ),
                        ];

                        for (name, ok, detail) in checks {
                            ui.horizontal_wrapped(|ui| {
                                if ok {
                                    w::pill_badge(ui, "AN TOÀN", SAFE_BG, SAFE_FG);
                                } else {
                                    w::pill_badge(ui, "CẢNH BÁO", DANGER_RED, Color32::WHITE);
                                }
                                ui.label(RichText::new(name).strong().size(12.5).color(TEXT_PRIMARY));
                                ui.label(RichText::new(format!("— {}", detail)).size(12.0).color(TEXT_SECONDARY));
                            });
                        }
                    },
                );

                ui.add_space(10.0);

                // 3. Recent Anti-Cheat Violations Log
                w::titled_card(
                    ui,
                    &format!("3. Nhật Ký Vi Phạm Anti-Cheat Gần Nhất ({})", ac.recent_violations.len()),
                    Some("Tự động ghi nhận khi phát hiện app rủi ro cao, macro spam, sửa mã .text, Debugger hay treo Watchdog (gửi kèm về Discord nếu đã cài Webhook)."),
                    |ui| {
                        if ac.recent_violations.is_empty() {
                            ui.label(RichText::new("✓ Chưa có sự kiện vi phạm nào.").color(SAFE_FG));
                        } else {
                            for v in ac.recent_violations.iter().take(15) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&v.timestamp).monospace().size(11.5).color(TEXT_MUTED));
                                    w::pill_badge(
                                        ui,
                                        &format!("{} (+{})", v.category, v.score_delta),
                                        if v.score_delta >= 50 { DANGER_BG } else { WARN_BG },
                                        if v.score_delta >= 50 { DANGER_FG } else { WARN_FG },
                                    );
                                    ui.label(RichText::new(&v.detail).size(12.0).color(TEXT_PRIMARY));
                                });
                            }
                        }
                    },
                );
            });
    }

    // ==================== SCREEN 6: DISCORD WEBHOOK ====================
    fn render_webhook_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(
            ui,
            "Kết Nối Discord Webhook",
            "Nhận thông báo tức thì về phòng Discord khi máy mở thêm app mới, đổi tên giả dạng, phát hiện hack hoặc tắt PC Check.",
        );

        let st = self.webhook.get_status();
        let logs = self.webhook.get_logs();

        egui::ScrollArea::vertical()
            .id_salt("webhook_page_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                let (bg, border, title, fg) = match st.state {
                    WebhookHealthState::Online => (SAFE_BG, SAFE_GREEN, "● Webhook đang hoạt động bình thường", SAFE_FG),
                    WebhookHealthState::Checking => (WARN_BG, WARN_AMBER, "● Đang kiểm tra kết nối tới Discord...", WARN_FG),
                    WebhookHealthState::Error | WebhookHealthState::InvalidUrl => (
                        DANGER_BG,
                        DANGER_RED,
                        "● Webhook đang bị lỗi hoặc đã bị xóa!",
                        DANGER_FG,
                    ),
                    WebhookHealthState::Unconfigured => (BG_CARD, BORDER_SUBTLE, "○ Chưa kết nối Discord Webhook", TEXT_SECONDARY),
                };

                let wh_card_w = (ui.available_width() - 30.0).max(200.0);
                egui::Frame::default()
                    .fill(bg)
                    .stroke(Stroke::new(1.5_f32, border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(wh_card_w);
                        ui.label(RichText::new(title).strong().size(15.5).color(fg));
                        ui.add_space(3.0);
                        ui.label(RichText::new(&st.message).size(13.0).color(TEXT_PRIMARY));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Tự kiểm tra liên tục mỗi {}s  •  Lần gần nhất: {}  •  Đã gửi: {} tin  •  Lỗi: {}",
                                self.config.webhook_check_interval_secs,
                                st.last_checked,
                                st.total_sent,
                                st.total_failed
                            ))
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                        );
                    });

                ui.add_space(12.0);

                w::titled_card(
                    ui,
                    "Bước 1 — Dán link Discord Webhook",
                    Some("Vào Discord → Cài đặt kênh → Tích hợp (Integrations) → Webhooks → Sao chép URL rồi dán vào đây."),
                    |ui| {
                        ui.horizontal(|ui| {
                            let input_w = (ui.available_width() - 210.0).max(200.0);
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.config.webhook_url)
                                    .password(self.webhook_url_mask)
                                    .hint_text("https://discord.com/api/webhooks/...")
                                    .desired_width(input_w),
                            );
                            if resp.changed() {
                                self.webhook_dirty = true;
                                self.webhook
                                    .send(WebhookCommand::UpdateConfig(self.config.clone()));
                            }
                            if ui.button(if self.webhook_url_mask { "Hiện" } else { "Ẩn" }).clicked() {
                                self.webhook_url_mask = !self.webhook_url_mask;
                            }
                            if ui.button("Dán").clicked() {
                                if let Some(txt) = win_api::clipboard_get_text() {
                                    self.config.webhook_url = txt.trim().to_string();
                                    self.save_and_apply_config();
                                    self.webhook.send(WebhookCommand::CheckNow);
                                }
                            }
                            if !self.config.webhook_url.is_empty() && ui.button("Xóa").clicked() {
                                self.config.webhook_url.clear();
                                self.save_and_apply_config();
                            }
                        });

                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            if w::primary_button(ui, "Lưu & Kiểm tra ngay", SAFE_GREEN, true) {
                                self.save_and_apply_config();
                                self.webhook.send(WebhookCommand::CheckNow);
                            }
                            if w::primary_button(ui, "Gửi tin nhắn thử về Discord", ACCENT_BLUE, true) {
                                if self.webhook_dirty {
                                    self.save_and_apply_config();
                                }
                                self.webhook.send(WebhookCommand::SendTest);
                                self.toast_msg = "Đang gửi tin nhắn thử tới Discord...".to_string();
                            }
                        });
                    },
                );

                ui.add_space(10.0);

                w::titled_card(
                    ui,
                    "Bước 2 — Tên nhận diện & Tần suất kiểm tra",
                    Some("Giúp trọng tài biết máy nào gửi thông báo khi nhiều người chơi dùng chung kênh Discord."),
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Tên người chơi / Phòng:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.player_tag)
                                        .hint_text("VD: NguyenVanA - Phòng 1 (tùy chọn)")
                                        .desired_width(280.0),
                                )
                                .changed()
                            {
                                self.webhook_dirty = true;
                            }
                            if self.webhook_dirty && ui.button("Lưu").clicked() {
                                self.save_and_apply_config();
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Kiểm tra Webhook còn sống mỗi:");
                            let mut secs = self.config.webhook_check_interval_secs;
                            if ui.add(egui::Slider::new(&mut secs, 5..=120).suffix(" giây")).changed() {
                                self.config.webhook_check_interval_secs = secs;
                                self.save_and_apply_config();
                            }
                            ui.add_space(16.0);
                            ui.label("Phát hiện app mới mỗi:");
                            let mut scan_s = self.config.scan_interval_secs;
                            if ui.add(egui::Slider::new(&mut scan_s, 2..=15).suffix(" giây")).changed() {
                                self.config.scan_interval_secs = scan_s;
                                self.save_and_apply_config();
                            }
                        });
                    },
                );

                ui.add_space(10.0);

                w::titled_card(
                    ui,
                    "Bước 3 — Chọn thông báo muốn gửi về Discord",
                    Some("Gạt công tắc để bật hoặc tắt từng loại cảnh báo."),
                    |ui| {
                        let mut changed = false;
                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.webhook_enabled,
                            "Bật gửi thông báo tự động về Discord",
                            Some("Công tắc tổng: tắt đi nếu tạm thời không muốn gửi tin nhắn."),
                        );
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(6.0);

                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.notify_all_new_apps,
                            "Báo ngay khi mở thêm ứng dụng mới",
                            Some("Gửi tên app, tên gốc PE (nếu đổi tên), nhà phát hành và dấu hiệu sửa RAM ngay khi bật thêm app."),
                        );
                        ui.add_space(5.0);
                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.notify_suspicious_new_apps_only,
                            "Chỉ báo app mới khi chưa ký số / bị đổi tên / có dấu hiệu nghi vấn",
                            Some("Giúp kênh Discord gọn gàng hơn, tránh báo các app quen thuộc đã ký số."),
                        );
                        ui.add_space(5.0);
                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.notify_app_closed,
                            "Báo khi đóng ứng dụng đang chạy",
                            Some("Phát hiện trường hợp người chơi tắt nhanh phần mềm khi bị kiểm tra."),
                        );
                        ui.add_space(5.0);
                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.notify_high_risk_threats,
                            "Cảnh báo khẩn khi phát hiện mối đe dọa cao",
                            Some("Báo đỏ ngay nếu thấy đổi tên giả dạng, Chống quay màn hình, Overlay ESP, File tự xóa hoặc Sửa RAM."),
                        );
                        ui.add_space(5.0);
                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.notify_deep_scan_findings,
                            "Gửi tự động kết quả Quét Sâu (Handle vào Game / Driver lạ)",
                            None,
                        );
                        ui.add_space(5.0);
                        changed |= w::toggle_row(
                            ui,
                            &mut self.config.notify_session_events,
                            "Báo khi MỞ hoặc TẮT phần mềm PC Check Pro",
                            Some("Đảm bảo người chơi không thể âm thầm tắt PC Check giữa trận đấu."),
                        );

                        if changed {
                            self.save_and_apply_config();
                        }
                    },
                );

                ui.add_space(10.0);

                w::card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Nhật ký gửi & kiểm tra Webhook ({})", logs.len()))
                                .strong()
                                .size(13.5),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !logs.is_empty() && ui.small_button("Xóa nhật ký").clicked() {
                                self.webhook.clear_logs();
                            }
                        });
                    });
                    ui.separator();
                    if logs.is_empty() {
                        ui.label(RichText::new("Chưa có lịch sử hoạt động.").color(TEXT_MUTED));
                    } else {
                        for entry in logs.iter().take(25) {
                            ui.horizontal_wrapped(|ui| {
                                let (bg, fg) = if entry.success { (SAFE_BG, SAFE_FG) } else { (DANGER_BG, DANGER_FG) };
                                w::pill_badge(ui, &entry.event_type, bg, fg);
                                ui.label(RichText::new(&entry.timestamp).size(11.5).color(TEXT_MUTED));
                                ui.label(RichText::new(&entry.summary).size(12.0).color(TEXT_PRIMARY));
                            });
                        }
                    }
                });
            });
    }
}

fn render_identity_grid(ui: &mut egui::Ui, proc: &ProcessInfo) {
    egui::Grid::new(format!("id_grid_{}", proc.pid))
        .num_columns(2)
        .spacing([12.0, 5.0])
        .show(ui, |ui| {
            ui.label(RichText::new("Tên đang chạy:").color(TEXT_MUTED));
            ui.label(RichText::new(&proc.name).strong().color(TEXT_PRIMARY));
            ui.end_row();

            if let Some(ref id) = proc.pe_identity {
                ui.label(RichText::new("Tên gốc trong PE:").color(TEXT_MUTED));
                if id.original_filename.is_empty() {
                    ui.label(RichText::new("Không khai báo (thường gặp ở app tự build/pack)").color(WARN_FG));
                } else if id.is_renamed {
                    ui.label(
                        RichText::new(format!("{}  ← KHÁC TÊN ĐANG CHẠY (BỊ ĐỔI TÊN!)", id.original_filename))
                            .color(DANGER_FG)
                            .strong(),
                    );
                } else {
                    ui.label(RichText::new(&id.original_filename).color(SAFE_FG).strong());
                }
                ui.end_row();

                if !id.product_name.is_empty() {
                    ui.label(RichText::new("Tên sản phẩm:").color(TEXT_MUTED));
                    ui.label(RichText::new(&id.product_name).color(TEXT_PRIMARY));
                    ui.end_row();
                }
                if !id.file_description.is_empty() {
                    ui.label(RichText::new("Mô tả gốc:").color(TEXT_MUTED));
                    ui.label(RichText::new(&id.file_description).color(TEXT_SECONDARY));
                    ui.end_row();
                }
                if !id.company_name.is_empty() {
                    ui.label(RichText::new("Công ty (PE):").color(TEXT_MUTED));
                    ui.label(RichText::new(&id.company_name).color(TEXT_PRIMARY));
                    ui.end_row();
                }
                if !id.pdb_path.is_empty() {
                    ui.label(RichText::new("Đường dẫn PDB gốc:").color(TEXT_MUTED));
                    ui.label(RichText::new(&id.pdb_path).color(WARN_FG).size(11.5));
                    ui.end_row();
                }
                if !id.manifest_name.is_empty() {
                    ui.label(RichText::new("Manifest ID:").color(TEXT_MUTED));
                    ui.label(RichText::new(&id.manifest_name).color(TEXT_SECONDARY).size(11.5));
                    ui.end_row();
                }
                if !id.compile_time.is_empty() {
                    ui.label(RichText::new("Ngày biên dịch:").color(TEXT_MUTED));
                    ui.label(RichText::new(&id.compile_time).color(TEXT_SECONDARY));
                    ui.end_row();
                }
            }

            ui.label(RichText::new("Chữ ký số:").color(TEXT_MUTED));
            let sig_col = match proc.signature {
                SignatureStatus::SignedValid => SAFE_FG,
                SignatureStatus::InvalidSignature => DANGER_FG,
                _ => WARN_FG,
            };
            let sig_txt = if !proc.signer_name.is_empty() {
                format!("{} — {}", proc.signature.label_vi(), proc.signer_name)
            } else {
                proc.signature.label_vi().to_string()
            };
            ui.label(RichText::new(sig_txt).color(sig_col).strong());
            ui.end_row();

            ui.label(RichText::new("Đường dẫn file:").color(TEXT_MUTED));
            ui.label(
                RichText::new(if proc.path.is_empty() { "Cần quyền Admin" } else { &proc.path })
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            ui.end_row();
        });
}

fn draw_icon_slot(ui: &mut egui::Ui, tex: Option<&TextureHandle>, size: f32) {
    egui::Frame::default()
        .fill(Color32::from_rgb(35, 45, 64))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            if let Some(t) = tex {
                ui.image((t.id(), Vec2::splat(size)));
            } else {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "APP",
                    egui::FontId::proportional((size * 0.32).max(9.0)),
                    TEXT_MUTED,
                );
            }
        });
}

fn upload_rgba_texture(ctx: &egui::Context, name: &str, img: &ExtractedImage) -> TextureHandle {
    let color_img = ColorImage::from_rgba_unmultiplied(
        [img.width as usize, img.height as usize],
        &img.rgba,
    );
    ctx.load_texture(name, color_img, TextureOptions::LINEAR)
}

fn summary_tile(
    ui: &mut egui::Ui,
    title: &str,
    big_value: &str,
    subtitle: &str,
    accent: Color32,
) -> bool {
    let inner_w = (ui.available_width() - 28.0).max(100.0);
    let resp = egui::Frame::default()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(inner_w);
            ui.label(RichText::new(title).size(12.0).color(TEXT_SECONDARY));
            ui.add_space(2.0);
            ui.label(RichText::new(big_value).strong().size(26.0).color(accent));
            ui.label(RichText::new(subtitle).size(11.5).color(TEXT_MUTED));
        });
    resp.response
        .interact(egui::Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn draw_risk_gauge_bar(ui: &mut egui::Ui, score: u32, fill_color: Color32, width: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(4), Color32::from_rgb(12, 18, 30));
    let frac = (score.min(100) as f32) / 100.0;
    if frac > 0.0 {
        let fill_rect = egui::Rect::from_min_max(
            rect.min,
            egui::pos2(rect.left() + rect.width() * frac, rect.bottom()),
        );
        painter.rect_filled(fill_rect, CornerRadius::same(4), fill_color);
    }
}

fn draw_interval_bars(
    ui: &mut egui::Ui,
    intervals_ms: &[f32],
    bar_color: Color32,
    width: f32,
    height: f32,
) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(6),
        Color32::from_rgb(9, 14, 24),
        Stroke::new(1.0_f32, Color32::from_rgb(28, 39, 59)),
        egui::StrokeKind::Inside,
    );

    if intervals_ms.is_empty() {
        return;
    }

    let max_val = intervals_ms
        .iter()
        .copied()
        .fold(120.0_f32, f32::max)
        .min(450.0);

    // Draw subtle 50ms (= 20 KPS human limit) reference line
    let inner = rect.shrink2(Vec2::new(6.0, 5.0));
    let ref_ratio = (50.0 / max_val).clamp(0.05, 0.95);
    let ref_y = inner.bottom() - inner.height() * ref_ratio;
    painter.line_segment(
        [egui::pos2(inner.left(), ref_y), egui::pos2(inner.right(), ref_y)],
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(239, 68, 68, 90)),
    );

    let count = intervals_ms.len().max(1);
    let gap = 3.0_f32;
    let slot_w = ((inner.width() - gap * (count as f32 - 1.0)) / count as f32).clamp(4.0, 26.0);

    for (i, &ms) in intervals_ms.iter().enumerate() {
        let ratio = (ms / max_val).clamp(0.06, 1.0);
        let bh = inner.height() * ratio;
        let x0 = inner.left() + i as f32 * (slot_w + gap);
        let bar_rect = egui::Rect::from_min_max(
            egui::pos2(x0, inner.bottom() - bh),
            egui::pos2((x0 + slot_w).min(inner.right()), inner.bottom()),
        );
        painter.rect_filled(bar_rect, CornerRadius::same(2), bar_color);
    }

    if height >= 48.0 {
        painter.text(
            egui::pos2(inner.right() - 2.0, (ref_y - 7.0).max(inner.top() + 5.0)),
            egui::Align2::RIGHT_CENTER,
            "50ms (20/s)",
            egui::FontId::proportional(9.5),
            Color32::from_rgba_unmultiplied(254, 202, 202, 165),
        );
    }

    if resp.hovered() {
        let detail = intervals_ms
            .iter()
            .map(|v| format!("{:.0}ms", v))
            .collect::<Vec<_>>()
            .join(" | ");
        resp.on_hover_text(format!("Khoảng cách từng nhịp (ms): {}", detail));
    }
}

fn live_monitor_loop(
    tx: Sender<BgMessage>,
    wh_tx: Sender<WebhookCommand>,
    ctrl: Arc<Mutex<MonitorControl>>,
    manual_trigger: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    ac_pulse_tick: Arc<std::sync::atomic::AtomicU64>,
    ac_pulse_start: std::time::Instant,
    ctx: egui::Context,
) {
    win_api::set_thread_low_priority();
    let mut prev_snapshot: Option<ScanSnapshot> = None;
    let mut last_scan = std::time::Instant::now() - Duration::from_secs(999);
    let sig_worker_busy = Arc::new(AtomicBool::new(false));

    while !shutdown.load(Ordering::Relaxed) {
        let now_ms = ac_pulse_start.elapsed().as_millis() as u64;
        ac_pulse_tick.store(now_ms.max(1), Ordering::Relaxed);
        // Forward background Raw Input macro spam alerts to Discord immediately even when app is minimized!
        for macro_alert in macro_detector::drain_global_webhook_alerts() {
            let _ = wh_tx.try_send(WebhookCommand::NotifyMacroSpam(macro_alert));
            ctx.request_repaint();
        }
        let (auto_scan, game_mode, base_interval) = ctrl
            .lock()
            .map(|c| (c.auto_scan, c.game_mode, c.scan_interval_secs))
            .unwrap_or((true, true, 3));

        let effective_interval = if game_mode && win_api::is_foreground_fullscreen() {
            base_interval.max(4)
        } else {
            base_interval
        };

        let forced = manual_trigger.swap(false, Ordering::Relaxed);
        let due = auto_scan && last_scan.elapsed() >= Duration::from_secs(effective_interval);

        if forced || due || prev_snapshot.is_none() {
            let snap = scanner::scan_live_system(false);
            let pending_paths = scanner::collect_pending_signature_paths(&snap);
            let pending_count = pending_paths.len();

            let diff = prev_snapshot
                .as_ref()
                .map(|prev| scanner::diff_snapshots(prev, &snap));

            prev_snapshot = Some(snap.clone());
            last_scan = std::time::Instant::now();

            let _ = tx.send(BgMessage::LiveSnapshot {
                snapshot: snap,
                diff,
                pending_sigs: pending_count,
            });
            ctx.request_repaint();

            if !pending_paths.is_empty() && !sig_worker_busy.swap(true, Ordering::Relaxed) {
                let busy_flag = Arc::clone(&sig_worker_busy);
                let trigger_after = Arc::clone(&manual_trigger);
                thread::Builder::new()
                    .name("sig-pe-identity-worker".to_string())
                    .spawn(move || {
                        scanner::verify_paths_batch_low_priority(&pending_paths);
                        busy_flag.store(false, Ordering::Relaxed);
                        trigger_after.store(true, Ordering::Relaxed);
                    })
                    .ok();
            }
        }

        thread::sleep(Duration::from_millis(250));
    }
}
