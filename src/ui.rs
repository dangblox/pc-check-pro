use crate::anticheat_guard::AntiCheatGuardHandle;
use crate::config;
use crate::deep_scanner;
use crate::kernel_hw_audit;
use crate::macro_detector::{self, MacroMonitorHandle};
use crate::models::{
    AntiCheatSnapshot, AppConfig, DeepScanResult, MacroMonitorSnapshot, MemoryScanResult,
    ModuleInfo, MouseAuditReport, ProcessInfo, RiskTier, RobloxGuardSnapshot, ScanSnapshot,
    Severity, SignatureStatus, WebhookHealthState,
};
use crate::mouse_monitor;
use crate::pe_analyzer;
use crate::pe_assets::{self, ExtractedAssets, ExtractedImage};
use crate::roblox_guard::{self, RobloxGuardHandle};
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
    Webhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppsSubTab {
    ProcessList,
    IconGrid,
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
    roblox_guard: RobloxGuardHandle,
    roblox_guard_snap: RobloxGuardSnapshot,
    ac_guard: AntiCheatGuardHandle,
    ac_snapshot: AntiCheatSnapshot,
    confirm_uefi_reboot: bool,
    last_session_hb_sent: std::time::Instant,
    last_mouse_alert_sig: String,
    is_deep_scanning: bool,
    pending_sigs_count: usize,

    page: NavPage,
    apps_subtab: AppsSubTab,
    app_filter: AppFilter,
    asset_filter: AssetFilter,
    search_query: String,
    asset_search: String,
    hide_windows_system: bool,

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
    tournament_unlocked: bool,
    awaiting_webhook_verify: bool,
    setup_error: String,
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
        macro_monitor.set_ui_repaint_ctx(cc.egui_ctx.clone());
        let roblox_guard = RobloxGuardHandle::start();
        roblox_guard.set_ui_repaint_ctx(cc.egui_ctx.clone());
        let roblox_guard_snap = roblox_guard.snapshot();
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

        let initial_page = std::env::args()
            .skip_while(|a| a != "--page")
            .nth(1)
            .map(|p| match p.as_str() {
                "apps" => NavPage::Apps,
                "webhook" => NavPage::Webhook,
                _ => NavPage::Home,
            })
            .unwrap_or(NavPage::Home);

        let demo_unlock = std::env::args().any(|a| a == "--demo-unlock");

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
            roblox_guard,
            roblox_guard_snap,
            ac_guard,
            ac_snapshot,
            confirm_uefi_reboot: false,
            last_session_hb_sent: std::time::Instant::now(),
            last_mouse_alert_sig: String::new(),
            is_deep_scanning: false,
            pending_sigs_count: 0,
            page: initial_page,
            apps_subtab: AppsSubTab::ProcessList,
            app_filter: AppFilter::Attention,
            asset_filter: AssetFilter::AllRunning,
            search_query: String::new(),
            asset_search: String::new(),
            hide_windows_system: true,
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
            tournament_unlocked: demo_unlock,
            awaiting_webhook_verify: false,
            setup_error: String::new(),
            toast_msg: "Đang giám sát giải đấu — Chế độ Chơi Game BẬT.".to_string(),
        }
    }

    fn try_submit_setup_gate(&mut self, wh_status: &crate::models::WebhookStatus) {
        let name_ok = self.config.player_tag.trim().chars().count() >= 2;
        if !name_ok {
            self.setup_error = "Vui lòng nhập Tên người chơi (tối thiểu 2 ký tự).".to_string();
            return;
        }
        if !crate::webhook::is_valid_webhook_format(&self.config.webhook_url) {
            self.setup_error =
                "Link Webhook không hợp lệ! Hãy dán link dạng https://discord.com/api/webhooks/..."
                    .to_string();
            return;
        }
        self.setup_error.clear();
        self.config.player_tag = self.config.player_tag.trim().to_string();
        self.config.webhook_url = self.config.webhook_url.trim().to_string();
        self.config.match_code = self.config.match_code.trim().to_string();
        let _ = config::save_config(&self.config);
        self.webhook
            .send(WebhookCommand::UpdateConfig(self.config.clone()));

        if wh_status.state == WebhookHealthState::Online {
            self.complete_tournament_unlock();
        } else {
            self.awaiting_webhook_verify = true;
            self.webhook.send(WebhookCommand::CheckNow);
        }
    }

    fn complete_tournament_unlock(&mut self) {
        self.tournament_unlocked = true;
        self.awaiting_webhook_verify = false;
        self.setup_error.clear();
        self.save_and_apply_config();
        if !self.session_start_sent {
            self.session_start_sent = true;
            self.webhook.send(WebhookCommand::NotifySession {
                started: true,
                is_admin: self.snapshot.is_admin,
                game: self.snapshot.game_detected.clone(),
                build_sha: self.ac_snapshot.integrity.exe_sha256_short.clone(),
            });
            self.ac_guard.mark_session_heartbeat_sent();
            self.last_session_hb_sent = std::time::Instant::now();
            self.webhook.send(WebhookCommand::SendSessionProof {
                anticheat: self.ac_snapshot.clone(),
                deep: self.deep_result.clone(),
                game: self.snapshot.game_detected.clone(),
                is_periodic: false,
            });
        }
        self.toast_msg = format!(
            "Đã xác thực '{}' — Đang giám sát giải đấu.",
            self.config.player_tag
        );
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
                    if self.tournament_unlocked && has_serious_mouse && mouse_sig != self.last_mouse_alert_sig {
                        self.last_mouse_alert_sig = mouse_sig;
                        self.webhook
                            .send(WebhookCommand::NotifyMouseAlert(self.mouse_report.clone()));
                    }

                    if is_first {
                        self.trigger_deep_scan(ctx);
                        if self.tournament_unlocked && !self.session_start_sent {
                            self.session_start_sent = true;
                            self.webhook.send(WebhookCommand::NotifySession {
                                started: true,
                                is_admin: self.snapshot.is_admin,
                                game: self.snapshot.game_detected.clone(),
                                build_sha: self.ac_snapshot.integrity.exe_sha256_short.clone(),
                            });
                        }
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
                        self.ac_guard
                            .record_process_activity(d.opened.len(), d.closed.len());
                        if self.tournament_unlocked
                            && self.config.webhook_enabled
                            && !self.config.webhook_url.is_empty()
                        {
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
                    if self.tournament_unlocked
                        && (n > 0
                            || res.system_integrity.test_signing_enabled
                            || res.system_integrity.debug_mode_enabled)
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
                    + d.hardware_report.findings.len()
                    + d.recent_driver_installs.iter().filter(|x| x.suspicious).count()
                    + d.recent_closed_apps
                        .iter()
                        .filter(|x| x.severity >= Severity::High)
                        .count()
                    + usize::from(d.system_integrity.test_signing_enabled)
                    + usize::from(d.system_integrity.debug_mode_enabled)
                    + usize::from(d.system_integrity.vulnerable_driver_blocklist == Some(false))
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
        txt.push_str("       PC CHECK PRO v2.6 - BÁO CÁO GIÁM SÁT GIẢI ĐẤU\n");
        txt.push_str("====================================================================\n");
        txt.push_str(&format!("Người chơi      : {}\n", if self.config.player_tag.is_empty() { "-" } else { &self.config.player_tag }));
        txt.push_str(&format!("Build SHA-256   : {}\n", self.ac_snapshot.integrity.exe_sha256_short));
        txt.push_str(&format!("Thời gian quét  : {}\n", self.snapshot.scanned_at));
        txt.push_str(&format!(
            "Phiên thi đấu   : {} | Mã trận: {} | Uptime: {} | Proof: {}\n",
            self.ac_snapshot.session.session_id,
            if self.ac_snapshot.session.match_code.is_empty() { "-" } else { &self.ac_snapshot.session.match_code },
            self.ac_snapshot.session.uptime_formatted,
            self.ac_snapshot.session.proof_code
        ));
        txt.push_str(&format!("HWID Fingerprint: {}\n", self.ac_snapshot.hwid.composite_hwid));
        txt.push_str(&format!(
            "Risk Score      : {}/100 (Đỉnh phiên: {}/100 — {})\n",
            self.ac_snapshot.risk_score,
            self.ac_snapshot.session.peak_risk_score,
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
            txt.push_str("\n--- [2] LÁ CHẮN KERNEL, PHẦN CỨNG DMA/COM, HANDLE RAM & DRIVER ---\n");
            txt.push_str(&format!(
                "  [KERNEL] UEFI={} | SecureBoot={:?} | HVCI={} | VBS={} | DMAProt={} | DriverBlocklist={:?}\n",
                deep.system_integrity.is_uefi,
                deep.system_integrity.secure_boot_enabled,
                deep.system_integrity.hvci_enabled,
                deep.system_integrity.vbs_enabled,
                deep.system_integrity.kernel_dma_protection,
                deep.system_integrity.vulnerable_driver_blocklist
            ));
            for n in &deep.system_integrity.notes {
                txt.push_str(&format!("  [HỆ THỐNG] {}\n", n));
            }
            for hw in &deep.hardware_report.findings {
                txt.push_str(&format!("  [PHẦN CỨNG] {} ({}) -> {}\n", hw.kind, hw.device_name, hw.detail));
            }
            for r7045 in deep.recent_driver_installs.iter().filter(|x| x.suspicious) {
                txt.push_str(&format!("  [EVENT 7045] {} ({}) -> {}\n", r7045.service_name, r7045.time_created, r7045.reason));
            }
            for b in deep.recent_closed_apps.iter().filter(|x| x.suspicious) {
                txt.push_str(&format!("  [BAM VỪA ĐÓNG] {} ({} phút trước) -> {}\n", b.exe_name, b.minutes_ago, b.reason));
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
        self.roblox_guard.shutdown();
        self.ac_guard.shutdown();
        self.webhook.send(WebhookCommand::Shutdown {
            send_close_notice: self.tournament_unlocked,
            is_admin: self.snapshot.is_admin,
            build_sha: self.ac_snapshot.integrity.exe_sha256_short.clone(),
        });
        if self.tournament_unlocked
            && self.config.webhook_enabled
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
        let prev_rblx_ev = self.roblox_guard_snap.events.len();
        self.roblox_guard_snap = self.roblox_guard.snapshot();
        if self.roblox_guard_snap.events.len() > prev_rblx_ev {
            if let Some(ev) = self.roblox_guard_snap.events.first() {
                self.toast_msg = format!("ROBLOX GUARD: {} — {}!", ev.kind, ev.attacker_name);
            }
        }
        self.ac_snapshot = self.ac_guard.sync_live_telemetry(
            &self.snapshot,
            self.deep_result.as_ref(),
            &self.mouse_report,
            &self.macro_snapshot,
            &self.roblox_guard_snap,
            &self.config.match_code,
        );

        // Mandatory Pre-Match Gate: Player MUST enter Name + verified live Discord Webhook before entering dashboard
        if !self.tournament_unlocked {
            ctx.request_repaint_after(Duration::from_millis(250));
            self.render_mandatory_setup_gate(ctx);
            return;
        }

        // Periodic Tournament Session Proof Heartbeat to Discord (every 3 mins by default, locked ON!)
        if self.config.webhook_enabled
            && !self.config.webhook_url.trim().is_empty()
            && self.last_session_hb_sent.elapsed()
                >= Duration::from_secs(self.config.session_heartbeat_mins.max(1) * 60)
        {
            self.last_session_hb_sent = std::time::Instant::now();
            self.ac_guard.mark_session_heartbeat_sent();
            self.webhook.send(WebhookCommand::SendSessionProof {
                anticheat: self.ac_snapshot.clone(),
                deep: self.deep_result.clone(),
                game: self.snapshot.game_detected.clone(),
                is_periodic: true,
            });
        }

        let is_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let is_focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if !is_minimized {
            let live_input_active =
                self.macro_snapshot.live_key.is_some() || self.macro_snapshot.live_combo.is_some();
            let poll_ms = if is_focused && self.page == NavPage::Home && live_input_active {
                220
            } else if self.is_deep_scanning || self.loading_assets_path.is_some() {
                350
            } else if is_focused {
                900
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

        // Right Detail Drawer on Apps -> ProcessList sub-tab
        if self.page == NavPage::Apps
            && self.apps_subtab == AppsSubTab::ProcessList
            && self.selected_pid.is_some()
        {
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
                NavPage::Apps => self.render_apps_hub_page(ui, ctx),
                NavPage::Webhook => self.render_webhook_page(ui),
            });

        // Optional Zoom Modal for inspecting a logo/icon up close!
        self.render_zoom_modal(ctx);
    }
}

impl PcCheckApp {
    fn render_mandatory_setup_gate(&mut self, ctx: &egui::Context) {
        let wh_status = self.webhook.get_status();

        if self.awaiting_webhook_verify {
            match wh_status.state {
                WebhookHealthState::Online => {
                    if self.config.player_tag.trim().chars().count() >= 2 {
                        self.complete_tournament_unlock();
                        return;
                    }
                }
                WebhookHealthState::Error | WebhookHealthState::InvalidUrl => {
                    self.awaiting_webhook_verify = false;
                    self.setup_error = wh_status.message.clone();
                }
                _ => {}
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::default().fill(BG_CANVAS).inner_margin(Margin::same(24)))
            .show(ctx, |_ui| {});

        let screen_w = ctx.screen_rect().width();
        let card_w = 540.0_f32.min((screen_w - 48.0).max(360.0));
        let inner_w = (card_w - 52.0).max(300.0);

        egui::Area::new(egui::Id::new("tournament_setup_gate_card"))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                egui::Frame::default()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.5_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(26))
                    .show(ui, |ui| {
                        ui.set_width(inner_w);
                        ui.vertical(|ui| {

                            ui.horizontal(|ui| {
                                egui::Frame::default()
                                    .fill(ACCENT_BLUE)
                                    .corner_radius(CornerRadius::same(9))
                                    .inner_margin(Margin::symmetric(10, 7))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("PC")
                                                .strong()
                                                .size(16.0)
                                                .color(Color32::WHITE),
                                        );
                                    });
                                ui.add_space(4.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("PC CHECK PRO v2.6 — XÁC THỰC GIẢI ĐẤU")
                                            .strong()
                                            .size(16.0)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Build: {}  •  {}",
                                            self.ac_snapshot.integrity.exe_sha256_short,
                                            if self.snapshot.is_admin { "Admin" } else { "User" }
                                        ))
                                        .monospace()
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                    );
                                });
                            });

                            ui.add_space(16.0);
                            ui.separator();
                            ui.add_space(14.0);

                            ui.label(
                                RichText::new("Tên người chơi / In-game (Bắt buộc)")
                                    .strong()
                                    .size(13.0)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(4.0);
                            let name_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.config.player_tag)
                                    .hint_text("VD: DangBlox / NguyenVanA")
                                    .desired_width(inner_w),
                            );
                            if name_resp.changed() {
                                self.setup_error.clear();
                            }

                            ui.add_space(12.0);

                            ui.label(
                                RichText::new("Link Discord Webhook giải đấu (Bắt buộc)")
                                    .strong()
                                    .size(13.0)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(4.0);
                            let mut wh_enter = false;
                            ui.horizontal(|ui| {
                                let url_w = (inner_w - 118.0).max(160.0);
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.config.webhook_url)
                                        .password(self.webhook_url_mask)
                                        .hint_text("https://discord.com/api/webhooks/...")
                                        .desired_width(url_w),
                                );
                                if resp.changed() {
                                    self.setup_error.clear();
                                    self.awaiting_webhook_verify = false;
                                    self.webhook
                                        .send(WebhookCommand::UpdateConfig(self.config.clone()));
                                }
                                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    wh_enter = true;
                                }
                                if ui
                                    .button(if self.webhook_url_mask { "Hiện" } else { "Ẩn" })
                                    .clicked()
                                {
                                    self.webhook_url_mask = !self.webhook_url_mask;
                                }
                                if ui.button("Dán").clicked() {
                                    if let Some(txt) = win_api::clipboard_get_text() {
                                        self.config.webhook_url = txt.trim().to_string();
                                        self.setup_error.clear();
                                        self.awaiting_webhook_verify = false;
                                        self.webhook
                                            .send(WebhookCommand::UpdateConfig(self.config.clone()));
                                        self.webhook.send(WebhookCommand::CheckNow);
                                    }
                                }
                            });

                            ui.add_space(12.0);

                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Mã trận đấu (tùy chọn):")
                                        .size(12.5)
                                        .color(TEXT_SECONDARY),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.config.match_code)
                                        .hint_text("VD: BAN-KET-1")
                                        .desired_width(160.0),
                                );
                            });

                            ui.add_space(14.0);

                            let (st_bg, st_fg, st_txt) = if !self.setup_error.is_empty() {
                                (DANGER_BG, DANGER_FG, self.setup_error.clone())
                            } else if self.awaiting_webhook_verify
                                || wh_status.state == WebhookHealthState::Checking
                            {
                                (
                                    WARN_BG,
                                    WARN_FG,
                                    "Đang xác thực kết nối Discord Webhook...".to_string(),
                                )
                            } else if wh_status.state == WebhookHealthState::Online {
                                (
                                    SAFE_BG,
                                    SAFE_FG,
                                    format!(
                                        "● Webhook hợp lệ ({} ms) — Sẵn sàng vào giải",
                                        wh_status.latency_ms
                                    ),
                                )
                            } else if matches!(
                                wh_status.state,
                                WebhookHealthState::Error | WebhookHealthState::InvalidUrl
                            ) && !self.config.webhook_url.trim().is_empty()
                            {
                                (DANGER_BG, DANGER_FG, wh_status.message.clone())
                            } else {
                                (
                                    Color32::from_rgb(18, 25, 39),
                                    TEXT_MUTED,
                                    "Nhập tên người chơi và dán link Discord Webhook để bắt đầu."
                                        .to_string(),
                                )
                            };

                            egui::Frame::default()
                                .fill(st_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(12, 9))
                                .show(ui, |ui| {
                                    ui.set_width((inner_w - 24.0).max(160.0));
                                    ui.label(RichText::new(st_txt).size(12.0).color(st_fg));
                                });

                            ui.add_space(16.0);

                            let submit_label = if self.awaiting_webhook_verify {
                                "Đang xác thực Webhook..."
                            } else {
                                "Xác nhận & Bắt đầu giám sát →"
                            };
                            let submit_btn = egui::Button::new(
                                RichText::new(submit_label)
                                    .strong()
                                    .size(14.0)
                                    .color(Color32::WHITE),
                            )
                            .fill(if self.awaiting_webhook_verify {
                                Color32::from_rgb(51, 65, 85)
                            } else {
                                ACCENT_BLUE
                            })
                            .corner_radius(CornerRadius::same(8))
                            .min_size(Vec2::new(inner_w, 40.0));

                            let clicked =
                                ui.add_enabled(!self.awaiting_webhook_verify, submit_btn).clicked();
                            let enter_pressed = (name_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                                || wh_enter;

                            if clicked || enter_pressed {
                                self.try_submit_setup_gate(&wh_status);
                            }
                        });
                    });
            });
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let high_apps = self.snapshot.high_risk_count;
        let renamed_n = self.snapshot.renamed_app_count;
        let apps_alert_n = high_apps + renamed_n;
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
                                    RichText::new("Tournament v2.6")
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

                        ui.add_space(10.0);
                        ui.label(RichText::new("DANH MỤC").size(10.5).strong().color(TEXT_MUTED));
                        ui.add_space(4.0);
                        ui.spacing_mut().item_spacing.y = 6.0;

                        let overview_alerts = self.total_mouse_alerts()
                            + self.total_deep_alerts()
                            + self.snapshot.stream_proof_count
                            + self.snapshot.overlay_count;
                        let overview_dot = if self.ac_snapshot.risk_score >= 61
                            || self.has_critical_mouse_alert()
                            || self.total_deep_alerts() > 0
                        {
                            Some(DANGER_RED)
                        } else if self.ac_snapshot.risk_score >= 30 || overview_alerts > 0 {
                            Some(WARN_AMBER)
                        } else {
                            None
                        };
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::Home,
                            overview_dot,
                            "Tổng Quan",
                            None,
                        ) {
                            self.page = NavPage::Home;
                        }
                        if w::sidebar_nav_item(
                            ui,
                            self.page == NavPage::Apps,
                            if high_apps > 0 {
                                Some(DANGER_RED)
                            } else if renamed_n > 0 {
                                Some(WARN_AMBER)
                            } else {
                                None
                            },
                            "Ứng Dụng & Icon",
                            if apps_alert_n > 0 {
                                Some((apps_alert_n, true))
                            } else if self.snapshot.hidden_background_apps > 0 {
                                Some((self.snapshot.hidden_background_apps, false))
                            } else {
                                None
                            },
                        ) {
                            self.page = NavPage::Apps;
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
                let rblx_guard_alerts = self.roblox_guard_snap.events.len();

                let (v_bg, v_border, v_title, v_desc, v_color) = if rblx_guard_alerts > 0 || critical_running > 0 || deep_alerts > 0 || macro_spam_alerts > 0 {
                    (
                        DANGER_BG,
                        DANGER_RED,
                        if rblx_guard_alerts > 0 {
                            "ROBLOX GUARD: ĐÃ CHẶN TẤN CÔNG TIÊM MÃ / DLL VÀO ROBLOX!"
                        } else if macro_spam_alerts > 0 && critical_running == 0 && deep_alerts == 0 {
                            "PHÁT HIỆN MACRO SPAM PHÍM / CHUỘT BẤT THƯỜNG!"
                        } else {
                            "PHÁT HIỆN ỨNG DỤNG NGHI VẤN HACK / MACRO / SỬA RAM!"
                        },
                        format!(
                            "Roblox Guard: {} • Rủi ro cao: {} • Đổi tên: {} • Macro: {} • RAM/Driver: {}",
                            rblx_guard_alerts, self.snapshot.high_risk_count, self.snapshot.renamed_app_count, macro_spam_alerts, deep_alerts
                        ),
                        DANGER_FG,
                    )
                } else if self.is_deep_scanning && self.deep_result.is_none() {
                    (
                        INFO_BG,
                        ACCENT_BLUE,
                        "ĐANG KIỂM TRA HỆ THỐNG...",
                        "Đang quét ứng dụng đang chạy, Handle RAM, Driver & DMA.".to_string(),
                        INFO_FG,
                    )
                } else if self.snapshot.overlay_count > 0 {
                    (
                        WARN_BG,
                        WARN_AMBER,
                        "CẦN XEM LẠI CỬA SỔ ĐÈ MÀN HÌNH",
                        format!("Phát hiện {} cửa sổ Overlay đang mở.", self.snapshot.overlay_count),
                        WARN_FG,
                    )
                } else {
                    (
                        SAFE_BG,
                        SAFE_GREEN,
                        "MÁY SẠCH — AN TOÀN THI ĐẤU",
                        format!(
                            "Người chơi: {} • Đang giám sát ngầm toàn hệ thống.",
                            if self.config.player_tag.is_empty() { "-" } else { &self.config.player_tag }
                        ),
                        SAFE_FG,
                    )
                };

                let hero_inner_w = (ui.available_width() - 38.0).max(200.0);
                let eff_risk = self.ac_snapshot.risk_score;
                let self_ok = self.ac_snapshot.integrity.text_intact
                    && self.ac_snapshot.integrity.loader_apis_clean
                    && self.ac_snapshot.integrity.watchdog_healthy
                    && !self.ac_snapshot.integrity.debugger_detected
                    && !self.ac_snapshot.integrity.hw_breakpoint_detected
                    && !self.ac_snapshot.integrity.clock_tamper_detected;
                let (r_bg, r_fg, r_bar) = match self.ac_snapshot.risk_tier {
                    RiskTier::Clean => (SAFE_BG, SAFE_FG, SAFE_GREEN),
                    RiskTier::SilentLog => (WARN_BG, WARN_FG, WARN_AMBER),
                    RiskTier::Challenge => (
                        Color32::from_rgb(154, 52, 18),
                        Color32::from_rgb(255, 237, 213),
                        Color32::from_rgb(249, 115, 22),
                    ),
                    RiskTier::Disconnect => (Color32::from_rgb(153, 27, 27), Color32::WHITE, DANGER_RED),
                };
                egui::Frame::default()
                    .fill(v_bg)
                    .stroke(Stroke::new(1.5_f32, v_border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(hero_inner_w);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(v_title).strong().size(18.5).color(v_color));
                            ui.add_space(6.0);
                            w::pill_badge(
                                ui,
                                &format!("RISK {}/100 • {}", eff_risk, self.ac_snapshot.risk_tier.label_vi()),
                                r_bg,
                                r_fg,
                            );
                        });
                        ui.add_space(4.0);
                        ui.label(RichText::new(v_desc).size(13.0).color(TEXT_PRIMARY));
                        ui.add_space(8.0);

                        draw_risk_gauge_bar(ui, eff_risk, r_bar, hero_inner_w.min(520.0), 6.0);
                        ui.add_space(6.0);

                        // Single calm metadata strip
                        let shield_txt = match &self.deep_result {
                            Some(d) => format!(
                                "Secure Boot: {} • HVCI: {}",
                                if d.system_integrity.secure_boot_enabled == Some(true) { "BẬT" } else { "TẮT" },
                                if d.system_integrity.hvci_enabled { "BẬT" } else { "TẮT" }
                            ),
                            None => "Đang kiểm tra Kernel...".to_string(),
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Phiên {} • Uptime {} • Build {} • {} • Tự bảo vệ: {}",
                                    self.ac_snapshot.session.session_id,
                                    self.ac_snapshot.session.uptime_formatted,
                                    self.ac_snapshot.integrity.exe_sha256_short,
                                    shield_txt,
                                    if self_ok { "OK" } else { "BỊ CAN THIỆP!" }
                                ))
                                .size(11.5)
                                .color(if self_ok { TEXT_SECONDARY } else { DANGER_FG }),
                            );
                        });

                        ui.add_space(12.0);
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

                            if !self.unhidden_windows.is_empty()
                                && ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(format!(
                                                "Thu gọn ({})",
                                                self.unhidden_windows.len()
                                            ))
                                            .size(13.0),
                                        )
                                        .min_size(Vec2::new(0.0, 34.0)),
                                    )
                                    .clicked()
                            {
                                let n = self.restore_unhidden_windows();
                                self.toast_msg = format!("Đã thu gọn lại {} cửa sổ.", n);
                            }
                        });
                    });

                ui.add_space(14.0);

                // 4 Clean KPI Tiles summarizing all security pillars right on Overview
                let app_issues = self.snapshot.high_risk_count + self.snapshot.renamed_app_count;
                let sys_issues = deep_alerts + self.snapshot.stream_proof_count + self.snapshot.overlay_count;
                let mut jump_apps: Option<AppsSubTab> = None;

                ui.columns(4, |cols| {
                    if summary_tile(
                        &mut cols[0],
                        "Ứng Dụng & Icon",
                        &app_issues.to_string(),
                        if self.snapshot.renamed_app_count > 0 {
                            "Có app nghi bị đổi tên!"
                        } else if self.snapshot.high_risk_count > 0 {
                            "Có app cảnh báo cao"
                        } else {
                            "App & Icon khớp gốc"
                        },
                        if app_issues > 0 { DANGER_RED } else { SAFE_GREEN },
                    ) {
                        jump_apps = Some(if self.snapshot.renamed_app_count > 0 {
                            AppsSubTab::IconGrid
                        } else {
                            AppsSubTab::ProcessList
                        });
                    }

                    summary_tile(
                        &mut cols[1],
                        "Macro & Combo",
                        &self.total_mouse_alerts().to_string(),
                        if !self.macro_snapshot.alerts.is_empty() {
                            "Bắt nhịp Macro / Combo!"
                        } else if self.has_critical_mouse_alert() {
                            "Có app/driver Macro!"
                        } else if self.total_mouse_alerts() > 0 {
                            "Có app hãng chuột"
                        } else {
                            "Nhịp phím & chuột sạch"
                        },
                        if self.has_critical_mouse_alert() {
                            DANGER_RED
                        } else if self.total_mouse_alerts() > 0 {
                            WARN_AMBER
                        } else {
                            SAFE_GREEN
                        },
                    );

                    summary_tile(
                        &mut cols[2],
                        "Hệ Thống & DMA",
                        &sys_issues.to_string(),
                        if self.is_deep_scanning {
                            "Đang kiểm tra sâu..."
                        } else if sys_issues > 0 {
                            "Có cảnh báo Hệ thống!"
                        } else {
                            "Kernel, DMA & RAM sạch"
                        },
                        if sys_issues > 0 { DANGER_RED } else { SAFE_GREEN },
                    );

                    summary_tile(
                        &mut cols[3],
                        "Điểm Rủi Ro (Risk)",
                        &format!("{}/100", eff_risk),
                        self.ac_snapshot.risk_tier.label_vi(),
                        r_bar,
                    );
                });

                if let Some(sub) = jump_apps {
                    self.page = NavPage::Apps;
                    self.apps_subtab = sub;
                }

                ui.add_space(14.0);

                // UNIFIED REPORT CARD 1: ALL ACTIVE FINDINGS (Macro/Combo + Mouse + Apps + DMA + RAM + Drivers + Overlay + 7045/BAM + Anti-Bypass)
                let macro_snap = self.macro_snapshot.clone();
                let mouse_rep = self.mouse_report.clone();
                let deep_opt = self.deep_result.clone();
                let ac_snap = self.ac_snapshot.clone();
                let rblx_snap = self.roblox_guard_snap.clone();

                w::titled_card(
                    ui,
                    "Báo Cáo Phát Hiện & Cảnh Báo",
                    None,
                    |ui| {
                        let mut shown = 0usize;

                        // 0. ROBLOX ACTIVE GUARD BLOCKS & INJECTED DLL ALERTS
                        for ev in rblx_snap.events.iter().take(6) {
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, &ev.kind, DANGER_RED, Color32::WHITE);
                                ui.label(RichText::new(&ev.attacker_name).strong().color(TEXT_PRIMARY));
                                ui.label(
                                    RichText::new(format!("(PID {} • lúc {})", ev.attacker_pid, ev.timestamp))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            });
                            ui.label(RichText::new(&ev.detail).size(12.0).color(DANGER_FG));
                            ui.separator();
                        }

                        // A. Anti-Cheat Self-Protection & Clock-Tampering alerts
                        if !ac_snap.integrity.text_intact
                            || !ac_snap.integrity.loader_apis_clean
                            || ac_snap.integrity.debugger_detected
                            || ac_snap.integrity.hw_breakpoint_detected
                            || !ac_snap.integrity.watchdog_healthy
                            || ac_snap.integrity.clock_tamper_detected
                            || !ac_snap.integrity.unsigned_injected_dlls.is_empty()
                        {
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, "CAN THIỆP ANTI-CHEAT", DANGER_RED, Color32::WHITE);
                                ui.label(
                                    RichText::new(format!(
                                        "Text OK:{} • Loader OK:{} • Debug:{} • Watchdog OK:{} • Clock OK:{} • DLL lạ: {}",
                                        ac_snap.integrity.text_intact,
                                        ac_snap.integrity.loader_apis_clean,
                                        ac_snap.integrity.debugger_detected || ac_snap.integrity.hw_breakpoint_detected,
                                        ac_snap.integrity.watchdog_healthy,
                                        !ac_snap.integrity.clock_tamper_detected,
                                        ac_snap.integrity.unsigned_injected_dlls.len()
                                    ))
                                    .color(DANGER_FG)
                                    .strong()
                                    .size(12.0),
                                );
                            });
                            ui.separator();
                        }

                        // B. Macro & Key-Combo Rhythm alerts
                        for ma in macro_snap.alerts.iter().take(6) {
                            shown += 1;
                            let (bg, fg) = w::severity_badge_colors(ma.severity);
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, ma.trigger_kind.label_vi(), bg, fg);
                                ui.label(RichText::new(&ma.key_name).strong().color(TEXT_PRIMARY));
                                ui.label(
                                    RichText::new(format!(
                                        "{:.1}/s • TB {:.1}ms (±{:.2}ms) • x{} • {}",
                                        ma.peak_rate_per_sec,
                                        ma.avg_interval_ms,
                                        ma.stddev_ms,
                                        ma.repeat_hits,
                                        ma.detected_at
                                    ))
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                                );
                                if !self.config.webhook_url.is_empty() && ui.small_button("Gửi Discord").clicked() {
                                    self.webhook.send(WebhookCommand::NotifyMacroSpam(ma.clone()));
                                    self.toast_msg = format!("Đã gửi cảnh báo {} về Discord!", ma.key_name);
                                }
                            });
                            ui.label(RichText::new(&ma.detail).size(12.0).color(DANGER_FG));
                            if !ma.recent_intervals_ms.is_empty() {
                                let spark_w = (ui.available_width() - 10.0).clamp(180.0, 420.0);
                                draw_interval_bars(
                                    ui,
                                    &ma.recent_intervals_ms,
                                    if ma.severity == Severity::Critical { DANGER_RED } else { WARN_AMBER },
                                    spark_w,
                                    28.0,
                                );
                            }
                            ui.separator();
                        }

                        // C. Mouse / Macro Apps, Virtual Drivers & Spoof Mice
                        for app in mouse_rep.running_mouse_apps.iter().take(5) {
                            shown += 1;
                            let (bg, fg) = w::severity_badge_colors(app.severity);
                            ui.horizontal_wrapped(|ui| {
                                if let Some(tex) = self.ensure_main_icon_texture(ctx, &app.path) {
                                    ui.image((tex.id(), Vec2::splat(18.0)));
                                }
                                w::pill_badge(ui, &app.category, bg, fg);
                                ui.label(RichText::new(&app.brand_or_tool).strong().color(TEXT_PRIMARY));
                                ui.label(
                                    RichText::new(format!("({} • PID {}) — {}", app.process_name, app.pid, app.risk_note))
                                        .size(12.0)
                                        .color(if app.severity >= Severity::High { DANGER_FG } else { WARN_FG }),
                                );
                                if !app.path.is_empty() && ui.small_button("Mở thư mục").clicked() {
                                    win_api::open_folder_and_select(&app.path);
                                }
                                if ui.small_button("Đóng app").clicked() {
                                    match win_api::terminate_process_by_pid(app.pid) {
                                        Ok(()) => {
                                            self.toast_msg = format!("Đã đóng {}.", app.process_name);
                                            self.manual_scan_trigger.store(true, Ordering::Relaxed);
                                        }
                                        Err(e) => self.toast_msg = e,
                                    }
                                }
                            });
                            ui.separator();
                        }
                        for d in &mouse_rep.virtual_input_drivers {
                            shown += 1;
                            let (bg, fg) = w::severity_badge_colors(d.severity);
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, "DRIVER CHUỘT ẢO", bg, fg);
                                ui.label(RichText::new(format!("{} ({}) — {}", d.label, d.name, d.detail)).size(12.0).color(DANGER_FG));
                            });
                            ui.separator();
                        }
                        for m in mouse_rep.connected_mice.iter().filter(|m| m.is_hardware_spoof_risk || m.is_virtual) {
                            shown += 1;
                            let (bg, fg) = w::severity_badge_colors(m.severity);
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, if m.is_hardware_spoof_risk { "PHẦN CỨNG SPOOF" } else { "CHUỘT ẢO" }, bg, fg);
                                ui.label(RichText::new(format!("{} — {}", m.vendor_name, m.note)).size(12.0).color(DANGER_FG));
                            });
                            ui.separator();
                        }

                        // D. Deep System Findings: DMA/KMBox Hardware, Handle RAM, Suspicious Drivers, Colorbot, 7045, BAM
                        if let Some(ref deep) = deep_opt {
                            for hw in &deep.hardware_report.findings {
                                shown += 1;
                                let (bg, fg) = w::severity_badge_colors(hw.severity);
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, &hw.kind, bg, fg);
                                    ui.label(RichText::new(&hw.device_name).strong().color(TEXT_PRIMARY));
                                    if !hw.port_name.is_empty() {
                                        w::pill_badge(ui, &hw.port_name, INFO_BG, INFO_FG);
                                    }
                                    ui.label(RichText::new(format!("— {}", hw.detail)).size(12.0).color(DANGER_FG));
                                });
                                ui.separator();
                            }
                            for h in deep.handle_threats.iter().take(5) {
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, "ĐỌC/GHI RAM", Color32::from_rgb(153, 27, 27), Color32::WHITE);
                                    ui.label(RichText::new(&h.detail).color(TEXT_PRIMARY).size(12.0));
                                    if !h.source_path.is_empty() && ui.small_button("Mở thư mục").clicked() {
                                        win_api::open_folder_and_select(&h.source_path);
                                    }
                                    if ui.small_button("Đóng app").clicked() {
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
                            for d in deep.suspicious_drivers.iter().take(4) {
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, "DRIVER LẠ / BYOVD", Color32::from_rgb(153, 27, 27), Color32::WHITE);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} — {}",
                                            d.name,
                                            d.suspicious_reasons.first().map(|s| s.as_str()).unwrap_or("")
                                        ))
                                        .color(DANGER_FG)
                                        .size(12.0),
                                    );
                                });
                                ui.separator();
                            }
                            for pf in deep.process_findings.iter().take(4) {
                                shown += 1;
                                let (bg, fg) = w::severity_badge_colors(pf.severity);
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, &pf.category, bg, fg);
                                    ui.label(RichText::new(&pf.name).strong().color(TEXT_PRIMARY));
                                    ui.label(RichText::new(format!("— {}", pf.detail)).size(12.0).color(TEXT_SECONDARY));
                                    if !pf.path.is_empty() && ui.small_button("Mở thư mục").clicked() {
                                        win_api::open_folder_and_select(&pf.path);
                                    }
                                });
                                ui.separator();
                            }
                            for r in deep.recent_driver_installs.iter().filter(|x| x.suspicious).take(3) {
                                shown += 1;
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(ui, "EVENT 7045 (24H)", WARN_BG, WARN_FG);
                                    ui.label(RichText::new(&r.service_name).strong().color(TEXT_PRIMARY));
                                    ui.label(RichText::new(format!("({}) — {}", r.time_created, r.reason)).size(12.0).color(DANGER_FG));
                                });
                                ui.separator();
                            }
                            for b in deep.recent_closed_apps.iter().filter(|x| x.suspicious).take(4) {
                                shown += 1;
                                let is_pca = b.executed_at == "PCA Registry";
                                ui.horizontal_wrapped(|ui| {
                                    w::pill_badge(
                                        ui,
                                        if is_pca {
                                            "PCA REGISTRY"
                                        } else if !b.exists_on_disk {
                                            "BAM • ĐÃ XÓA FILE!"
                                        } else {
                                            "BAM (VỪA ĐÓNG)"
                                        },
                                        if is_pca || !b.exists_on_disk { DANGER_RED } else { WARN_BG },
                                        if is_pca || !b.exists_on_disk { Color32::WHITE } else { WARN_FG },
                                    );
                                    ui.label(RichText::new(&b.exe_name).strong().color(TEXT_PRIMARY));
                                    let age_label = if is_pca {
                                        "(PCA Trace)".to_string()
                                    } else {
                                        format!("({} phút trước)", b.minutes_ago)
                                    };
                                    ui.label(
                                        RichText::new(format!("{} — {}", age_label, b.reason))
                                            .size(12.0)
                                            .color(DANGER_FG),
                                    );
                                });
                                ui.separator();
                            }
                        }

                        // E. Stream-Proof / Suspicious ESP Overlay Windows
                        for win in self
                            .snapshot
                            .windows
                            .iter()
                            .filter(|w| w.is_stream_proof || w.is_suspicious_overlay)
                            .take(4)
                        {
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(
                                    ui,
                                    if win.is_stream_proof { "CHỐNG QUAY MÀN HÌNH" } else { "LỚP PHỦ ESP" },
                                    DANGER_RED,
                                    Color32::WHITE,
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({})",
                                        if win.title.is_empty() { "Cửa sổ không tên" } else { &win.title },
                                        win.process_name
                                    ))
                                    .strong()
                                    .color(TEXT_PRIMARY),
                                );
                            });
                            ui.separator();
                        }

                        // F. Risky / Renamed Running Processes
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
                                ui.label(RichText::new(format!("— {}", first_reason)).color(TEXT_SECONDARY).size(12.0));
                                if ui.small_button("Chi tiết").clicked() {
                                    self.selected_pid = Some(p.pid);
                                    self.page = NavPage::Apps;
                                    self.apps_subtab = AppsSubTab::ProcessList;
                                }
                                if !p.path.is_empty() && ui.small_button("Icon/Logo").clicked() {
                                    self.selected_asset_path = Some(p.path.clone());
                                    self.load_full_assets_async(&p.path, ctx);
                                    self.page = NavPage::Apps;
                                    self.apps_subtab = AppsSubTab::IconGrid;
                                }
                            });
                        }

                        if shown == 0 {
                            ui.label(
                                RichText::new("✓ Máy sạch — Không phát hiện gian lận, Macro hay phần mềm lạ.")
                                    .color(SAFE_FG)
                                    .size(13.0),
                            );
                        }
                    },
                );

                ui.add_space(12.0);

                // UNIFIED CARD 2: COMPACT LIVE KEY & COMBO RHYTHM MONITOR RIGHT ON TỔNG QUAN
                w::titled_card(
                    ui,
                    "Theo Dõi Nhịp Phím & Tổ Hợp (Combo) Trực Tiếp",
                    None,
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if macro_snap.active && macro_snap.hook_ready {
                                w::pill_badge(ui, "● ĐANG GIÁM SÁT", SAFE_BG, SAFE_FG);
                            } else {
                                w::pill_badge(ui, "ĐANG KHỞI TẠO...", WARN_BG, WARN_FG);
                            }
                            ui.label(
                                RichText::new(format!(
                                    "Cảnh báo: {} • SendInput: {}",
                                    macro_snap.alerts.len(),
                                    macro_snap.total_injected_events
                                ))
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                        });

                        ui.add_space(8.0);

                        ui.columns(2, |cols| {
                            let col_w = (cols[0].available_width() - 22.0).max(180.0);
                            egui::Frame::default()
                                .fill(Color32::from_rgb(13, 19, 31))
                                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(&mut cols[0], |ui| {
                                    ui.set_width(col_w);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new("Phím Đơn / Chuột").strong().size(12.5).color(TEXT_PRIMARY));
                                        if let Some(ref lk) = macro_snap.live_key {
                                            let (bg, fg) = w::severity_badge_colors(lk.severity);
                                            w::pill_badge(ui, &lk.key_name, bg, fg);
                                        }
                                    });
                                    if let Some(ref lk) = macro_snap.live_key {
                                        let sd_str = lk.stddev_ms.map(|v| format!("±{:.2}ms", v)).unwrap_or_else(|| "-".to_string());
                                        ui.label(
                                            RichText::new(format!(
                                                "{:.1}/s (Đỉnh {:.1}/s) • TB {:.1}ms • SD {}",
                                                lk.current_rate_per_sec, lk.peak_rate_per_sec, lk.avg_interval_ms, sd_str
                                            ))
                                            .size(11.5)
                                            .color(TEXT_SECONDARY),
                                        );
                                        ui.add_space(4.0);
                                        draw_interval_bars(
                                            ui,
                                            &lk.recent_intervals_ms,
                                            if lk.severity >= Severity::High { DANGER_RED } else { SAFE_GREEN },
                                            col_w.max(160.0),
                                            42.0,
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("Chờ thao tác phím / chuột...")
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    }
                                });

                            let col2_w = (cols[1].available_width() - 22.0).max(180.0);
                            egui::Frame::default()
                                .fill(Color32::from_rgb(13, 19, 31))
                                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(&mut cols[1], |ui| {
                                    ui.set_width(col2_w);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new("Tổ Hợp Phím (Combo)").strong().size(12.5).color(TEXT_PRIMARY));
                                        if let Some(ref lc) = macro_snap.live_combo {
                                            let (bg, fg) = w::severity_badge_colors(lc.severity);
                                            w::pill_badge(ui, &format!("{} bước", lc.step_count), bg, fg);
                                        }
                                    });
                                    if let Some(ref lc) = macro_snap.live_combo {
                                        ui.label(
                                            RichText::new(format!(
                                                "{}  •  {:.1}/s • TB {:.1}ms (±{:.2}ms)",
                                                lc.sequence_label, lc.actions_per_sec, lc.avg_step_ms, lc.rhythm_stddev_ms
                                            ))
                                            .size(11.5)
                                            .color(INFO_FG),
                                        );
                                        ui.add_space(4.0);
                                        draw_interval_bars(
                                            ui,
                                            &lc.recent_intervals_ms,
                                            if lc.severity >= Severity::High { DANGER_RED } else { ACCENT_BLUE },
                                            col2_w.max(160.0),
                                            42.0,
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("Chờ tổ hợp phím...")
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    }
                                });
                        });
                    },
                );

                ui.add_space(12.0);

                // UNIFIED CARD 3: COMPACT KERNEL SHIELD + HARDWARE + TOURNAMENT SESSION PROOF & HWID
                w::titled_card(
                    ui,
                    "Lá Chắn Hệ Thống, Phần Cứng & Bằng Chứng Phiên Thi Đấu",
                    None,
                    |ui| {
                        // Row 0: Live Roblox Active Guard + Self-Hardening DACL/Anti-Delete Status Strip
                        ui.horizontal_wrapped(|ui| {
                            if rblx_snap.roblox_running {
                                let pids_str = rblx_snap
                                    .roblox_pids
                                    .iter()
                                    .map(|p| p.to_string())
                                    .collect::<Vec<_>>()
                                    .join(",");
                                let has_blocks = !rblx_snap.events.is_empty();
                                w::pill_badge(
                                    ui,
                                    &format!(
                                        "● ROBLOX GUARD: ĐANG BẢO VỆ (PID {} • {} DLL gốc • Chặn: {})",
                                        pids_str,
                                        rblx_snap.baseline_dll_count,
                                        rblx_snap.total_blocked_count
                                    ),
                                    if has_blocks { DANGER_RED } else { SAFE_BG },
                                    if has_blocks { Color32::WHITE } else { SAFE_FG },
                                );
                            } else {
                                w::pill_badge(
                                    ui,
                                    "○ ROBLOX GUARD: SẴN SÀNG",
                                    INFO_BG,
                                    INFO_FG,
                                );
                            }
                            w::pill_badge(
                                ui,
                                if ac_snap.integrity.dacl_hardened && ac_snap.integrity.exe_delete_locked {
                                    "DACL + FileLock: BẬT"
                                } else if ac_snap.integrity.exe_delete_locked {
                                    "FileLock: BẬT"
                                } else {
                                    "Chế độ thường"
                                },
                                if ac_snap.integrity.exe_delete_locked { SAFE_BG } else { BG_CARD_ALT },
                                if ac_snap.integrity.exe_delete_locked { SAFE_FG } else { TEXT_MUTED },
                            );
                            if ac_snap.integrity.clock_tamper_detected {
                                w::pill_badge(ui, "LỖI CHỈNH ĐỒNG HỒ!", DANGER_RED, Color32::WHITE);
                            }
                        });
                        ui.add_space(6.0);

                        // Row 1: Kernel Shield & Self-Protection pills
                        if let Some(ref deep) = deep_opt {
                            let si = &deep.system_integrity;
                            ui.horizontal_wrapped(|ui| {
                                let sb = match si.secure_boot_enabled {
                                    Some(true) => ("Secure Boot: BẬT", SAFE_BG, SAFE_FG),
                                    Some(false) => ("Secure Boot: TẮT", WARN_BG, WARN_FG),
                                    None => ("Secure Boot: Legacy", BG_CARD_ALT, TEXT_MUTED),
                                };
                                w::pill_badge(ui, sb.0, sb.1, sb.2);
                                w::pill_badge(
                                    ui,
                                    if si.hvci_enabled { "HVCI: BẬT" } else { "HVCI: TẮT" },
                                    if si.hvci_enabled { SAFE_BG } else { WARN_BG },
                                    if si.hvci_enabled { SAFE_FG } else { WARN_FG },
                                );
                                w::pill_badge(
                                    ui,
                                    if si.test_signing_enabled || si.debug_mode_enabled {
                                        "Test-Signing: BẬT!"
                                    } else {
                                        "Test-Signing: TẮT"
                                    },
                                    if si.test_signing_enabled || si.debug_mode_enabled {
                                        DANGER_RED
                                    } else {
                                        SAFE_BG
                                    },
                                    if si.test_signing_enabled || si.debug_mode_enabled {
                                        Color32::WHITE
                                    } else {
                                        SAFE_FG
                                    },
                                );
                                w::pill_badge(
                                    ui,
                                    if self_ok { "Tự bảo vệ & Watchdog OK" } else { "CẢNH BÁO ANTI-BYPASS!" },
                                    if self_ok { SAFE_BG } else { DANGER_RED },
                                    if self_ok { SAFE_FG } else { Color32::WHITE },
                                );

                                if !si.hvci_enabled && ui.small_button("Bật HVCI").clicked() {
                                    kernel_hw_audit::open_core_isolation_settings();
                                    self.toast_msg = "Đã mở Windows Security → Core Isolation.".to_string();
                                }
                                if si.is_uefi && si.secure_boot_enabled == Some(false) {
                                    if !self.confirm_uefi_reboot {
                                        if ui.small_button("Vào BIOS bật Secure Boot").clicked() {
                                            self.confirm_uefi_reboot = true;
                                        }
                                    } else {
                                        if ui.small_button("Xác nhận Restart BIOS (5s)").clicked() {
                                            self.confirm_uefi_reboot = false;
                                            match kernel_hw_audit::reboot_to_uefi_bios() {
                                                Ok(()) => self.toast_msg = "Máy sẽ khởi động lại vào BIOS sau 5 giây!".to_string(),
                                                Err(e) => self.toast_msg = e,
                                            }
                                        }
                                        if ui.small_button("Hủy").clicked() {
                                            self.confirm_uefi_reboot = false;
                                        }
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Kiểm tra: {} Driver • {} PCIe • {} COM • {} chuột • {} Event 7045 • {} BAM  |  PC Check: CPU {:.1}% • RAM {:.0} MB",
                                    deep.total_drivers_checked,
                                    deep.hardware_report.total_pci_checked,
                                    deep.hardware_report.total_serial_ports,
                                    mouse_rep.total_physical_mice,
                                    deep.recent_driver_installs.len(),
                                    deep.recent_closed_apps.len(),
                                    ac_snap.cpu_percent,
                                    ac_snap.ram_mb
                                ))
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                        } else {
                            ui.label(RichText::new("Đang quét Lá chắn Kernel & phần cứng DMA/COM...").size(12.0).color(TEXT_MUTED));
                        }

                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(6.0);

                        // Row 2: Tournament Session Proof & HWID compact bar
                        let hwid_short = &ac_snap.hwid.composite_hwid[..ac_snap.hwid.composite_hwid.len().min(16)];
                        ui.horizontal_wrapped(|ui| {
                            w::pill_badge(ui, &ac_snap.session.proof_code, PURPLE_BG, PURPLE_FG);
                            ui.label(
                                RichText::new(format!("HWID: {}...", hwid_short))
                                    .monospace()
                                    .size(11.5)
                                    .color(INFO_FG),
                            );
                            if ui.small_button("Copy HWID").clicked() {
                                let _ = win_api::clipboard_set_text(&ac_snap.hwid.composite_hwid);
                                self.toast_msg = "Đã sao chép HWID SHA-256!".to_string();
                            }
                            if ui.small_button("Copy Bằng Chứng").clicked() {
                                let txt = format!(
                                    "PC Check Pro v2.6 | Player={} | Build={} | Session={} | Match={} | Uptime={} | Risk={}/100 (Peak={}/100) | HWID={} | {}",
                                    self.config.player_tag,
                                    ac_snap.integrity.exe_sha256_short,
                                    ac_snap.session.session_id,
                                    if ac_snap.session.match_code.is_empty() { "-" } else { &ac_snap.session.match_code },
                                    ac_snap.session.uptime_formatted,
                                    ac_snap.risk_score,
                                    ac_snap.session.peak_risk_score,
                                    hwid_short,
                                    ac_snap.session.proof_code
                                );
                                let _ = win_api::clipboard_set_text(&txt);
                                self.toast_msg = "Đã sao chép Bằng Chứng Phiên vào Clipboard!".to_string();
                            }
                            ui.add_space(4.0);
                            ui.label(RichText::new("Mã trận:").size(11.5).color(TEXT_SECONDARY));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.config.match_code)
                                    .desired_width(115.0)
                                    .hint_text("GIAI-A1"),
                            );
                            if ui.small_button("Lưu").clicked() {
                                self.save_and_apply_config();
                            }
                            if !self.config.webhook_url.trim().is_empty()
                                && ui.small_button("Chốt Phiên Discord").clicked()
                            {
                                self.ac_guard.mark_session_heartbeat_sent();
                                self.last_session_hb_sent = std::time::Instant::now();
                                self.webhook.send(WebhookCommand::SendSessionProof {
                                    anticheat: self.ac_snapshot.clone(),
                                    deep: self.deep_result.clone(),
                                    game: self.snapshot.game_detected.clone(),
                                    is_periodic: false,
                                });
                                self.toast_msg = "Đã gửi Bằng Chứng Phiên lên Discord!".to_string();
                            }
                        });
                    },
                );
            });
    }

    // ==================== SCREEN 2: ỨNG DỤNG & ICON (HUB WITH 2 SUB-TABS) ====================
    fn render_apps_hub_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        w::page_header(
            ui,
            "Ứng Dụng Đang Chạy & Soi Icon / Logo",
            "Danh tính PE, chữ ký số & bóc tách Icon/Logo.",
        );

        ui.horizontal_wrapped(|ui| {
            if w::subtab_pill(
                ui,
                self.apps_subtab == AppsSubTab::ProcessList,
                "Ứng Dụng Đang Chạy",
                Some((
                    if self.snapshot.high_risk_count > 0 {
                        self.snapshot.high_risk_count
                    } else {
                        self.snapshot.hidden_background_apps
                    },
                    self.snapshot.high_risk_count > 0,
                )),
            ) {
                self.apps_subtab = AppsSubTab::ProcessList;
            }
            if w::subtab_pill(
                ui,
                self.apps_subtab == AppsSubTab::IconGrid,
                "Lưới Icon & Logo (Chống Đổi Tên)",
                if self.snapshot.renamed_app_count > 0 {
                    Some((self.snapshot.renamed_app_count, true))
                } else {
                    None
                },
            ) {
                self.apps_subtab = AppsSubTab::IconGrid;
            }
        });
        ui.add_space(10.0);

        match self.apps_subtab {
            AppsSubTab::ProcessList => self.render_apps_page(ui, ctx),
            AppsSubTab::IconGrid => self.render_icons_and_logos_page(ui, ctx),
        }
    }

    fn render_apps_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {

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
                        self.page = NavPage::Apps;
                        self.apps_subtab = AppsSubTab::IconGrid;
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
                    None,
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

    // ==================== SUB-TAB: SOI ICON & LOGO (ANTI-RENAME GALLERY) ====================
    fn render_icons_and_logos_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {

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
                            None,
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
                                        self.apps_subtab = AppsSubTab::ProcessList;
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
                        "Icon (.ico) & Logo (.png / .bmp) trong app",
                        None,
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

    // ==================== SCREEN 3: DISCORD WEBHOOK ====================
    fn render_webhook_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(
            ui,
            "Discord Webhook Giải Đấu",
            "Khóa báo cáo tự động toàn bộ & chốt Bằng Chứng Phiên mỗi 3 phút.",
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
                    "1. Link Discord Webhook (Bắt buộc)",
                    None,
                    |ui| {
                        ui.horizontal(|ui| {
                            let input_w = (ui.available_width() - 150.0).max(200.0);
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.config.webhook_url)
                                    .password(self.webhook_url_mask)
                                    .hint_text("https://discord.com/api/webhooks/...")
                                    .desired_width(input_w),
                            );
                            if resp.changed() {
                                self.webhook_dirty = true;
                            }
                            if ui.button(if self.webhook_url_mask { "Hiện" } else { "Ẩn" }).clicked() {
                                self.webhook_url_mask = !self.webhook_url_mask;
                            }
                            if ui.button("Dán").clicked() {
                                if let Some(txt) = win_api::clipboard_get_text() {
                                    let t = txt.trim().to_string();
                                    if crate::webhook::is_valid_webhook_format(&t) {
                                        self.config.webhook_url = t;
                                        self.save_and_apply_config();
                                        self.webhook.send(WebhookCommand::CheckNow);
                                    } else {
                                        self.toast_msg = "Link trong Clipboard không đúng định dạng Discord Webhook!".to_string();
                                    }
                                }
                            }
                        });

                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            if w::primary_button(ui, "Lưu & Kiểm tra ngay", SAFE_GREEN, true) {
                                if !crate::webhook::is_valid_webhook_format(&self.config.webhook_url) {
                                    self.toast_msg = "Không thể xóa hoặc lưu link Webhook không hợp lệ trong giải đấu!".to_string();
                                } else if self.config.player_tag.trim().chars().count() < 2 {
                                    self.toast_msg = "Tên người chơi không được để trống!".to_string();
                                } else {
                                    self.save_and_apply_config();
                                    self.webhook.send(WebhookCommand::CheckNow);
                                }
                            }
                            if w::primary_button(ui, "Gửi tin nhắn thử", ACCENT_BLUE, true) {
                                if self.webhook_dirty && crate::webhook::is_valid_webhook_format(&self.config.webhook_url) {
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
                    "2. Tên Người Chơi (Bắt buộc) & Chu Kỳ",
                    None,
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Tên người chơi / In-game:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.player_tag)
                                        .hint_text("Bắt buộc (tối thiểu 2 ký tự)")
                                        .desired_width(260.0),
                                )
                                .changed()
                            {
                                self.webhook_dirty = true;
                            }
                            if self.webhook_dirty && ui.button("Lưu").clicked() {
                                if self.config.player_tag.trim().chars().count() < 2 {
                                    self.toast_msg = "Tên người chơi phải có ít nhất 2 ký tự!".to_string();
                                } else if !crate::webhook::is_valid_webhook_format(&self.config.webhook_url) {
                                    self.toast_msg = "Link Discord Webhook không hợp lệ!".to_string();
                                } else {
                                    self.save_and_apply_config();
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Kiểm tra Webhook mỗi:");
                            let mut secs = self.config.webhook_check_interval_secs;
                            if ui.add(egui::Slider::new(&mut secs, 5..=60).suffix(" giây")).changed() {
                                self.config.webhook_check_interval_secs = secs;
                                self.save_and_apply_config();
                            }
                            ui.add_space(16.0);
                            ui.label("Chốt Phiên tự động mỗi:");
                            let mut hb_m = self.config.session_heartbeat_mins;
                            if ui.add(egui::Slider::new(&mut hb_m, 1..=15).suffix(" phút")).changed() {
                                self.config.session_heartbeat_mins = hb_m;
                                self.save_and_apply_config();
                            }
                        });
                    },
                );

                ui.add_space(10.0);

                w::titled_card(
                    ui,
                    "3. Báo Cáo Tự Động (Khóa Chống Tắt)",
                    None,
                    |ui| {
                        let locked_items = [
                            "Mở / đóng ứng dụng & cảnh báo app đổi tên, sửa RAM, tiêm DLL, ESP",
                            "Macro phím thông minh, tổ hợp Combo, SendInput & phần mềm/driver chuột",
                            "Roblox Guard chặn tiêm DLL/Lua, Handle RAM, Driver/BYOVD, DMA, BAM/PCA & 7045",
                            "Mở / tắt PC Check Pro, chống chỉnh giờ & chốt Bằng Chứng Phiên + Build SHA-256",
                        ];
                        for item in locked_items {
                            ui.horizontal_wrapped(|ui| {
                                w::pill_badge(ui, "LUÔN BẬT", SAFE_BG, SAFE_FG);
                                ui.label(RichText::new(item).size(12.5).color(TEXT_PRIMARY));
                            });
                            ui.add_space(2.0);
                        }
                    },
                );

                ui.add_space(10.0);

                w::card_frame(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Nhật ký gửi & kiểm tra Webhook ({})", logs.len()))
                            .strong()
                            .size(13.5),
                    );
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

            if !proc.command_line.is_empty() {
                ui.label(RichText::new("Dòng lệnh (Kernel):").color(TEXT_MUTED));
                let shown_cmd: String = if proc.command_line.chars().count() > 140 {
                    format!("{}...", proc.command_line.chars().take(140).collect::<String>())
                } else {
                    proc.command_line.clone()
                };
                ui.label(RichText::new(shown_cmd).monospace().size(11.0).color(INFO_FG));
                ui.end_row();
            }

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
        // Forward background Raw Input macro spam alerts & Roblox Guard blocks to Discord immediately even when minimized!
        for macro_alert in macro_detector::drain_global_webhook_alerts() {
            let _ = wh_tx.try_send(WebhookCommand::NotifyMacroSpam(macro_alert));
            ctx.request_repaint();
        }
        for rblx_ev in roblox_guard::drain_roblox_guard_webhook_events() {
            let _ = wh_tx.try_send(WebhookCommand::NotifyRobloxGuardBlock(rblx_ev));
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
