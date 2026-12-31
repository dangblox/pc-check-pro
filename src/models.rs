use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Clean = 0,
    Info = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn label_vi(&self) -> &'static str {
        match self {
            Severity::Clean => "BÌNH THƯỜNG",
            Severity::Info => "CHẠY NGẦM / ẨN",
            Severity::Medium => "CẦN CHÚ Ý",
            Severity::High => "NGHI VẤN CAO",
            Severity::Critical => "NGUY HIỂM CAO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    Pending,
    SignedValid,
    Unsigned,
    InvalidSignature,
    FileMissing,
    AccessDenied,
}

impl SignatureStatus {
    pub fn label_vi(&self) -> &'static str {
        match self {
            SignatureStatus::Pending => "Đang kiểm tra...",
            SignatureStatus::SignedValid => "Đã ký số hợp lệ",
            SignatureStatus::Unsigned => "Chưa ký số (Unsigned)",
            SignatureStatus::InvalidSignature => "Chữ ký số LỖI / GIẢ MẠO!",
            SignatureStatus::FileMissing => "File không tồn tại",
            SignatureStatus::AccessDenied => "Không truy cập được",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFlag {
    pub label: String,
    pub detail: String,
    pub severity: Severity,
    pub score: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeCapability {
    MemoryWrite,
    MemoryRead,
    ProcessInjection,
    ThreadHijack,
    DirectSyscall,
    InputHookMacro,
    OverlayStreamProof,
    DriverLoadByovd,
    AntiDebugEvasion,
    GameHackStrings,
    PackedHighEntropy,
    RwxSection,
    SuspiciousExports,
    ColorbotScreenCapture,
}

impl PeCapability {
    pub fn badge(&self) -> &'static str {
        match self {
            PeCapability::MemoryWrite => "WRITE-MEM",
            PeCapability::MemoryRead => "READ-MEM",
            PeCapability::ProcessInjection => "INJECTOR",
            PeCapability::ThreadHijack => "THREAD-HIJACK",
            PeCapability::DirectSyscall => "SYSCALL/NT",
            PeCapability::InputHookMacro => "MACRO/AIM",
            PeCapability::OverlayStreamProof => "OVERLAY/SP",
            PeCapability::DriverLoadByovd => "KERNEL/BYOVD",
            PeCapability::AntiDebugEvasion => "ANTI-DEBUG",
            PeCapability::GameHackStrings => "CHEAT-STR",
            PeCapability::PackedHighEntropy => "PACKED",
            PeCapability::RwxSection => "PE-RWX",
            PeCapability::SuspiciousExports => "HOOK-EXPORT",
            PeCapability::ColorbotScreenCapture => "COLORBOT",
        }
    }

    pub fn label_vi(&self) -> &'static str {
        match self {
            PeCapability::MemoryWrite => "Ghi/Sửa bộ nhớ tiến trình khác",
            PeCapability::MemoryRead => "Đọc bộ nhớ tiến trình khác",
            PeCapability::ProcessInjection => "Tiêm DLL / mã từ xa vào tiến trình khác",
            PeCapability::ThreadHijack => "Chiếm quyền luồng / APC Injection",
            PeCapability::DirectSyscall => "Dùng hàm NT/Syscall cấp thấp (ẩn API)",
            PeCapability::InputHookMacro => "Giả lập chuột/phím / Hook input (Macro/Aimbot)",
            PeCapability::OverlayStreamProof => "Tạo Overlay / Chống quay màn hình",
            PeCapability::DriverLoadByovd => "Nạp Kernel Driver / Giao tiếp BYOVD",
            PeCapability::AntiDebugEvasion => "Kỹ thuật chống soi / Anti-Debug",
            PeCapability::GameHackStrings => "Chứa định danh đặc trưng của phần mềm hack game",
            PeCapability::PackedHighEntropy => "Bị mã hóa / nén Packer (Entropy cao)",
            PeCapability::RwxSection => "Có section PE vừa Đọc-Ghi-Thực thi (RWX)",
            PeCapability::SuspiciousExports => "Xuất hàm nghi vấn Hook / Inject",
            PeCapability::ColorbotScreenCapture => "Đọc màn hình kết hợp gửi chuột/phím (Colorbot / Triggerbot)",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeIdentity {
    pub original_filename: String,
    pub internal_name: String,
    pub product_name: String,
    pub file_description: String,
    pub company_name: String,
    pub file_version: String,
    pub pdb_path: String,
    pub manifest_name: String,
    pub manifest_description: String,
    pub compile_time: String,
    pub requests_admin_manifest: bool,
    pub is_renamed: bool,
    pub icon_count: usize,
    pub embedded_logo_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeAnalysis {
    pub analyzed: bool,
    pub is_pe: bool,
    pub is_64bit: bool,
    pub is_dll: bool,
    pub file_size: u64,
    pub max_entropy: f64,
    pub packed_sections: Vec<String>,
    pub rwx_sections: Vec<String>,
    pub capabilities: Vec<PeCapability>,
    pub matched_apis: Vec<String>,
    pub matched_strings: Vec<String>,
    pub suspicious_exports: Vec<String>,
    pub risk_score: u32,
    pub summary: String,
}

impl PeAnalysis {
    pub fn has_memory_rewrite(&self) -> bool {
        self.capabilities.contains(&PeCapability::MemoryWrite)
            || self.capabilities.contains(&PeCapability::ProcessInjection)
            || self.capabilities.contains(&PeCapability::ThreadHijack)
    }

    pub fn is_suspicious(&self) -> bool {
        self.risk_score >= 25
            || self.has_memory_rewrite()
            || self.capabilities.contains(&PeCapability::DriverLoadByovd)
            || self.capabilities.contains(&PeCapability::GameHackStrings)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowInfo {
    pub hwnd: usize,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub title: String,
    pub class_name: String,
    pub is_visible: bool,
    pub is_minimized: bool,
    pub is_cloaked: bool,
    pub cloaked_reason: u32,
    pub is_topmost: bool,
    pub is_layered: bool,
    pub is_transparent_clickthrough: bool,
    pub is_tool_window: bool,
    pub alpha: u8,
    pub display_affinity: u32,
    pub rect: [i32; 4],
    pub width: i32,
    pub height: i32,
    pub is_offscreen: bool,
    pub is_zero_alpha: bool,
    pub is_stream_proof: bool,
    pub is_suspicious_overlay: bool,
    pub is_system_helper: bool,
    pub is_system_process: bool,
    pub flags: Vec<RiskFlag>,
    pub risk_score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub command_line: String,
    pub path_accessible: bool,
    pub file_exists: bool,
    pub file_is_hidden_attr: bool,
    pub memory_mb: f64,
    pub start_time: String,
    pub start_timestamp: u64,
    pub visible_window_count: usize,
    pub hidden_window_count: usize,
    pub overlay_window_count: usize,
    pub stream_proof_count: usize,
    pub window_titles: Vec<String>,
    pub signature: SignatureStatus,
    pub signer_name: String,
    pub is_system_process: bool,
    pub is_game_process: bool,
    pub is_background_hidden_app: bool,
    pub pe_analysis: Option<PeAnalysis>,
    pub pe_identity: Option<PeIdentity>,
    pub flags: Vec<RiskFlag>,
    pub risk_score: u32,
    pub max_severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base_addr: usize,
    pub size_kb: u64,
    pub exists_on_disk: bool,
    pub is_system: bool,
    pub signature: SignatureStatus,
    pub pe_analysis: Option<PeAnalysis>,
    pub suspicious_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegionInfo {
    pub base_addr: usize,
    pub size_kb: u64,
    pub protect: u32,
    pub mem_type: u32,
    pub is_rwx: bool,
    pub is_private_exec: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryScanResult {
    pub pid: u32,
    pub accessible: bool,
    pub error: Option<String>,
    pub rwx_count: usize,
    pub rwx_total_kb: u64,
    pub private_exec_count: usize,
    pub private_exec_total_kb: u64,
    pub max_private_exec_kb: u64,
    pub regions: Vec<MemoryRegionInfo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandleThreat {
    pub source_pid: u32,
    pub source_name: String,
    pub source_path: String,
    pub source_signed: SignatureStatus,
    pub target_pid: u32,
    pub target_name: String,
    pub target_is_game: bool,
    pub granted_access: u32,
    pub access_labels: Vec<String>,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverInfo {
    pub name: String,
    pub path: String,
    pub base_addr: usize,
    pub signature: SignatureStatus,
    pub is_byovd_vulnerable: bool,
    pub is_suspicious_path: bool,
    pub suspicious_reasons: Vec<String>,
    pub severity: Severity,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemIntegrityInfo {
    pub test_signing_enabled: bool,
    pub debug_mode_enabled: bool,
    pub code_integrity_options: u32,
    pub is_uefi: bool,
    pub secure_boot_enabled: Option<bool>,
    pub hvci_enabled: bool,
    pub vbs_enabled: bool,
    pub kernel_dma_protection: bool,
    pub vulnerable_driver_blocklist: Option<bool>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentDriverInstall {
    pub time_created: String,
    pub service_name: String,
    pub image_path: String,
    pub service_type: String,
    pub suspicious: bool,
    pub reason: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentClosedApp {
    pub exe_name: String,
    pub full_path: String,
    pub executed_at: String,
    pub minutes_ago: u64,
    pub exists_on_disk: bool,
    pub suspicious: bool,
    pub reason: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareCheatFinding {
    pub kind: String,
    pub device_name: String,
    pub hardware_id: String,
    pub port_name: String,
    pub detail: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareAuditReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub findings: Vec<HardwareCheatFinding>,
    pub total_pci_checked: usize,
    pub total_serial_ports: usize,
    pub dma_risk_count: usize,
    pub serial_board_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionProofInfo {
    pub session_id: String,
    pub match_code: String,
    pub started_at: String,
    pub uptime_secs: u64,
    pub uptime_formatted: String,
    pub peak_risk_score: u32,
    pub watchdog_interruptions: u32,
    pub apps_opened_count: u32,
    pub apps_closed_count: u32,
    pub proof_code: String,
    pub last_heartbeat_sent_at: String,
    pub total_heartbeats_sent: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepProcessFinding {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub category: String,
    pub detail: String,
    pub severity: Severity,
    pub score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MouseAppFinding {
    pub pid: u32,
    pub process_name: String,
    pub path: String,
    pub brand_or_tool: String,
    pub category: String, // "Tool Macro / AutoClick", "Phần mềm Chuột Hãng", "App Giả Lập Input"
    pub risk_note: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MouseDriverFinding {
    pub name: String,
    pub path: String,
    pub label: String,
    pub detail: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedMouseDevice {
    pub device_path: String,
    pub vid: String,
    pub pid_hex: String,
    pub vendor_name: String,
    pub button_count: u32,
    pub sample_rate: u32,
    pub is_virtual: bool,
    pub is_hardware_spoof_risk: bool,
    pub is_onboard_macro_brand: bool,
    pub note: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MouseAuditReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub running_mouse_apps: Vec<MouseAppFinding>,
    pub virtual_input_drivers: Vec<MouseDriverFinding>,
    pub connected_mice: Vec<ConnectedMouseDevice>,
    pub total_physical_mice: usize,
    pub total_virtual_or_spoof_mice: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacroTriggerKind {
    SuperhumanSpeed,
    RoboticRegularity,
    UltraShortMacroPulse,
    SoftwareInjected,
    MultiKeyComboMacro,
    FixedCoordinateClick,
    UniformRandomizerMacro,
    AimbotSnapTrigger,
    ComboReplayFingerprint,
    RoboticComboRhythm,
}

impl MacroTriggerKind {
    pub fn label_vi(&self) -> &'static str {
        match self {
            MacroTriggerKind::SuperhumanSpeed => "QUÁ GIỚI HẠN CON NGƯỜI",
            MacroTriggerKind::RoboticRegularity => "NHỊP ĐỀU BẤT THƯỜNG (MACRO)",
            MacroTriggerKind::UltraShortMacroPulse => "XUNG NHẤN SIÊU NGẮN (MACRO)",
            MacroTriggerKind::SoftwareInjected => "GIẢ LẬP PHẦN MỀM (SendInput)",
            MacroTriggerKind::MultiKeyComboMacro => "COMBO MACRO LẶP NHỊP",
            MacroTriggerKind::FixedCoordinateClick => "CLICK TỌA ĐỘ CỐ ĐỊNH (AUTO-CLICK)",
            MacroTriggerKind::UniformRandomizerMacro => "MACRO RANDOMIZER GIẢ NGƯỜI",
            MacroTriggerKind::AimbotSnapTrigger => "AIMBOT SNAP / FLICK PHI VẬT LÝ",
            MacroTriggerKind::ComboReplayFingerprint => "TỔ HỢP PHÍM LẶP Y HỆT NHỊP (MACRO 1 NÚT)",
            MacroTriggerKind::RoboticComboRhythm => "TỔ HỢP PHÍM ĐỀU VÔ LÝ / XẢ SIÊU TỐC",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacroSpamAlert {
    pub id: u64,
    pub detected_at: String,
    pub key_name: String,
    pub trigger_kind: MacroTriggerKind,
    pub severity: Severity,
    pub peak_rate_per_sec: f64,
    pub avg_interval_ms: f64,
    pub stddev_ms: f64,
    pub mad_ms: f64,
    pub entropy_bits: f64,
    pub avg_hold_ms: Option<f64>,
    pub hold_stddev_ms: Option<f64>,
    pub sample_count: usize,
    pub is_software_injected: bool,
    pub repeat_hits: u32,
    pub detail: String,
    pub recent_intervals_ms: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveKeyTelemetry {
    pub key_name: String,
    pub current_rate_per_sec: f64,
    pub peak_rate_per_sec: f64,
    pub avg_interval_ms: f64,
    pub stddev_ms: Option<f64>,
    pub mad_ms: Option<f64>,
    pub entropy_bits: Option<f64>,
    pub avg_hold_ms: Option<f64>,
    pub hold_stddev_ms: Option<f64>,
    pub burst_taps: usize,
    pub is_software_injected: bool,
    pub severity: Severity,
    pub status_text: String,
    pub recent_intervals_ms: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveComboTelemetry {
    pub sequence_label: String,
    pub step_count: usize,
    pub actions_per_sec: f64,
    pub avg_step_ms: f64,
    pub rhythm_stddev_ms: f64,
    pub severity: Severity,
    pub status_text: String,
    pub recent_intervals_ms: Vec<f32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MacroMonitorSnapshot {
    pub active: bool,
    pub hook_ready: bool,
    pub status_note: String,
    pub live_key: Option<LiveKeyTelemetry>,
    pub live_combo: Option<LiveComboTelemetry>,
    pub alerts: Vec<MacroSpamAlert>,
    pub total_alerts_count: usize,
    pub critical_alerts_count: usize,
    pub total_injected_events: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeepScanResult {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub handle_threats: Vec<HandleThreat>,
    pub suspicious_drivers: Vec<DriverInfo>,
    pub total_drivers_checked: usize,
    pub system_integrity: SystemIntegrityInfo,
    pub process_findings: Vec<DeepProcessFinding>,
    pub memory_rewrite_binaries_count: usize,
    pub recent_driver_installs: Vec<RecentDriverInstall>,
    pub recent_closed_apps: Vec<RecentClosedApp>,
    pub hardware_report: HardwareAuditReport,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub scanned_at: String,
    pub scan_duration_ms: u64,
    pub is_admin: bool,
    pub virtual_screen: [i32; 4],
    pub processes: Vec<ProcessInfo>,
    pub windows: Vec<WindowInfo>,
    pub total_processes: usize,
    pub hidden_background_apps: usize,
    pub hidden_user_windows: usize,
    pub high_risk_count: usize,
    pub overlay_count: usize,
    pub stream_proof_count: usize,
    pub deleted_exe_count: usize,
    pub memory_rewrite_count: usize,
    pub renamed_app_count: usize,
    pub game_detected: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProcessDiff {
    pub opened: Vec<ProcessInfo>,
    pub closed: Vec<ProcessInfo>,
    pub newly_flagged_threats: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebhookHealthState {
    Unconfigured,
    Checking,
    Online,
    InvalidUrl,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookStatus {
    pub state: WebhookHealthState,
    pub webhook_name: String,
    pub channel_id: String,
    pub latency_ms: u64,
    pub last_checked: String,
    pub last_http_code: u16,
    pub message: String,
    pub consecutive_failures: u32,
    pub total_sent: u64,
    pub total_failed: u64,
}

impl Default for WebhookStatus {
    fn default() -> Self {
        Self {
            state: WebhookHealthState::Unconfigured,
            webhook_name: String::new(),
            channel_id: String::new(),
            latency_ms: 0,
            last_checked: String::from("Chưa kiểm tra"),
            last_http_code: 0,
            message: String::from("Chưa dán link Discord Webhook."),
            consecutive_failures: 0,
            total_sent: 0,
            total_failed: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookLogEntry {
    pub timestamp: String,
    pub event_type: String,
    pub summary: String,
    pub success: bool,
    pub http_code: u16,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskTier {
    Clean,      // 0 - 29
    SilentLog,  // 30 - 60
    Challenge,  // 61 - 89
    Disconnect, // >= 90
}

impl RiskTier {
    pub fn from_score(score: u32) -> Self {
        if score >= 90 {
            RiskTier::Disconnect
        } else if score >= 61 {
            RiskTier::Challenge
        } else if score >= 30 {
            RiskTier::SilentLog
        } else {
            RiskTier::Clean
        }
    }

    pub fn label_vi(&self) -> &'static str {
        match self {
            RiskTier::Clean => "AN TOÀN (0-29)",
            RiskTier::SilentLog => "CẢNH BÁO NGẦM (30-60)",
            RiskTier::Challenge => "YÊU CẦU XÁC THỰC (61-89)",
            RiskTier::Disconnect => "NGẮT KẾT NỐI / BẰNG CHỨNG (≥90)",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HwidInfo {
    pub composite_hwid: String,
    pub mainboard_hash: String,
    pub disk_hash: String,
    pub machine_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiCheatViolation {
    pub timestamp: String,
    pub category: String,
    pub score_delta: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SelfIntegrityStatus {
    pub text_size: usize,
    pub text_crc32: u32,
    pub text_sha256_short: String,
    pub exe_sha256_short: String,
    pub text_intact: bool,
    pub loader_apis_clean: bool,
    pub debugger_detected: bool,
    pub hw_breakpoint_detected: bool,
    pub watchdog_healthy: bool,
    pub clock_tamper_detected: bool,
    pub dacl_hardened: bool,
    pub exe_delete_locked: bool,
    pub unsigned_injected_dlls: Vec<String>,
    pub last_checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RobloxGuardEvent {
    pub timestamp: String,
    pub kind: String, // "CHẶN TIÊM RAM/DLL", "CHẶN LUA EXECUTOR", "PHÁT HIỆN DLL LẠ TRONG ROBLOX"
    pub target_roblox_pid: u32,
    pub attacker_pid: u32,
    pub attacker_name: String,
    pub attacker_path: String,
    pub blocked_and_killed: bool,
    pub detail: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RobloxGuardSnapshot {
    pub active: bool,
    pub roblox_running: bool,
    pub roblox_pids: Vec<u32>,
    pub baseline_dll_count: usize,
    pub total_blocked_count: u32,
    pub total_dll_alerts: u32,
    pub last_scan_at: String,
    pub events: Vec<RobloxGuardEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiCheatSnapshot {
    pub hwid: HwidInfo,
    pub integrity: SelfIntegrityStatus,
    pub session: SessionProofInfo,
    pub risk_score: u32,
    pub risk_tier: RiskTier,
    pub risk_breakdown: Vec<(String, u32)>,
    pub cpu_percent: f64,
    pub ram_mb: f64,
    pub recent_violations: Vec<AntiCheatViolation>,
}

impl Default for AntiCheatSnapshot {
    fn default() -> Self {
        Self {
            hwid: HwidInfo::default(),
            integrity: SelfIntegrityStatus {
                text_intact: true,
                loader_apis_clean: true,
                watchdog_healthy: true,
                ..Default::default()
            },
            session: SessionProofInfo::default(),
            risk_score: 0,
            risk_tier: RiskTier::Clean,
            risk_breakdown: Vec::new(),
            cpu_percent: 0.0,
            ram_mb: 0.0,
            recent_violations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub webhook_url: String,
    pub webhook_enabled: bool,
    pub webhook_check_interval_secs: u64,
    pub player_tag: String,
    pub notify_all_new_apps: bool,
    pub notify_suspicious_new_apps_only: bool,
    pub notify_app_closed: bool,
    pub notify_high_risk_threats: bool,
    pub notify_deep_scan_findings: bool,
    pub notify_session_events: bool,
    pub auto_unhide: bool,
    pub game_mode: bool,
    pub auto_scan: bool,
    pub scan_interval_secs: u64,
    pub discord_invite_url: String,
    pub match_code: String,
    pub session_heartbeat_mins: u64,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            webhook_enabled: true,
            webhook_check_interval_secs: 20,
            player_tag: String::new(),
            notify_all_new_apps: true,
            notify_suspicious_new_apps_only: false,
            notify_app_closed: true,
            notify_high_risk_threats: true,
            notify_deep_scan_findings: true,
            notify_session_events: true,
            auto_unhide: false,
            game_mode: true,
            auto_scan: true,
            scan_interval_secs: 3,
            discord_invite_url: String::from("https://discord.com/invite/TvGdRvbGvY"),
            match_code: String::new(),
            session_heartbeat_mins: 3,
        }
    }
}
