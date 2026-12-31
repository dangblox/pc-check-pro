use crate::models::{
    ConnectedMouseDevice, MouseAppFinding, MouseAuditReport, MouseDriverFinding, PeCapability,
    ProcessInfo, Severity, SignatureStatus,
};
use crate::pe_analyzer::fnv1a_lower;
use crate::scanner::is_verified_legit_vietnamese_ime;
use chrono::Local;
use std::collections::HashSet;
use std::ffi::c_void;
use std::path::Path;
use std::time::Instant;
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
use windows::Win32::UI::Input::{
    GetRawInputDeviceInfoW, GetRawInputDeviceList, RAWINPUTDEVICELIST, RIDI_DEVICEINFO,
    RIDI_DEVICENAME, RID_DEVICE_INFO, RIM_TYPEMOUSE,
};

struct MouseAppSignature {
    pattern: &'static str,
    brand_or_tool: &'static str,
    category: &'static str,
    risk_note: &'static str,
    severity: Severity,
}

/// High-precision signatures for running Macro/AutoClick tools AND Gaming Mouse Brand Suites.
/// Checked strictly against LIVE running processes (name + PE OriginalFilename/ProductName/CompanyName) — ZERO disk scanning!
const MOUSE_APP_SIGNATURES: &[MouseAppSignature] = &[
    // --- CRITICAL: Dedicated Macro / Auto-Clicker / Controller Aim-Assist Spoofers ---
    MouseAppSignature {
        pattern: "autohotkey",
        brand_or_tool: "AutoHotkey (AHK)",
        category: "Tool Macro / Script",
        risk_note: "Chạy script tự động giật tâm (No-Recoil), Auto-Click, Rapid-Fire, Triggerbot!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "rewasd",
        brand_or_tool: "reWASD",
        category: "Giả lập Input / Aim Assist",
        risk_note: "Giả lập chuột thành tay cầm (Controller Spoof) để nhận Aim Assist trên PC & tạo Macro!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "xmousebuttoncontrol",
        brand_or_tool: "X-Mouse Button Control",
        category: "Tool Macro / Remap",
        risk_note: "Gán chuỗi phím/click liên tục (Simulated Keys / Auto-Fire / Macro chuột)!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "tinytask",
        brand_or_tool: "TinyTask",
        category: "Tool Macro / AutoClick",
        risk_note: "Ghi và phát lại thao tác chuột/phím tự động liên tục!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "autoclick",
        brand_or_tool: "Auto Clicker",
        category: "Tool Auto-Click",
        risk_note: "Phần mềm tự động click chuột tốc độ cao (Auto-Click)!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "auto-click",
        brand_or_tool: "Auto Clicker",
        category: "Tool Auto-Click",
        risk_note: "Phần mềm tự động click chuột tốc độ cao!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "auto_click",
        brand_or_tool: "Auto Clicker",
        category: "Tool Auto-Click",
        risk_note: "Phần mềm tự động click chuột tốc độ cao!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "gsautoclicker",
        brand_or_tool: "GS Auto Clicker",
        category: "Tool Auto-Click",
        risk_note: "Phần mềm Auto-Click chuột!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "opautoclicker",
        brand_or_tool: "OP Auto Clicker",
        category: "Tool Auto-Click",
        risk_note: "Phần mềm Auto-Click chuột!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "fastclicker",
        brand_or_tool: "FastClicker",
        category: "Tool Auto-Click",
        risk_note: "Phần mềm Auto-Click chuột!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "macrorecorder",
        brand_or_tool: "Macro Recorder",
        category: "Tool Macro",
        risk_note: "Ghi/chạy macro chuột và bàn phím tự động!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "jitbit",
        brand_or_tool: "Jitbit Macro Recorder",
        category: "Tool Macro",
        risk_note: "Chạy macro chuột/phím tự động!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "keyran",
        brand_or_tool: "Keyran Macro",
        category: "Tool Macro Game",
        risk_note: "Phần mềm chuyên tạo Macro No-Recoil / Rapid-Fire cho game FPS!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "botmek",
        brand_or_tool: "BotMek Macro",
        category: "Tool Macro Game",
        risk_note: "Phần mềm chuyên tạo Macro No-Recoil / Auto-Combo!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "macrogamer",
        brand_or_tool: "MacroGamer",
        category: "Tool Macro Game",
        risk_note: "Công cụ tạo macro chuột/phím cho game!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "tgmacro",
        brand_or_tool: "TG Macro",
        category: "Tool Macro",
        risk_note: "Công cụ tự động hóa thao tác chuột/phím!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "pulover",
        brand_or_tool: "Pulover's Macro Creator",
        category: "Tool Macro",
        risk_note: "Công cụ tạo và chạy script AutoHotkey/Macro!",
        severity: Severity::Critical,
    },
    MouseAppSignature {
        pattern: "ghostmouse",
        brand_or_tool: "GhostMouse",
        category: "Tool Macro",
        risk_note: "Ghi và phát lại chuyển động/click chuột!",
        severity: Severity::High,
    },
    MouseAppSignature {
        pattern: "ds4windows",
        brand_or_tool: "DS4Windows",
        category: "Giả lập Tay Cầm",
        risk_note: "Giả lập tay cầm / hỗ trợ macro nút bấm!",
        severity: Severity::High,
    },
    MouseAppSignature {
        pattern: "joytokey",
        brand_or_tool: "JoyToKey",
        category: "Remap Input",
        risk_note: "Ánh xạ/giả lập đầu vào chuột phím!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "zenstudio",
        brand_or_tool: "Cronus Zen Studio",
        category: "Phần mềm Thiết bị Cheat (Cronus)",
        risk_note: "Cấu hình script No-Recoil / Aim Assist cho phần cứng Cronus Zen!",
        severity: Severity::Critical,
    },
    // --- HIGH: Bloody / A4Tech Oscar (Famous for Ultra Core 3/4 Hardware No-Recoil!) ---
    MouseAppSignature {
        pattern: "bloody7",
        brand_or_tool: "Bloody 7 (A4Tech)",
        category: "Phần mềm Chuột (Có Ghìm Tâm)",
        risk_note: "Hỗ trợ Ultra Core 3/4 ghìm tâm (No-Recoil) & nạp Macro trực tiếp vào chip nhớ chuột!",
        severity: Severity::High,
    },
    MouseAppSignature {
        pattern: "bloody6",
        brand_or_tool: "Bloody 6 (A4Tech)",
        category: "Phần mềm Chuột (Có Ghìm Tâm)",
        risk_note: "Hỗ trợ Core 3/4 ghìm tâm (No-Recoil) & Macro phần cứng!",
        severity: Severity::High,
    },
    MouseAppSignature {
        pattern: "keydominator",
        brand_or_tool: "Bloody KeyDominator",
        category: "Phần mềm Chuột (Có Macro)",
        risk_note: "Phần mềm lập trình Macro chuột/phím Bloody!",
        severity: Severity::High,
    },
    MouseAppSignature {
        pattern: "oscar editor",
        brand_or_tool: "A4Tech Oscar Editor",
        category: "Phần mềm Chuột (Có Macro)",
        risk_note: "Trình soạn thảo script Macro chuột A4Tech!",
        severity: Severity::High,
    },
    MouseAppSignature {
        pattern: "oscarmouse",
        brand_or_tool: "A4Tech Oscar Mouse",
        category: "Phần mềm Chuột (Có Macro)",
        risk_note: "Trình soạn thảo script Macro chuột A4Tech!",
        severity: Severity::High,
    },
    // --- MEDIUM: Major Gaming Mouse Brand Suites (Lua Script / Macro capable — referee note, not auto-cheat!) ---
    MouseAppSignature {
        pattern: "lghub",
        brand_or_tool: "Logitech G HUB",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Logitech (có hỗ trợ Lua Script / Macro — trọng tài kiểm tra tab Scripting nếu cần).",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "lcore.exe",
        brand_or_tool: "Logitech Gaming Software (LGS)",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Logitech (có hỗ trợ Lua Script / Macro).",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "onboardmemorymanager",
        brand_or_tool: "Logitech Onboard Memory Manager",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Nạp cấu hình/macro vào bộ nhớ trong của chuột Logitech!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "logioptionsplus",
        brand_or_tool: "Logi Options+",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Logitech (có Smart Actions / Macro).",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "razer synapse",
        brand_or_tool: "Razer Synapse",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Razer (có module Macro / Turbo Click — trọng tài kiểm tra tab Macro nếu cần).",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "rzsynapse",
        brand_or_tool: "Razer Synapse",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Razer (có module Macro / Turbo Click).",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "razerappengine",
        brand_or_tool: "Razer Synapse 4 / App Engine",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Đang chạy nền dịch vụ Razer Synapse (có thể kích hoạt Macro / Snap Tap)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "steelseriesgg",
        brand_or_tool: "SteelSeries GG / Engine",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Hỗ trợ gán Macro chuột/phím & Rapid Trigger!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "steelseriesengine",
        brand_or_tool: "SteelSeries Engine",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Hỗ trợ gán Macro chuột/phím!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "icue.exe",
        brand_or_tool: "Corsair iCUE",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Hỗ trợ gán Macro & Actions cho chuột Corsair!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "glorious core",
        brand_or_tool: "Glorious CORE",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Hỗ trợ chỉnh Debounce 0ms (Double-Click) & Macro chuột Glorious!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "vgnhub",
        brand_or_tool: "VGN / VXE Hub",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột VGN/VXE (hỗ trợ gán Macro & chỉnh Debounce)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "atk hub",
        brand_or_tool: "ATK / VXE Hub",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột ATK/VXE (có chức năng Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "atkvhub",
        brand_or_tool: "ATK V Hub",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột ATK (có chức năng Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "attack shark",
        brand_or_tool: "Attack Shark Mouse Driver",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Attack Shark (hỗ trợ gán Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "attackshark",
        brand_or_tool: "Attack Shark Mouse Driver",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Attack Shark (hỗ trợ gán Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "darmoshark",
        brand_or_tool: "Darmoshark Driver",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Darmoshark (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "ajazz",
        brand_or_tool: "Ajazz Mouse Driver",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Ajazz (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "mchose",
        brand_or_tool: "MCHOSE Hub",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột MCHOSE (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "dareu",
        brand_or_tool: "DareU Driver",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột DareU (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "fantech",
        brand_or_tool: "Fantech Gaming Software",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Fantech (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "redragon",
        brand_or_tool: "Redragon Gaming Mouse",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Redragon (hỗ trợ Macro & Fire Key)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "pulsar",
        brand_or_tool: "Pulsar Fusion",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Pulsar (hỗ trợ Macro & Debounce)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "lamzu",
        brand_or_tool: "Lamzu Software",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Lamzu (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "rapoo",
        brand_or_tool: "Rapoo GameDev",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột Rapoo (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "ngenuity",
        brand_or_tool: "HyperX NGENUITY",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột/phím HyperX (hỗ trợ Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "roccat_swarm",
        brand_or_tool: "ROCCAT Swarm",
        category: "Phần mềm Chuột Hãng",
        risk_note: "Phần mềm chuột ROCCAT (hỗ trợ Easy-Shift & Macro)!",
        severity: Severity::Medium,
    },
    MouseAppSignature {
        pattern: "rawaccel",
        brand_or_tool: "RawAccel",
        category: "Tùy biến gia tốc chuột",
        risk_note: "Driver can thiệp đường cong di chuyển chuột (một số giải đấu cấm RawAccel).",
        severity: Severity::Medium,
    },
];

/// Runs complete ZERO-DISK-SCAN live Mouse Software, Virtual Input Driver, and USB/HID Mouse Audit (< 5 ms!)
pub fn run_live_mouse_audit(processes: &[ProcessInfo]) -> MouseAuditReport {
    let started = Instant::now();

    let running_mouse_apps = scan_running_mouse_apps(processes);
    let virtual_input_drivers = scan_virtual_input_drivers();
    let connected_mice = enumerate_connected_mice();

    let total_physical_mice = connected_mice
        .iter()
        .filter(|m| !m.is_virtual && !m.is_hardware_spoof_risk)
        .count();
    let total_virtual_or_spoof_mice = connected_mice
        .iter()
        .filter(|m| m.is_virtual || m.is_hardware_spoof_risk)
        .count();

    let mut warnings = Vec::new();
    if virtual_input_drivers
        .iter()
        .any(|d| d.severity == Severity::Critical)
    {
        warnings.push(
            "NGUY HIỂM: Phát hiện Kernel Driver giả lập chuột/phím (Interception / DD / reWASD) — hay dùng cho Colorbot, Aimbot & No-Recoil!"
                .to_string(),
        );
    }
    if connected_mice.iter().any(|m| m.is_hardware_spoof_risk) {
        warnings.push(
            "NGUY HIỂM: Phát hiện thiết bị chuột phần cứng khả nghi (Arduino / Teensy / Pico / KMBox HID Spoof) đang cắm vào máy!"
                .to_string(),
        );
    }
    if connected_mice.iter().any(|m| m.is_onboard_macro_brand) {
        warnings.push(
            "Lưu ý trọng tài: Máy đang cắm chuột Bloody / A4Tech (hỗ trợ lưu Macro ghìm tâm Core 3/4 trực tiếp trong chip chuột) — hãy dùng ô Test Nhịp Click bên dưới để kiểm tra!"
                .to_string(),
        );
    }
    if total_physical_mice >= 2 {
        warnings.push(format!(
            "Lưu ý: Đang có {} chuột vật lý kết nối cùng lúc (có thể cắm thêm chuột phụ, touchpad hoặc thiết bị chuyển tiếp phần cứng).",
            total_physical_mice
        ));
    }
    if running_mouse_apps
        .iter()
        .any(|a| a.severity == Severity::Critical)
    {
        warnings.push(
            "NGUY HIỂM: Đang có phần mềm Auto-Click / Macro / Giả lập Input chạy trực tiếp trên máy!"
                .to_string(),
        );
    }

    MouseAuditReport {
        scanned_at: Local::now().format("%H:%M:%S %d/%m/%Y").to_string(),
        duration_ms: started.elapsed().as_millis() as u64,
        running_mouse_apps,
        virtual_input_drivers,
        connected_mice,
        total_physical_mice,
        total_virtual_or_spoof_mice,
        warnings,
    }
}

fn scan_running_mouse_apps(processes: &[ProcessInfo]) -> Vec<MouseAppFinding> {
    let mut findings = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();

    for p in processes {
        if p.is_system_process || p.pid <= 4 {
            continue;
        }
        // Build rich search string from running name + path + PE OriginalFilename/ProductName/CompanyName + window titles!
        // Catches mouse/macro apps EVEN IF RENAMED on disk!
        let pe_meta = p
            .pe_identity
            .as_ref()
            .map(|id| {
                format!(
                    "{} {} {} {} {}",
                    id.original_filename,
                    id.internal_name,
                    id.product_name,
                    id.file_description,
                    id.company_name
                )
            })
            .unwrap_or_default();
        let hay = format!(
            "{} {} {} {} {}",
            p.name,
            p.path,
            p.signer_name,
            pe_meta,
            p.window_titles.join(" ")
        )
        .to_lowercase();

        let mut matched_sig: Option<&MouseAppSignature> = None;
        for sig in MOUSE_APP_SIGNATURES {
            if hay.contains(sig.pattern) {
                matched_sig = Some(sig);
                break;
            }
        }

        if let Some(sig) = matched_sig {
            let dedup_key = format!("{}|{}", sig.brand_or_tool, p.name.to_lowercase());
            if seen_keys.insert(dedup_key) {
                let renamed_extra = p
                    .pe_identity
                    .as_ref()
                    .filter(|id| id.is_renamed && !id.original_filename.is_empty())
                    .map(|id| format!(" [BỊ ĐỔI TÊN từ {}!]", id.original_filename))
                    .unwrap_or_default();
                findings.push(MouseAppFinding {
                    pid: p.pid,
                    process_name: p.name.clone(),
                    path: p.path.clone(),
                    brand_or_tool: sig.brand_or_tool.to_string(),
                    category: sig.category.to_string(),
                    risk_note: format!("{}{}", sig.risk_note, renamed_extra),
                    severity: if renamed_extra.is_empty() {
                        sig.severity
                    } else {
                        Severity::Critical
                    },
                });
            }
            continue;
        }

        // Also catch ANY UNSIGNED unknown/custom app whose PE imports mouse/keyboard injection APIs!
        // Skip verified genuine Vietnamese IMEs (EVKey / UniKey / OpenKey / GoTiengViet) that have NO cheat PE traits.
        let is_unsigned = matches!(
            p.signature,
            SignatureStatus::Unsigned | SignatureStatus::InvalidSignature
        );
        let is_legit_ime =
            is_verified_legit_vietnamese_ime(&p.name, p.pe_identity.as_ref(), p.pe_analysis.as_ref());
        if is_unsigned && !is_legit_ime {
            if let Some(ref pe) = p.pe_analysis {
                if pe.capabilities.contains(&PeCapability::InputHookMacro)
                    || pe.capabilities.contains(&PeCapability::ColorbotScreenCapture)
                {
                    let dedup_key = format!("custom_macro|{}", p.path.to_lowercase());
                    if seen_keys.insert(dedup_key) {
                        findings.push(MouseAppFinding {
                            pid: p.pid,
                            process_name: p.name.clone(),
                            path: p.path.clone(),
                            brand_or_tool: format!("App lạ có hàm giả lập chuột/phím ({})", p.name),
                            category: "Nghi vấn Macro / Colorbot tự viết".to_string(),
                            risk_note: format!(
                                "Ứng dụng chưa ký số có tích hợp API giả lập chuột/phím ({}) — giống Auto-Click / No-Recoil / Colorbot!",
                                pe.matched_apis.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                            ),
                            severity: Severity::Critical,
                        });
                    }
                }
            }
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.brand_or_tool.cmp(&b.brand_or_tool)));
    findings
}

/// Inspects loaded kernel drivers in RAM for virtual mouse/keyboard/macro/aim-assist drivers (0 disk scan!)
fn scan_virtual_input_drivers() -> Vec<MouseDriverFinding> {
    let mut drivers = vec![std::ptr::null_mut::<c_void>(); 1024];
    let mut needed = 0u32;
    let ok = unsafe {
        EnumDeviceDrivers(
            drivers.as_mut_ptr(),
            (drivers.len() * std::mem::size_of::<*mut c_void>()) as u32,
            &mut needed,
        )
        .is_ok()
    };
    if !ok {
        return Vec::new();
    }

    let count = (needed as usize / std::mem::size_of::<*mut c_void>()).min(drivers.len());
    let mut found = Vec::new();

    // Compile-time hashed driver filenames (keeps binary clean!)
    const H_INTERCEPTION_M: u64 = fnv1a_lower(b"mouse.sys");
    const H_INTERCEPTION_K: u64 = fnv1a_lower(b"keyboard.sys");
    const H_VIGEM: u64 = fnv1a_lower(b"vigembus.sys");
    const H_HIDHIDE: u64 = fnv1a_lower(b"hidhide.sys");
    const H_REWASD: u64 = fnv1a_lower(b"rewasd.sys");
    const H_REWASDV: u64 = fnv1a_lower(b"rewasdv.sys");
    const H_VJOY: u64 = fnv1a_lower(b"vjoy.sys");
    const H_RAWACCEL: u64 = fnv1a_lower(b"rawaccel.sys");
    const H_DDHID: u64 = fnv1a_lower(b"ddhid.sys");
    const H_DD64: u64 = fnv1a_lower(b"dd64.sys");
    const H_LGHUB_VB: u64 = fnv1a_lower(b"lghub_virtual_bus.sys");
    const H_LGHUB_JOY: u64 = fnv1a_lower(b"logi_joy_bus_enum.sys");
    const H_RZUDD: u64 = fnv1a_lower(b"rzudd.sys");
    const H_RZPMGR: u64 = fnv1a_lower(b"rzpmgrk.sys");

    for &base in &drivers[..count] {
        if base.is_null() {
            continue;
        }
        let mut buf = [0u16; 512];
        let len = unsafe { GetDeviceDriverFileNameW(base, &mut buf) };
        if len == 0 {
            continue;
        }
        let raw_path = String::from_utf16_lossy(&buf[..len as usize]);
        let path = normalize_drv_path(&raw_path);
        let name = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&raw_path)
            .to_string();
        let h = fnv1a_lower(name.as_bytes());
        let name_l = name.to_lowercase();

        let matched: Option<(&str, &str, Severity)> = match h {
            H_INTERCEPTION_M | H_INTERCEPTION_K => Some((
                "Interception Kernel Input Driver",
                "Driver kernel giả lập chuột/phím cấp hệ thống — công cụ phổ biến nhất của Colorbot, Aimbot & No-Recoil vượt Anti-Cheat!",
                Severity::Critical,
            )),
            H_DDHID | H_DD64 => Some((
                "DD Virtual Mouse/Keyboard Driver",
                "Driver kernel DD chuyên dùng để gửi click/di chuột ảo cho Macro & Bot game!",
                Severity::Critical,
            )),
            H_REWASD | H_REWASDV => Some((
                "reWASD Virtual Input Driver",
                "Driver giả lập tay cầm/chuột ảo của reWASD (thường dùng lấy Aim Assist trên PC)!",
                Severity::Critical,
            )),
            H_VIGEM => Some((
                "ViGEmBus Virtual Gamepad Driver",
                "Driver tạo tay cầm ảo (dùng bởi reWASD, DS4Windows, giả lập Aim Assist).",
                Severity::High,
            )),
            H_HIDHIDE => Some((
                "HidHide Device Cloaking Driver",
                "Driver chuyên ẩn thiết bị chuột/tay cầm thật để giả mạo đầu vào (Input Spoofing)!",
                Severity::High,
            )),
            H_VJOY => Some((
                "vJoy Virtual Joystick Driver",
                "Driver tạo thiết bị điều khiển ảo vJoy.",
                Severity::Medium,
            )),
            H_RAWACCEL => Some((
                "RawAccel Mouse Acceleration Driver",
                "Driver can thiệp đường cong gia tốc chuột ở mức kernel.",
                Severity::Medium,
            )),
            H_LGHUB_VB | H_LGHUB_JOY => Some((
                "Logitech G HUB Virtual Bus",
                "Driver chuột/phím ảo của Logitech G HUB (cho phép chạy Lua Script / Macro ở mức driver).",
                Severity::Medium,
            )),
            H_RZUDD | H_RZPMGR => Some((
                "Razer Synapse Virtual Input Driver",
                "Driver đầu vào ảo của Razer Synapse (hỗ trợ Razer Macro / Turbo Click).",
                Severity::Medium,
            )),
            _ if name_l.starts_with("rzdev_") => Some((
                "Razer Virtual HID Driver",
                "Driver thiết bị ảo của Razer Synapse.",
                Severity::Info,
            )),
            _ => None,
        };

        if let Some((label, detail, severity)) = matched {
            found.push(MouseDriverFinding {
                name,
                path,
                label: label.to_string(),
                detail: detail.to_string(),
                severity,
            });
        }
    }

    found.sort_by(|a, b| b.severity.cmp(&a.severity));
    found
}

/// Enumerates ALL live physical & virtual mice via Win32 Raw Input API (< 1ms, 0 disk scan!)
fn enumerate_connected_mice() -> Vec<ConnectedMouseDevice> {
    let mut num_devices = 0u32;
    let struct_size = std::mem::size_of::<RAWINPUTDEVICELIST>() as u32;
    unsafe {
        if GetRawInputDeviceList(None, &mut num_devices, struct_size) != 0 || num_devices == 0 {
            return Vec::new();
        }
        let mut list = vec![RAWINPUTDEVICELIST::default(); num_devices as usize];
        let count = GetRawInputDeviceList(Some(list.as_mut_ptr()), &mut num_devices, struct_size);
        if count == u32::MAX {
            return Vec::new();
        }

        let mut mice = Vec::new();
        let mut seen_paths = HashSet::new();

        for dev in &list[..(count as usize).min(list.len())] {
            if dev.dwType != RIM_TYPEMOUSE {
                continue;
            }

            // Get device path string (contains VID_xxxx&PID_xxxx or ROOT\...)
            let mut name_len = 0u32;
            let _ = GetRawInputDeviceInfoW(dev.hDevice, RIDI_DEVICENAME, None, &mut name_len);
            let dev_path = if name_len > 0 && name_len < 1024 {
                let mut buf = vec![0u16; name_len as usize];
                let r = GetRawInputDeviceInfoW(
                    dev.hDevice,
                    RIDI_DEVICENAME,
                    Some(buf.as_mut_ptr() as *mut c_void),
                    &mut name_len,
                );
                if r != u32::MAX {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    String::from_utf16_lossy(&buf[..end])
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            if dev_path.is_empty() || !seen_paths.insert(dev_path.to_lowercase()) {
                continue;
            }

            // Get button count & sample rate
            let mut info = RID_DEVICE_INFO {
                cbSize: std::mem::size_of::<RID_DEVICE_INFO>() as u32,
                ..Default::default()
            };
            let mut info_size = info.cbSize;
            let (buttons, rate) = if GetRawInputDeviceInfoW(
                dev.hDevice,
                RIDI_DEVICEINFO,
                Some(&mut info as *mut _ as *mut c_void),
                &mut info_size,
            ) != u32::MAX
            {
                (info.Anonymous.mouse.dwNumberOfButtons, info.Anonymous.mouse.dwSampleRate)
            } else {
                (0, 0)
            };

            mice.push(classify_mouse_device(&dev_path, buttons, rate));
        }

        mice.sort_by(|a, b| b.severity.cmp(&a.severity));
        mice
    }
}

fn classify_mouse_device(dev_path: &str, buttons: u32, sample_rate: u32) -> ConnectedMouseDevice {
    let upper = dev_path.to_uppercase();
    let vid = extract_hex_tag(&upper, "VID_");
    let pid_hex = extract_hex_tag(&upper, "PID_");

    let is_rdp = upper.contains("RDP_MOU") || upper.contains("TERMINALSERVER");
    let is_virtual = !is_rdp
        && (upper.contains("\\ROOT#")
            || upper.contains("VIRTUAL")
            || upper.contains("VHID")
            || upper.contains("REWASD")
            || upper.contains("INTERCEPTION")
            || upper.contains("DDHID")
            || vid == "0000"
            || (vid.is_empty() && !upper.contains("ACPI") && !upper.contains("SYN") && !upper.contains("ELAN") && !upper.contains("I2C")));

    // Check hardware USB cheat/spoof microcontroller VIDs (Arduino / Teensy / Pico / ESP32 / KMBox bridge!)
    let (vendor_name, is_spoof, is_onboard_macro, note, severity) = match vid.as_str() {
        "2341" | "2A03" => (
            "Arduino (Leonardo / Micro HID)",
            true,
            false,
            "CẢNH BÁO CỰC CAO: Thiết bị chuột giả lập từ mạch Arduino — kỹ thuật phổ biến của Hardware Aimbot / Colorbot / Recoil!",
            Severity::Critical,
        ),
        "16C0" => (
            "Teensy / V-USB Microcontroller",
            true,
            false,
            "CẢNH BÁO CỰC CAO: Chuột HID từ vi điều khiển Teensy/V-USB (nghi vấn Hardware Aimbot/Macro)!",
            Severity::Critical,
        ),
        "2E8A" => (
            "Raspberry Pi Pico (RP2040)",
            true,
            false,
            "CẢNH BÁO CỰC CAO: Chuột HID từ mạch Raspberry Pi Pico (thường dùng làm Hardware Macro / KMBox DIY)!",
            Severity::Critical,
        ),
        "303A" => (
            "ESP32-S2/S3 USB HID",
            true,
            false,
            "CẢNH BÁO: Chuột HID từ vi điều khiển ESP32!",
            Severity::Critical,
        ),
        "09DA" => (
            "A4Tech / Bloody Gaming Mouse",
            false,
            true,
            "Chuột Bloody / A4Tech (có chip nhớ Ultra Core 3/4 hỗ trợ lưu Macro ghìm tâm trực tiếp trên chuột!).",
            Severity::High,
        ),
        "046D" => (
            "Logitech",
            false,
            false,
            "Chuột Logitech (hỗ trợ Onboard Memory & G HUB Lua Script nếu cài phần mềm).",
            Severity::Clean,
        ),
        "1532" => (
            "Razer",
            false,
            false,
            "Chuột Razer (hỗ trợ Razer Synapse Macro nếu cài phần mềm).",
            Severity::Clean,
        ),
        "1038" => ("SteelSeries", false, false, "Chuột SteelSeries.", Severity::Clean),
        "1B1C" => ("Corsair", false, false, "Chuột Corsair.", Severity::Clean),
        "0B05" => ("ASUS ROG", false, false, "Chuột ASUS ROG.", Severity::Clean),
        "03F0" => ("HyperX / HP", false, false, "Chuột HyperX.", Severity::Clean),
        "320F" => ("Glorious", false, false, "Chuột Glorious (hỗ trợ chỉnh Debounce 0ms / Double-Click).", Severity::Clean),
        "258A" | "3554" | "373B" => (
            "Gaming Mouse OEM (VXE / ATK / Attack Shark / Darmoshark / Ajazz / MCHOSE)",
            false,
            false,
            "Chuột Gaming (chip SinoWealth/Compx — có thể lưu macro qua web/app hãng).",
            Severity::Clean,
        ),
        "04D9" => ("Holtek OEM (Fantech / Redragon / DareU)", false, false, "Chuột Gaming OEM.", Severity::Clean),
        "24AE" => ("Rapoo", false, false, "Chuột Rapoo.", Severity::Clean),
        "045E" => ("Microsoft", false, false, "Chuột Microsoft chuẩn.", Severity::Clean),
        "1EA7" => ("Sharkoon / Gaming OEM", false, false, "Chuột Gaming OEM.", Severity::Clean),
        _ if is_rdp => (
            "Remote Desktop Mouse",
            false,
            false,
            "Chuột điều khiển từ xa (Remote Desktop).",
            Severity::Info,
        ),
        _ if is_virtual => (
            "Thiết bị Chuột Ảo (Virtual HID)",
            false,
            false,
            "Chuột ảo tạo bởi Driver phần mềm (thường xuất hiện khi bật G HUB / Synapse / reWASD / Interception / Macro)!",
            Severity::High,
        ),
        _ if upper.contains("ACPI") || upper.contains("SYN") || upper.contains("ELAN") || upper.contains("I2C") => (
            "Touchpad Laptop",
            false,
            false,
            "Bàn di chuột tích hợp của laptop.",
            Severity::Clean,
        ),
        _ => (
            if vid.is_empty() { "Chuột HID chuẩn" } else { "Chuột USB HID" },
            false,
            false,
            "Thiết bị chuột vật lý tiêu chuẩn.",
            Severity::Clean,
        ),
    };

    ConnectedMouseDevice {
        device_path: dev_path.to_string(),
        vid,
        pid_hex,
        vendor_name: vendor_name.to_string(),
        button_count: buttons,
        sample_rate,
        is_virtual,
        is_hardware_spoof_risk: is_spoof,
        is_onboard_macro_brand: is_onboard_macro,
        note: note.to_string(),
        severity,
    }
}

fn extract_hex_tag(upper: &str, prefix: &str) -> String {
    if let Some(pos) = upper.find(prefix) {
        let rest = &upper[pos + prefix.len()..];
        let hex: String = rest
            .chars()
            .take(4)
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if hex.len() == 4 {
            return hex;
        }
    }
    String::new()
}

fn normalize_drv_path(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.starts_with("\\systemroot\\") {
        format!("C:\\Windows\\{}", &raw[12..])
    } else if lower.starts_with("\\??\\") {
        raw[4..].to_string()
    } else if lower.starts_with("system32\\") {
        format!("C:\\Windows\\{}", raw)
    } else {
        raw.to_string()
    }
}
