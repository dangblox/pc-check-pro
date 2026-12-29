use crate::models::{
    PeCapability, PeIdentity, ProcessDiff, ProcessInfo, RiskFlag, ScanSnapshot, Severity,
    SignatureStatus, WindowInfo,
};
use crate::pe_analyzer;
use crate::pe_assets;
use crate::win_api::{
    self, enumerate_all_windows, get_cached_signature_only, get_cached_signer_only,
    get_virtual_screen_rect, is_elevated_admin, is_file_hidden_attr, query_process_basics,
};
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::GetCurrentProcessId;

const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "cheat",
    "cheatengine",
    "hack",
    "aimbot",
    "wallhack",
    "triggerbot",
    "killaura",
    "autoclick",
    "auto-click",
    "auto_click",
    "tinytask",
    "injector",
    "extremeinjector",
    "xenos",
    "spoofer",
    "hwid",
    "bypass",
    "norecoil",
    "no-recoil",
    "recoil",
    "x64dbg",
    "x32dbg",
    "ollydbg",
    "processhacker",
    "systeminformer",
    "vape",
    "wurst",
    "meteor",
    "doomsday",
    "slinky",
    "jjsploit",
    "solara",
    "xeno",
    "fluxus",
    "krnl",
    "synapse",
    "celery",
    "velocity",
    "argon",
    "ronix",
    "codex",
    "arceus",
    "celex",
    "dx9ware",
    "aimmy",
    "nezur",
    "valex",
    "cryptic",
    "zorara",
    "matcha",
    "tovek",
    "xabong",
    "newui",
    "executor",
    "autohotkey",
    "macro",
    "esp overlay",
    "esplayer",
    "espwindow",
    "overlaywindow",
    "external overlay",
    "rewritemem",
    "memedit",
    "artmoney",
    "wemod",
    "trainer",
    "silentaim",
    "colorbot",
    "pixelbot",
    "dma",
    "skript",
    "horion",
    "lunarcheat",
    "vanguardbypass",
    "acbypass",
];

const FALSE_POSITIVE_WORDS: &[&str] = &[
    "downloader",
    "bootloader",
    "nvcontainer",
    "preloader",
    "nvidia",
    "directx",
    "pc-check",
    "pc_check",
    "pc checker",
    "microsoft",
    "windowsdefender",
    "steamwebhelper",
    "ntoskrnl",
    "dxgkrnl",
    "krnl386",
    "dismhost",
];

const SPOOFABLE_WINDOWS_PROCS: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "dwm.exe",
    "explorer.exe",
    "conhost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "spoolsv.exe",
    "smss.exe",
];

const SPOOFABLE_POPULAR_APPS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "opera.exe",
    "brave.exe",
    "discord.exe",
    "steam.exe",
    "spotify.exe",
    "obs64.exe",
    "notepad.exe",
    "calc.exe",
    "telegram.exe",
    "zalo.exe",
    "nvidia share.exe",
    "nvcontainer.exe",
];

const SYSTEM_PROCESS_NAMES: &[&str] = &[
    "[system process]",
    "system",
    "registry",
    "memcompression",
    "secure system",
    "lsaiso.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "searchhost.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "audiodg.exe",
    "wmiprvse.exe",
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "dwm.exe",
    "explorer.exe",
    "conhost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "spoolsv.exe",
    "smss.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "lockapp.exe",
    "widgetservice.exe",
    "widgets.exe",
    "phoneexperiencehost.exe",
    "backgroundtaskhost.exe",
    "wudfhost.exe",
    "dasHost.exe",
    "dashost.exe",
    "aggregatorhost.exe",
    "moUsoCoreWorker.exe",
    "mousocoreworker.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
];

const SYSTEM_WINDOW_HELPER_NAMES: &[&str] = &[
    "default ime",
    "dde server window",
    "gdi+ window",
    "broadcasteventwindow",
    "media context notification window",
    "system resource notify window",
    "cicero",
    "hidden fax window",
    "program manager",
    "windows input experience",
    "msctfime ui",
    "nvcontainerwindowclass",
    "task switcher",
];

const KNOWN_GAME_PROCS: &[&str] = &[
    "valorant-win64-shipping.exe",
    "valorant.exe",
    "cs2.exe",
    "csgo.exe",
    "robloxplayerbeta.exe",
    "gta5.exe",
    "fivem_gtaprocess.exe",
    "fivem.exe",
    "tslgame.exe",
    "r5apex.exe",
    "fortniteclient-win64-shipping.exe",
    "league of legends.exe",
    "overwatch.exe",
    "dota2.exe",
    "rustclient.exe",
    "genshinimpact.exe",
    "escapefromtarkov.exe",
    "cod.exe",
    "naraka.exe",
    "crossfire.exe",
    "fc24.exe",
    "fc25.exe",
    "fifa23.exe",
    "deltaforce",
    "marvel-win64-shipping.exe",
    "hd-player.exe",
    "dnplayer.exe",
    "javaw.exe",
    "minecraft.windows.exe",
    "rainbow six.exe",
    "rainbowsix.exe",
    "deadbydaylight",
    "destiny2.exe",
    "warframe",
    "wotblitz.exe",
    "worldoftanks.exe",
    "freefire",
];

pub fn match_suspicious_keyword(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    if FALSE_POSITIVE_WORDS.iter().any(|fp| lower.contains(fp)) {
        // Still allow explicit critical words even if path has e.g. "downloads"
        for kw in ["cheatengine", "aimbot", "wallhack", "triggerbot", "killaura", "extremeinjector", "xenos"] {
            if lower.contains(kw) {
                return Some(kw);
            }
        }
        return None;
    }
    for &kw in SUSPICIOUS_KEYWORDS {
        if lower.contains(kw) {
            return Some(kw);
        }
    }
    None
}

pub fn is_system_process_name(name: &str) -> bool {
    let n = name.to_lowercase();
    SYSTEM_PROCESS_NAMES.iter().any(|&s| s == n)
}

pub fn is_known_windows_system_path(path: &str) -> bool {
    let p = path.to_lowercase();
    p.starts_with("c:\\windows\\system32\\")
        || p.starts_with("c:\\windows\\syswow64\\")
        || p.starts_with("c:\\windows\\systemapps\\")
        || p.starts_with("c:\\windows\\servicing\\")
        || p.starts_with("c:\\windows\\winsxs\\")
        || p.starts_with("c:\\windows\\immersivecontrolpanel\\")
        || p == "c:\\windows\\explorer.exe"
}

pub fn is_game_process_name(name: &str) -> bool {
    let n = name.to_lowercase();
    KNOWN_GAME_PROCS.iter().any(|&g| n == g || n.contains(g))
}

fn is_system_helper_window(title: &str, class_name: &str) -> bool {
    let tl = title.to_lowercase();
    let cl = class_name.to_lowercase();
    SYSTEM_WINDOW_HELPER_NAMES
        .iter()
        .any(|&h| tl.contains(h) || cl.contains(h))
        || cl == "ime"
        || cl == "msctfime ui"
        || cl == "tooltips_class32"
        || cl == "shell_traywnd"
        || cl == "progman"
        || cl == "workerw"
}

fn is_suspicious_directory(path: &str) -> Option<(&'static str, u32, Severity)> {
    let p = path.to_lowercase();
    if p.contains("\\$recycle.bin\\") {
        return Some(("Chạy trực tiếp từ Thùng rác ($Recycle.Bin)!", 45, Severity::Critical));
    }
    if p.contains("\\appdata\\local\\temp\\") || p.contains("\\windows\\temp\\") || p.contains("\\temp\\") {
        return Some(("Chạy từ thư mục tạm (%TEMP%).", 24, Severity::Medium));
    }
    if p.contains("\\downloads\\") {
        return Some(("Chạy trực tiếp từ thư mục Downloads.", 16, Severity::Medium));
    }
    if p.contains("\\users\\public\\") {
        return Some(("Chạy từ thư mục công cộng (Users\\Public).", 22, Severity::Medium));
    }
    if p.contains("\\appdata\\roaming\\")
        && !p.contains("\\microsoft\\")
        && !p.contains("\\discord\\")
        && !p.contains("\\spotify\\")
        && !p.contains("\\telegram")
    {
        return Some(("Chạy từ AppData\\Roaming.", 10, Severity::Info));
    }
    None
}

/// Fast incremental live scan (typically 2-8ms on cached signatures/PE — zero game FPS drop!)
/// `analyze_pe_inline`: if true, analyzes PE capabilities (cached!) for newly discovered non-system processes.
pub fn scan_live_system(analyze_pe_inline: bool) -> ScanSnapshot {
    let started = Instant::now();
    let is_admin = is_elevated_admin();
    let virtual_screen = get_virtual_screen_rect();
    let current_pid = unsafe { GetCurrentProcessId() };

    // 1. Snapshot all processes via Toolhelp32 (fast single syscall)
    let raw_procs = enumerate_raw_processes();

    // 2. Snapshot all windows via EnumWindows
    let raw_windows = enumerate_all_windows();

    // Index process names & paths first
    struct BasicProc {
        pid: u32,
        ppid: u32,
        name: String,
        path: String,
        path_accessible: bool,
        file_exists: bool,
        file_is_hidden_attr: bool,
        memory_mb: f64,
        start_time: String,
        start_timestamp: u64,
        is_system: bool,
        is_game: bool,
        signature: SignatureStatus,
        signer_name: String,
        pe_analysis: Option<crate::models::PeAnalysis>,
        pe_identity: Option<PeIdentity>,
    }

    let mut basics_map: HashMap<u32, BasicProc> = HashMap::with_capacity(raw_procs.len());
    let mut game_detected: Option<String> = None;

    for (pid, ppid, name) in raw_procs {
        let (path_opt, memory_mb, start_ts, start_time) = query_process_basics(pid);
        let path_accessible = path_opt.is_some();
        let path = path_opt.unwrap_or_default();
        let file_exists = if !path.is_empty() {
            Path::new(&path).exists()
        } else {
            true
        };
        let file_is_hidden_attr = if !path.is_empty() && file_exists {
            is_file_hidden_attr(&path)
        } else {
            false
        };

        let is_sys_name = is_system_process_name(&name);
        let is_sys_path = is_known_windows_system_path(&path);
        let is_spoofed = SPOOFABLE_WINDOWS_PROCS
            .iter()
            .any(|&s| s.eq_ignore_ascii_case(&name))
            && path_accessible
            && !is_sys_path;

        let is_system = (is_sys_name || is_sys_path) && !is_spoofed;
        let is_game = !is_system && is_game_process_name(&name);
        if is_game && game_detected.is_none() {
            game_detected = Some(name.clone());
        }

        // Fast non-blocking signature lookup (uses cache; background thread fills Pending entries)
        let signature = if is_system && is_sys_path {
            SignatureStatus::SignedValid
        } else if !path_accessible {
            SignatureStatus::AccessDenied
        } else if !file_exists {
            SignatureStatus::FileMissing
        } else {
            get_cached_signature_only(&path).unwrap_or(SignatureStatus::Pending)
        };

        let pe_analysis = if !is_system
            && pid != current_pid
            && file_exists
            && !path.is_empty()
        {
            if analyze_pe_inline {
                Some(pe_analyzer::analyze_file_cached(&path))
            } else {
                pe_analyzer::get_cached_pe_only(&path)
            }
        } else {
            None
        };

        let pe_identity = if !is_system && pid != current_pid && file_exists && !path.is_empty() {
            if analyze_pe_inline {
                Some(pe_assets::extract_identity_and_main_icon_cached(&path).0)
            } else {
                pe_assets::get_cached_identity_only(&path)
            }
        } else {
            None
        };

        let signer_name = if is_system && is_sys_path {
            "Microsoft Windows".to_string()
        } else if !path.is_empty() && file_exists {
            get_cached_signer_only(&path).unwrap_or_default()
        } else {
            String::new()
        };

        basics_map.insert(
            pid,
            BasicProc {
                pid,
                ppid,
                name,
                path,
                path_accessible,
                file_exists,
                file_is_hidden_attr,
                memory_mb,
                start_time,
                start_timestamp: start_ts,
                is_system,
                is_game,
                signature,
                signer_name,
                pe_analysis,
                pe_identity,
            },
        );
    }

    // 3. Classify all windows and map them to owning PIDs
    let mut windows: Vec<WindowInfo> = Vec::with_capacity(raw_windows.len());
    let mut proc_win_stats: HashMap<u32, (usize, usize, usize, usize, Vec<String>, Vec<RiskFlag>)> =
        HashMap::new();

    for rw in raw_windows {
        let width = (rw.rect[2] - rw.rect[0]).max(0);
        let height = (rw.rect[3] - rw.rect[1]).max(0);
        let is_offscreen = rw.is_visible
            && !rw.is_minimized
            && width >= 50
            && height >= 50
            && (rw.rect[2] <= virtual_screen[0]
                || rw.rect[0] >= virtual_screen[2]
                || rw.rect[3] <= virtual_screen[1]
                || rw.rect[1] >= virtual_screen[3]);
        let is_zero_alpha = rw.is_visible && rw.is_layered && rw.alpha <= 5;
        let is_stream_proof = rw.display_affinity != 0; // WDA_MONITOR (1) or WDA_EXCLUDEFROMCAPTURE (0x11)
        let is_suspicious_overlay = rw.is_visible
            && rw.is_topmost
            && rw.is_layered
            && rw.is_transparent_clickthrough
            && width >= 100
            && height >= 100;

        let is_sys_helper = is_system_helper_window(&rw.title, &rw.class_name);
        let owner = basics_map.get(&rw.pid);
        let proc_name = owner.map(|o| o.name.clone()).unwrap_or_default();
        let proc_path = owner.map(|o| o.path.clone()).unwrap_or_default();
        let is_sys_proc = owner.map(|o| o.is_system).unwrap_or(false);

        let mut wflags: Vec<RiskFlag> = Vec::new();
        let mut wscore = 0u32;

        if !is_sys_proc && !is_sys_helper && rw.pid != current_pid {
            if is_stream_proof {
                wscore += 55;
                wflags.push(RiskFlag {
                    label: "CHỐNG QUAY MÀN HÌNH (Stream-Proof)".to_string(),
                    detail: format!(
                        "Cửa sổ bật DisplayAffinity=0x{:X} (WDA_EXCLUDEFROMCAPTURE/WDA_MONITOR) để ẩn khỏi OBS/Discord screenshare!",
                        rw.display_affinity
                    ),
                    severity: Severity::Critical,
                    score: 55,
                });
            }
            if is_suspicious_overlay {
                let s = if rw.is_tool_window { 45 } else { 30 };
                wscore += s;
                wflags.push(RiskFlag {
                    label: if rw.is_tool_window {
                        "Overlay trong suốt ẩn Taskbar (ESP / Wallhack)".to_string()
                    } else {
                        "Overlay trong suốt đè màn hình".to_string()
                    },
                    detail: format!(
                        "Cửa sổ Layered + Click-through + Topmost ({}x{}) — kỹ thuật Overlay ESP/Hack đè màn hình.",
                        width, height
                    ),
                    severity: if rw.is_tool_window {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    score: s,
                });
            }
            if is_zero_alpha {
                wscore += 35;
                wflags.push(RiskFlag {
                    label: "Cửa sổ tàng hình (Độ mờ Alpha ≈ 0)".to_string(),
                    detail: format!(
                        "Cửa sổ vẫn mở nhưng độ trong suốt đặt về {} để không nhìn thấy.",
                        rw.alpha
                    ),
                    severity: Severity::High,
                    score: 35,
                });
            }
            if is_offscreen {
                wscore += 30;
                wflags.push(RiskFlag {
                    label: "Giấu cửa sổ ra ngoài màn hình".to_string(),
                    detail: format!(
                        "Tọa độ cửa sổ [{}, {}, {}, {}] nằm ngoài vùng hiển thị màn hình.",
                        rw.rect[0], rw.rect[1], rw.rect[2], rw.rect[3]
                    ),
                    severity: Severity::High,
                    score: 30,
                });
            }
            if (!rw.is_visible || rw.is_cloaked) && (width >= 100 && height >= 60 || !rw.title.is_empty()) {
                let lbl = if rw.is_cloaked {
                    "Cửa sổ bị Cloaked (Ẩn bởi DWM)"
                } else {
                    "Cửa sổ đang bị ẩn (SW_HIDE)"
                };
                wscore += 12;
                wflags.push(RiskFlag {
                    label: lbl.to_string(),
                    detail: format!(
                        "Ứng dụng ngoài hệ thống có cửa sổ ẩn (Class: {}, Kích thước: {}x{}).",
                        rw.class_name, width, height
                    ),
                    severity: Severity::Info,
                    score: 12,
                });
            }

            // Title/Class keyword check
            let combined = format!("{} {}", rw.title, rw.class_name);
            if let Some(kw) = match_suspicious_keyword(&combined) {
                wscore += 45;
                wflags.push(RiskFlag {
                    label: format!("Tiêu đề / Class cửa sổ chứa từ khóa nghi vấn ('{}')", kw),
                    detail: format!("Tiêu đề: '{}' | Class: '{}'", rw.title, rw.class_name),
                    severity: Severity::Critical,
                    score: 45,
                });
            }
        }

        // Update owner stats
        let stat = proc_win_stats.entry(rw.pid).or_default();
        if rw.is_visible && !rw.is_cloaked && !is_zero_alpha && !is_offscreen && (width > 10 && height > 10) {
            stat.0 += 1;
        } else if !is_sys_helper && (width >= 80 && height >= 40 || !rw.title.is_empty()) {
            stat.1 += 1;
        }
        if is_suspicious_overlay {
            stat.2 += 1;
        }
        if is_stream_proof {
            stat.3 += 1;
        }
        if !rw.title.is_empty() && stat.4.len() < 6 && !stat.4.contains(&rw.title) {
            stat.4.push(rw.title.clone());
        }
        for wf in &wflags {
            if wf.severity >= Severity::Medium && stat.5.len() < 8 {
                stat.5.push(wf.clone());
            }
        }

        windows.push(WindowInfo {
            hwnd: rw.hwnd,
            pid: rw.pid,
            process_name: proc_name,
            process_path: proc_path,
            title: rw.title,
            class_name: rw.class_name,
            is_visible: rw.is_visible,
            is_minimized: rw.is_minimized,
            is_cloaked: rw.is_cloaked,
            cloaked_reason: rw.cloaked_reason,
            is_topmost: rw.is_topmost,
            is_layered: rw.is_layered,
            is_transparent_clickthrough: rw.is_transparent_clickthrough,
            is_tool_window: rw.is_tool_window,
            alpha: rw.alpha,
            display_affinity: rw.display_affinity,
            rect: rw.rect,
            width,
            height,
            is_offscreen,
            is_zero_alpha,
            is_stream_proof,
            is_suspicious_overlay,
            is_system_helper: is_sys_helper,
            is_system_process: is_sys_proc,
            flags: wflags,
            risk_score: wscore.min(100),
        });
    }

    // 4. Build final ProcessInfo list with full risk scoring
    let mut processes: Vec<ProcessInfo> = Vec::with_capacity(basics_map.len());
    let mut hidden_background_apps = 0usize;
    let mut high_risk_count = 0usize;
    let mut overlay_count = 0usize;
    let mut stream_proof_count = 0usize;
    let mut deleted_exe_count = 0usize;
    let mut memory_rewrite_count = 0usize;
    let mut renamed_app_count = 0usize;

    for (_, b) in basics_map {
        let (vis_c, hid_c, ovl_c, sp_c, titles, win_flags) = proc_win_stats
            .remove(&b.pid)
            .unwrap_or((0, 0, 0, 0, Vec::new(), Vec::new()));

        let mut flags: Vec<RiskFlag> = Vec::new();
        let mut score = 0u32;

        if b.pid != current_pid {
            // Spoofing Windows system process
            if SPOOFABLE_WINDOWS_PROCS
                .iter()
                .any(|&s| s.eq_ignore_ascii_case(&b.name))
                && b.path_accessible
                && !is_known_windows_system_path(&b.path)
            {
                score += 80;
                flags.push(RiskFlag {
                    label: "Giả mạo tiến trình hệ thống Windows!".to_string(),
                    detail: format!("Tiến trình mang tên {} nhưng chạy từ vị trí lạ: {}", b.name, b.path),
                    severity: Severity::Critical,
                    score: 80,
                });
            }

            // Deleted executable while running (Self-Destruct hack!)
            if b.path_accessible && !b.file_exists && !b.path.is_empty() {
                score += 75;
                deleted_exe_count += 1;
                flags.push(RiskFlag {
                    label: "File .exe đã bị xóa khi đang chạy!".to_string(),
                    detail: format!(
                        "Tiến trình vẫn đang chạy trong RAM nhưng file gốc không còn trên ổ đĩa ({}). Rất giống kỹ thuật Self-Destruct của hack!",
                        b.path
                    ),
                    severity: Severity::Critical,
                    score: 75,
                });
            }

            if !b.is_system {
                // Hidden attribute on executable
                if b.file_is_hidden_attr {
                    score += 25;
                    flags.push(RiskFlag {
                        label: "File chạy bị đặt thuộc tính Ẩn (Hidden)".to_string(),
                        detail: "File .exe được ẩn bằng thuộc tính FILE_ATTRIBUTE_HIDDEN.".to_string(),
                        severity: Severity::High,
                        score: 25,
                    });
                }

                // Suspicious directory
                if let Some((reason, s, sev)) = is_suspicious_directory(&b.path) {
                    score += s;
                    flags.push(RiskFlag {
                        label: "Chạy từ thư mục đáng ngờ".to_string(),
                        detail: reason.to_string(),
                        severity: sev,
                        score: s,
                    });
                }

                // Name/Path keyword check
                let name_and_path = format!("{} {}", b.name, b.path);
                if let Some(kw) = match_suspicious_keyword(&name_and_path) {
                    score += 55;
                    flags.push(RiskFlag {
                        label: format!("Từ khóa nghi vấn Hack/Macro ('{}')", kw),
                        detail: format!(
                            "Tên hoặc đường dẫn chứa từ khóa thường gặp ở hack/macro/injector: '{}'",
                            kw
                        ),
                        severity: Severity::Critical,
                        score: 55,
                    });
                }

                // DEEP RENAME / MASQUERADE / PDB / VERSION-INFO IDENTITY CHECK!
                let is_confirmed_unsigned = matches!(
                    b.signature,
                    SignatureStatus::Unsigned | SignatureStatus::InvalidSignature
                );

                // Fake popular app masquerade (e.g. renamed cheat to chrome.exe / discord.exe / notepad.exe without valid signature!)
                if is_confirmed_unsigned
                    && SPOOFABLE_POPULAR_APPS
                        .iter()
                        .any(|&s| s.eq_ignore_ascii_case(&b.name))
                {
                    score += 70;
                    flags.push(RiskFlag {
                        label: format!("GIẢ MẠO ỨNG DỤNG PHỔ BIẾN ({})!", b.name),
                        detail: format!(
                            "File mang tên '{}' nhưng KHÔNG CÓ CHỮ KÝ SỐ hợp lệ của nhà phát hành — rất giống file hack đổi tên giả dạng!",
                            b.name
                        ),
                        severity: Severity::Critical,
                        score: 70,
                    });
                }

                if let Some(ref id) = b.pe_identity {
                    // Check if OriginalFilename inside PE differs from running filename!
                    if id.is_renamed {
                        renamed_app_count += 1;
                        let s = if is_confirmed_unsigned { 55 } else { 28 };
                        score += s;
                        flags.push(RiskFlag {
                            label: format!("FILE ĐÃ BỊ ĐỔI TÊN! (Tên gốc: {})", id.original_filename),
                            detail: format!(
                                "Tên đang chạy là '{}' nhưng tên gốc nhúng trong PE là '{}'{}!",
                                b.name,
                                id.original_filename,
                                if id.product_name.is_empty() {
                                    String::new()
                                } else {
                                    format!(" (Sản phẩm: {})", id.product_name)
                                }
                            ),
                            severity: if is_confirmed_unsigned { Severity::Critical } else { Severity::High },
                            score: s,
                        });
                    }

                    // Check suspicious keywords hidden inside PE VersionInfo / PDB debug path / Manifest!
                    let meta_blob = format!(
                        "{} {} {} {} {} {} {}",
                        id.original_filename,
                        id.internal_name,
                        id.product_name,
                        id.file_description,
                        id.manifest_name,
                        id.manifest_description,
                        id.pdb_path
                    );
                    if let Some(kw) = match_suspicious_keyword(&meta_blob) {
                        score += 75;
                        let pdb_note = if id.pdb_path.is_empty() {
                            String::new()
                        } else {
                            format!(" | PDB gốc: {}", id.pdb_path)
                        };
                        flags.push(RiskFlag {
                            label: format!("LỘ DANH TÍNH HACK BÊN TRONG FILE ('{}')!", kw),
                            detail: format!(
                                "Metadata/PDB bên trong file hé lộ tên gốc '{}', sản phẩm '{}'{}",
                                id.original_filename, id.product_name, pdb_note
                            ),
                            severity: Severity::Critical,
                            score: 75,
                        });
                    }

                    if is_confirmed_unsigned && id.requests_admin_manifest {
                        score += 12;
                        flags.push(RiskFlag {
                            label: "App chưa ký số nhưng yêu cầu quyền Admin".to_string(),
                            detail: "Manifest của file yêu cầu chạy với quyền Administrator (requireAdministrator) trong khi không có chữ ký số.".to_string(),
                            severity: Severity::Medium,
                            score: 12,
                        });
                    }
                }

                // Signature status
                match b.signature {
                    SignatureStatus::Unsigned => {
                        score += 18;
                        flags.push(RiskFlag {
                            label: "Chưa ký số (Unsigned)".to_string(),
                            detail: "Ứng dụng không có chữ ký số xác thực từ nhà phát hành.".to_string(),
                            severity: Severity::Medium,
                            score: 18,
                        });
                    }
                    SignatureStatus::InvalidSignature => {
                        score += 55;
                        flags.push(RiskFlag {
                            label: "Chữ ký số bị giả mạo / lỗi".to_string(),
                            detail: "File thực thi có chữ ký số không hợp lệ hoặc đã bị sửa đổi (patch)!".to_string(),
                            severity: Severity::Critical,
                            score: 55,
                        });
                    }
                    _ => {}
                }

                // DEEP PE CAPABILITY DETECTION (catches RENAMED memory-rewriters / injectors / cheats!)
                if let Some(ref pe) = b.pe_analysis {
                    let is_confirmed_unsigned = matches!(
                        b.signature,
                        SignatureStatus::Unsigned | SignatureStatus::InvalidSignature
                    );
                    let is_signed_valid = matches!(b.signature, SignatureStatus::SignedValid);

                    if pe.has_memory_rewrite() && is_confirmed_unsigned {
                        memory_rewrite_count += 1;
                    }

                    if pe.is_pe && pe.is_suspicious() {
                        // Never spam legit signed apps (Chrome/Edge/Steam/Discord) for sandbox APIs!
                        // Flag signed apps ONLY if they literally embed GameHackStrings or BYOVD strings.
                        let allow_flag = if is_confirmed_unsigned {
                            true
                        } else if is_signed_valid {
                            pe.capabilities.contains(&PeCapability::GameHackStrings)
                                || pe.capabilities.contains(&PeCapability::DriverLoadByovd)
                        } else {
                            // Pending signature: only flag explicit game-hack strings until sig finishes (~100ms)
                            pe.capabilities.contains(&PeCapability::GameHackStrings)
                        };

                        if allow_flag {
                            let add_score = if is_confirmed_unsigned {
                                pe.risk_score.min(75)
                            } else {
                                (pe.risk_score / 2).min(45)
                            };
                            score += add_score;
                            let sev = if is_confirmed_unsigned && (pe.has_memory_rewrite() || pe.risk_score >= 60) {
                                Severity::Critical
                            } else if add_score >= 35 {
                                Severity::High
                            } else {
                                Severity::Medium
                            };
                            let api_note = if pe.matched_apis.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    " [API: {}]",
                                    pe.matched_apis
                                        .iter()
                                        .take(5)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            };
                            let str_note = if pe.matched_strings.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    " [Chuỗi: {}]",
                                    pe.matched_strings
                                        .iter()
                                        .take(4)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            };
                            flags.push(RiskFlag {
                                label: if pe.has_memory_rewrite() {
                                    "PHÁT HIỆN KHẢ NĂNG GHI/SỬA RAM (Memory Rewrite / Inject)".to_string()
                                } else {
                                    "Phân tích PE sâu phát hiện dấu hiệu Hack".to_string()
                                },
                                detail: format!("{}{}{}", pe.summary, api_note, str_note),
                                severity: sev,
                                score: add_score,
                            });
                        }
                    }

                    // Small .exe loading huge RAM payload (Loader / Packer heuristic)
                    if pe.file_size > 0 && pe.file_size < 400 * 1024 && b.memory_mb > 80.0 && is_confirmed_unsigned {
                        score += 20;
                        flags.push(RiskFlag {
                            label: "Nghi vấn Loader / Packer (.exe nhỏ nạp Payload lớn)".to_string(),
                            detail: format!(
                                "File gốc chỉ {} KB nhưng chiếm {:.1} MB RAM.",
                                pe.file_size / 1024,
                                b.memory_mb
                            ),
                            severity: Severity::High,
                            score: 20,
                        });
                    }
                }

                // Background / Headless app detection
                if vis_c == 0 && b.pid > 4 {
                    flags.push(RiskFlag {
                        label: "Chạy ngầm (Không hiện cửa sổ)".to_string(),
                        detail: "Ứng dụng ngoài hệ thống đang chạy nền mà không có cửa sổ hiển thị trên màn hình (khay hệ thống / headless / macro / cheat nền).".to_string(),
                        severity: Severity::Info,
                        score: 8,
                    });
                    score += 8;
                }
            }

            // Merge high/medium window flags into owning process
            for wf in win_flags {
                score += wf.score;
                flags.push(wf);
            }
        }

        let risk_score = score.min(100);
        let max_severity = flags
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Clean);

        let is_background_hidden_app = !b.is_system && (vis_c == 0 || hid_c > 0 || risk_score >= 30);
        if is_background_hidden_app {
            hidden_background_apps += 1;
        }
        if max_severity >= Severity::High {
            high_risk_count += 1;
        }
        if ovl_c > 0 && !b.is_system {
            overlay_count += ovl_c;
        }
        if sp_c > 0 && !b.is_system {
            stream_proof_count += sp_c;
        }

        processes.push(ProcessInfo {
            pid: b.pid,
            ppid: b.ppid,
            name: b.name,
            path: b.path,
            path_accessible: b.path_accessible,
            file_exists: b.file_exists,
            file_is_hidden_attr: b.file_is_hidden_attr,
            memory_mb: b.memory_mb,
            start_time: b.start_time,
            start_timestamp: b.start_timestamp,
            visible_window_count: vis_c,
            hidden_window_count: hid_c,
            overlay_window_count: ovl_c,
            stream_proof_count: sp_c,
            window_titles: titles,
            signature: b.signature,
            signer_name: b.signer_name,
            is_system_process: b.is_system,
            is_game_process: b.is_game,
            is_background_hidden_app,
            pe_analysis: b.pe_analysis,
            pe_identity: b.pe_identity,
            flags,
            risk_score,
            max_severity,
        });
    }

    processes.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then(b.max_severity.cmp(&a.max_severity))
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    windows.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then(a.is_system_process.cmp(&b.is_system_process))
    });

    let hidden_user_windows = windows
        .iter()
        .filter(|w| {
            !w.is_system_process
                && !w.is_system_helper
                && (!w.is_visible
                    || w.is_cloaked
                    || w.is_offscreen
                    || w.is_zero_alpha
                    || w.is_stream_proof
                    || w.is_suspicious_overlay)
        })
        .count();

    let total_processes = processes.len();

    ScanSnapshot {
        scanned_at: Local::now().format("%H:%M:%S %d/%m/%Y").to_string(),
        scan_duration_ms: started.elapsed().as_millis() as u64,
        is_admin,
        virtual_screen,
        processes,
        windows,
        total_processes,
        hidden_background_apps,
        hidden_user_windows,
        high_risk_count,
        overlay_count,
        stream_proof_count,
        deleted_exe_count,
        memory_rewrite_count,
        renamed_app_count,
        game_detected,
    }
}

/// Computes newly opened processes, closed processes, and newly flagged high-risk threats
/// for real-time Discord Webhook notifications!
pub fn diff_snapshots(prev: &ScanSnapshot, curr: &ScanSnapshot) -> ProcessDiff {
    let current_pid = unsafe { GetCurrentProcessId() };

    let prev_keys: HashMap<(u32, u64), &ProcessInfo> = prev
        .processes
        .iter()
        .map(|p| ((p.pid, p.start_timestamp), p))
        .collect();
    let curr_keys: HashSet<(u32, u64)> = curr
        .processes
        .iter()
        .map(|p| (p.pid, p.start_timestamp))
        .collect();

    let mut opened = Vec::new();
    let mut newly_flagged_threats = Vec::new();

    for p in &curr.processes {
        if p.pid == current_pid || p.pid <= 4 {
            continue;
        }
        let key = (p.pid, p.start_timestamp);
        if let Some(old) = prev_keys.get(&key) {
            // Existed before, check if it suddenly escalated to High/Critical (e.g. opened stream-proof overlay or PE/signature finished verifying)
            if old.max_severity < Severity::High && p.max_severity >= Severity::High {
                newly_flagged_threats.push(p.clone());
            }
        } else {
            // Brand new process launched!
            if !p.is_system_process {
                opened.push(p.clone());
            }
            if p.max_severity >= Severity::High {
                newly_flagged_threats.push(p.clone());
            }
        }
    }

    let mut closed = Vec::new();
    for p in &prev.processes {
        if p.pid == current_pid || p.pid <= 4 || p.is_system_process {
            continue;
        }
        let key = (p.pid, p.start_timestamp);
        if !curr_keys.contains(&key) {
            closed.push(p.clone());
        }
    }

    ProcessDiff {
        opened,
        closed,
        newly_flagged_threats,
    }
}

fn enumerate_raw_processes() -> Vec<(u32, u32, String)> {
    let mut list = Vec::with_capacity(256);
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return list;
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
                list.push((pe.th32ProcessID, pe.th32ParentProcessID, name));
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    list
}

pub fn collect_pending_signature_paths(snapshot: &ScanSnapshot) -> Vec<String> {
    let mut set = HashSet::new();
    let mut out = Vec::new();
    for p in &snapshot.processes {
        if !p.path.is_empty()
            && p.file_exists
            && (p.signature == SignatureStatus::Pending
                || (!p.is_system_process && (p.pe_analysis.is_none() || p.pe_identity.is_none())))
        {
            let lower = p.path.to_lowercase();
            if set.insert(lower) {
                out.push(p.path.clone());
            }
        }
    }
    out
}

pub fn verify_paths_batch_low_priority(paths: &[String]) {
    win_api::set_thread_low_priority();
    for (idx, p) in paths.iter().enumerate() {
        let sig = win_api::verify_signature_cached(p);
        if matches!(sig, SignatureStatus::SignedValid) {
            let _ = win_api::extract_signer_name_cached(p);
        }
        if !is_known_windows_system_path(p) {
            let _ = pe_analyzer::analyze_file_cached(p);
            let _ = pe_assets::extract_identity_and_main_icon_cached(p);
        }
        if idx % 3 == 2 {
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
    }
}
