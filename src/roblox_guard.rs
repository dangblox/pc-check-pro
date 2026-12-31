use crate::models::{
    PeAnalysis, PeCapability, PeIdentity, RobloxGuardEvent, RobloxGuardSnapshot, Severity,
    SignatureStatus,
};
use crate::pe_analyzer::{self, fnv1a_lower};
use crate::pe_assets;
use crate::scanner::{is_known_windows_system_path, is_system_process_name, is_verified_legit_vietnamese_ime};
use crate::win_api::{
    self, query_process_basics, set_thread_low_priority, terminate_process_by_pid, to_wide_null,
    verify_signature_cached,
};
use chrono::Local;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, DuplicateHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, OpenProcess, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;

const ACCESS_CREATE_THREAD: u32 = 0x0002;
const ACCESS_VM_OPERATION: u32 = 0x0008;
const ACCESS_VM_READ: u32 = 0x0010;
const ACCESS_VM_WRITE: u32 = 0x0020;
const ACCESS_INJECT_MASK: u32 = ACCESS_CREATE_THREAD | ACCESS_VM_OPERATION | ACCESS_VM_WRITE;

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[repr(C)]
struct SystemHandleTableEntryInfoEx {
    object: usize,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

fn get_nt_query() -> Option<NtQuerySystemInformationFn> {
    unsafe {
        let dll = to_wide_null("ntdll.dll");
        let hmod = GetModuleHandleW(PCWSTR(dll.as_ptr())).ok()?;
        let proc = GetProcAddress(hmod, PCSTR(b"NtQuerySystemInformation\0".as_ptr()))?;
        Some(std::mem::transmute(proc))
    }
}

/// Explicit Roblox Lua Executor & DLL Injector name patterns (matched strictly on unsigned/untrusted processes!)
const ROBLOX_EXECUTOR_PATTERNS: &[&str] = &[
    "solara",
    "xeno",
    "fluxus",
    "jjsploit",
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
    "synapse",
    "krnl",
    "extremeinjector",
    "xenos",
    "cheatengine",
    "kdmapper",
    "processhacker",
    "systeminformer",
    "x64dbg",
    "x32dbg",
    "ollydbg",
    "waveexecutor",
    "seliware",
    "zenithexec",
    "matrixhub",
    "autoparry",
    "aimlock",
    "camlock",
    "awpgg",
    "swift_executor",
    "matcha_exec",
];

/// Trusted signed applications allowed to hold normal handles to Roblox (ONLY honored when SignatureStatus::SignedValid!)
const SIGNED_ROBLOX_COMPANION_ALLOW: &[&str] = &[
    "robloxplayerbeta.exe",
    "robloxplayerlauncher.exe",
    "robloxstudiobeta.exe",
    "robloxcrashhandler.exe",
    "discord.exe",
    "obs64.exe",
    "obs32.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "nvidia",
    "nvcontainer.exe",
    "radeonsoftware.exe",
    "amdrsserv.exe",
    "rtss.exe",
    "msiafterburner.exe",
    "overwolf.exe",
    "medal.exe",
    "gamebar.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "taskmgr.exe",
    "explorer.exe",
    "vgc.exe",
    "vgtray.exe",
    "easyanticheat",
    "beservice.exe",
    "lghub",
    "razer",
    "icue",
    "steelseries",
];

/// Compile-time hashed Roblox Lua executor / injector tokens inside PE binary
fn is_roblox_executor_pe_token(tok: &str) -> bool {
    const HASHES: &[u64] = &[
        fnv1a_lower(b"hookmetamethod"),
        fnv1a_lower(b"fireclickdetector"),
        fnv1a_lower(b"firetouchinterest"),
        fnv1a_lower(b"getgenv"),
        fnv1a_lower(b"manualmap"),
        fnv1a_lower(b"reflectiveloader"),
        fnv1a_lower(b"extremeinjector"),
        fnv1a_lower(b"blackbone"),
        fnv1a_lower(b"cheatengine"),
        fnv1a_lower(b"kdmapper"),
    ];
    HASHES.contains(&fnv1a_lower(tok.as_bytes()))
}

fn is_signed_trusted_companion(name: &str, path: &str, sig: &SignatureStatus) -> bool {
    if !matches!(sig, SignatureStatus::SignedValid) {
        return false;
    }
    let nl = name.to_lowercase();
    let pl = path.to_lowercase();
    is_known_windows_system_path(&pl)
        || SIGNED_ROBLOX_COMPANION_ALLOW
            .iter()
            .any(|&a| nl == a || nl.contains(a))
}

/// High-confidence classification: determines whether an external process should be IMMEDIATELY blocked & terminated
/// while `RobloxPlayerBeta.exe` is running.
/// NEVER blocks validly signed legitimate apps or verified Vietnamese IMEs (`EVKey`/`UniKey`).
pub fn classify_roblox_attacker(
    proc_name: &str,
    proc_path: &str,
    sig: &SignatureStatus,
    pe_id: Option<&PeIdentity>,
    pe: Option<&PeAnalysis>,
) -> Option<String> {
    if is_system_process_name(proc_name) || is_known_windows_system_path(proc_path) {
        return None;
    }
    if is_signed_trusted_companion(proc_name, proc_path, sig) {
        return None;
    }
    if is_verified_legit_vietnamese_ime(proc_name, pe_id, pe) {
        return None;
    }
    let is_signed = matches!(sig, SignatureStatus::SignedValid);

    let nl = proc_name.to_lowercase();
    let pl = proc_path.to_lowercase();
    // Never block PC Check Pro itself
    if nl.contains("pc-check") || nl.contains("pc_check") {
        return None;
    }

    // 1. Explicit Lua Executor / DLL Injector name or PE metadata (on unsigned apps, OR signed cheat tools like CheatEngine/ProcessHacker!)
    let meta_blob = pe_id
        .map(|id| {
            format!(
                "{} {} {} {} {}",
                id.original_filename,
                id.internal_name,
                id.product_name,
                id.file_description,
                id.pdb_path
            )
            .to_lowercase()
        })
        .unwrap_or_default();

    for &pat in ROBLOX_EXECUTOR_PATTERNS {
        let hard_even_if_signed = matches!(
            pat,
            "cheatengine" | "processhacker" | "systeminformer" | "extremeinjector" | "x64dbg" | "x32dbg" | "ollydbg"
        );
        if is_signed && !hard_even_if_signed {
            continue;
        }
        let stem = nl.trim_end_matches(".exe");
        let name_hit = stem == pat
            || stem.starts_with(pat)
            || stem.ends_with(pat)
            || (pat.len() >= 6 && (nl.contains(pat) || meta_blob.contains(pat)));
        if name_hit {
            return Some(format!(
                "Phát hiện công cụ Inject / Lua Executor '{}' đang chạy song song với Roblox!",
                pat
            ));
        }
    }

    // 2. Unsigned binary containing explicit Roblox Lua Executor / Manual-Map PE tokens!
    if !is_signed {
        if let Some(p) = pe {
            if let Some(tok) = p
                .matched_strings
                .iter()
                .find(|s| is_roblox_executor_pe_token(s))
            {
                return Some(format!(
                    "App chưa ký số '{}' chứa mã định danh Lua Executor / DLL Injector ('{}')!",
                    proc_name, tok
                ));
            }
            // Unsigned binary specifically targeting Roblox + MemoryWrite/Injection!
            let mentions_roblox = p
                .matched_strings
                .iter()
                .any(|s| s.eq_ignore_ascii_case("robloxplayerbeta"))
                || pl.contains("roblox");
            if mentions_roblox
                && (p.capabilities.contains(&PeCapability::ProcessInjection)
                    || p.capabilities.contains(&PeCapability::MemoryWrite))
            {
                return Some(format!(
                    "App chưa ký số '{}' tích hợp API Tiêm DLL/Sửa RAM nhắm trực tiếp vào Roblox!",
                    proc_name
                ));
            }
        }
    }

    None
}

struct GuardShared {
    snapshot: RobloxGuardSnapshot,
    pending_webhook_events: VecDeque<RobloxGuardEvent>,
    ui_ctx: Option<eframe::egui::Context>,
}

static GLOBAL_ROBLOX_GUARD: OnceLock<Arc<Mutex<GuardShared>>> = OnceLock::new();

pub struct RobloxGuardHandle {
    shared: Arc<Mutex<GuardShared>>,
    shutdown: Arc<AtomicBool>,
}

impl RobloxGuardHandle {
    pub fn start() -> Self {
        let shared = GLOBAL_ROBLOX_GUARD
            .get_or_init(|| {
                Arc::new(Mutex::new(GuardShared {
                    snapshot: RobloxGuardSnapshot {
                        active: true,
                        ..Default::default()
                    },
                    pending_webhook_events: VecDeque::new(),
                    ui_ctx: None,
                }))
            })
            .clone();

        let shutdown = Arc::new(AtomicBool::new(false));
        let sh_bg = Arc::clone(&shared);
        let stop_bg = Arc::clone(&shutdown);

        thread::Builder::new()
            .name("roblox-live-guard".to_string())
            .spawn(move || roblox_guard_loop(sh_bg, stop_bg))
            .ok();

        Self { shared, shutdown }
    }

    pub fn set_ui_repaint_ctx(&self, ctx: eframe::egui::Context) {
        if let Ok(mut g) = self.shared.lock() {
            g.ui_ctx = Some(ctx);
        }
    }

    pub fn snapshot(&self) -> RobloxGuardSnapshot {
        self.shared
            .lock()
            .map(|g| g.snapshot.clone())
            .unwrap_or_default()
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

pub fn drain_roblox_guard_webhook_events() -> Vec<RobloxGuardEvent> {
    if let Some(sh) = GLOBAL_ROBLOX_GUARD.get() {
        if let Ok(mut g) = sh.lock() {
            return g.pending_webhook_events.drain(..).collect();
        }
    }
    Vec::new()
}

fn push_guard_event(shared: &Arc<Mutex<GuardShared>>, ev: RobloxGuardEvent) {
    let mut wake_ctx = None;
    if let Ok(mut g) = shared.lock() {
        if ev.blocked_and_killed {
            g.snapshot.total_blocked_count += 1;
        }
        if ev.kind.contains("DLL") && !ev.blocked_and_killed {
            g.snapshot.total_dll_alerts += 1;
        }
        g.pending_webhook_events.push_back(ev.clone());
        g.snapshot.events.insert(0, ev);
        if g.snapshot.events.len() > 30 {
            g.snapshot.events.truncate(30);
        }
        wake_ctx = g.ui_ctx.clone();
    }
    if let Some(ctx) = wake_ctx {
        ctx.request_repaint();
    }
}

fn roblox_guard_loop(shared: Arc<Mutex<GuardShared>>, shutdown: Arc<AtomicBool>) {
    set_thread_low_priority();
    let current_pid = unsafe { GetCurrentProcessId() };
    let nt_query = get_nt_query();

    // Per-Roblox-PID baseline DLL sets & already-reported foreign DLLs
    let mut dll_baselines: HashMap<u32, HashSet<String>> = HashMap::new();
    let mut alerted_dlls: HashSet<(u32, String)> = HashSet::new();
    let mut alerted_pids: HashSet<u32> = HashSet::new();
    let mut tick_count: u64 = 0;

    while !shutdown.load(Ordering::Relaxed) {
        let procs = snapshot_all_procs();
        let roblox_pids: Vec<u32> = procs
            .iter()
            .filter(|(_, name)| name.eq_ignore_ascii_case("RobloxPlayerBeta.exe"))
            .map(|(pid, _)| *pid)
            .collect();

        let now_str = Local::now().format("%H:%M:%S").to_string();

        if roblox_pids.is_empty() {
            dll_baselines.clear();
            alerted_dlls.clear();
            alerted_pids.clear();
            if let Ok(mut g) = shared.lock() {
                g.snapshot.roblox_running = false;
                g.snapshot.roblox_pids.clear();
                g.snapshot.baseline_dll_count = 0;
                g.snapshot.last_scan_at = now_str;
            }
            thread::sleep(Duration::from_millis(1800));
            continue;
        }

        // Clean stale PIDs no longer running
        let live_pid_set: HashSet<u32> = procs.iter().map(|(pid, _)| *pid).collect();
        dll_baselines.retain(|pid, _| roblox_pids.contains(pid));
        alerted_pids.retain(|pid| live_pid_set.contains(pid));

        let primary_rblx_pid = roblox_pids[0];
        let mut total_baseline_dlls = 0usize;

        // === LAYER 1: ROBLOX DLL BASELINE & REAL-TIME INJECTED DLL DIFF (every 2nd tick ~1.6s) ===
        if tick_count % 2 == 0 {
            for &rpid in &roblox_pids {
                let Some(mods) = read_process_dll_paths(rpid) else {
                    continue;
                };
                let rblx_dir = query_process_basics(rpid)
                    .0
                    .and_then(|p| Path::new(&p).parent().map(|d| d.to_string_lossy().to_lowercase()))
                    .unwrap_or_default();

                let baseline = dll_baselines.entry(rpid).or_insert_with(|| {
                    mods.iter().map(|(_, p)| p.to_lowercase()).collect()
                });
                total_baseline_dlls = total_baseline_dlls.max(baseline.len());

                for (mname, mpath) in mods {
                    let pl = mpath.to_lowercase();
                    if !pl.ends_with(".dll") {
                        continue;
                    }
                    let is_new = !baseline.contains(&pl);
                    let in_windows = is_known_windows_system_path(&pl);
                    let in_rblx_dir = !rblx_dir.is_empty() && pl.starts_with(&rblx_dir);
                    if in_windows || in_rblx_dir {
                        continue;
                    }
                    // Inspect newly injected foreign DLL (or any non-Windows/non-Roblox unsigned DLL)
                    let exists = Path::new(&mpath).exists();
                    let sig = if exists {
                        verify_signature_cached(&mpath)
                    } else {
                        SignatureStatus::FileMissing
                    };
                    if !matches!(sig, SignatureStatus::SignedValid) && (is_new || !exists) {
                        if alerted_dlls.insert((rpid, pl.clone())) {
                            let ev = RobloxGuardEvent {
                                timestamp: now_str.clone(),
                                kind: "PHÁT HIỆN DLL LẠ TIÊM VÀO ROBLOX".to_string(),
                                target_roblox_pid: rpid,
                                attacker_pid: rpid,
                                attacker_name: mname.clone(),
                                attacker_path: mpath.clone(),
                                blocked_and_killed: false,
                                detail: format!(
                                    "Phát hiện DLL chưa ký số '{}' vừa nạp vào Roblox (PID {}) từ '{}' ({}) — Dấu hiệu tiêm DLL / Lua Executor!",
                                    mname,
                                    rpid,
                                    mpath,
                                    sig.label_vi()
                                ),
                                severity: Severity::Critical,
                            };
                            push_guard_event(&shared, ev);
                        }
                    }
                    if is_new {
                        baseline.insert(pl);
                    }
                }
            }
        } else {
            total_baseline_dlls = dll_baselines.values().map(|s| s.len()).max().unwrap_or(0);
        }

        // === LAYER 2: REAL-TIME CROSS-PROCESS HANDLE-TO-ROBLOX BLOCKER ===
        if let Some(nq) = nt_query {
            let rblx_set: HashSet<u32> = roblox_pids.iter().copied().collect();
            let proc_name_map: HashMap<u32, String> = procs.iter().cloned().collect();
            let offenders = find_untrusted_handles_to_targets(nq, &rblx_set, current_pid, &proc_name_map);
            for (src_pid, target_rpid, src_name, src_path, access) in offenders {
                if !alerted_pids.insert(src_pid) {
                    continue;
                }
                // ONLY auto-terminate when holding active WRITE / CREATE_THREAD / VM_OPERATION inject rights!
                // Never kill benign tools (like IMEs calling GetModuleFileNameExW) over read-only VM_READ.
                let has_inject_rights = (access & ACCESS_INJECT_MASK) != 0;
                let killed = if has_inject_rights {
                    terminate_process_by_pid(src_pid).is_ok()
                } else {
                    false
                };
                let mut rights = Vec::new();
                if (access & ACCESS_VM_WRITE) != 0 {
                    rights.push("Ghi RAM");
                }
                if (access & ACCESS_CREATE_THREAD) != 0 {
                    rights.push("Tạo luồng tiêm DLL");
                }
                if (access & ACCESS_VM_OPERATION) != 0 {
                    rights.push("Can thiệp RAM");
                }
                if rights.is_empty() && (access & ACCESS_VM_READ) != 0 {
                    rights.push("Đọc RAM");
                }
                let ev = RobloxGuardEvent {
                    timestamp: now_str.clone(),
                    kind: if killed {
                        "ĐÃ CHẶN & ĐÓNG APP TIÊM VÀO ROBLOX".to_string()
                    } else {
                        "CẢNH BÁO APP ĐỌC RAM ROBLOX".to_string()
                    },
                    target_roblox_pid: target_rpid,
                    attacker_pid: src_pid,
                    attacker_name: src_name.clone(),
                    attacker_path: src_path.clone(),
                    blocked_and_killed: killed,
                    detail: format!(
                        "{} '{}' (PID {}) đang mở quyền [{}] trực tiếp vào Roblox (PID {})!",
                        if killed { "ĐÃ CHẶN VÀ ĐÓNG NGAY" } else { "Phát hiện" },
                        src_name,
                        src_pid,
                        rights.join(", "),
                        target_rpid
                    ),
                    severity: Severity::Critical,
                };
                push_guard_event(&shared, ev);
            }
        }

        // === LAYER 3: ACTIVE ROBLOX LUA EXECUTOR & INJECTOR AUTO-BLOCKER ===
        for &(pid, ref name) in &procs {
            if pid <= 4 || pid == current_pid || roblox_pids.contains(&pid) || alerted_pids.contains(&pid) {
                continue;
            }
            if is_system_process_name(name) {
                continue;
            }
            let (path_opt, _, _, _) = query_process_basics(pid);
            let Some(path) = path_opt else {
                continue;
            };
            if is_known_windows_system_path(&path) || !Path::new(&path).exists() {
                continue;
            }
            let sig = verify_signature_cached(&path);
            let pe_id = pe_assets::get_cached_identity_only(&path);
            let pe = pe_analyzer::get_cached_pe_only(&path);

            // Fast check first; if unsigned & looks suspicious by name, inspect PE immediately
            let mut reason = classify_roblox_attacker(name, &path, &sig, pe_id.as_ref(), pe.as_ref());
            if reason.is_none() && !matches!(sig, SignatureStatus::SignedValid) && pe.is_none() {
                let pe_fresh = pe_analyzer::analyze_file_cached(&path);
                let (id_fresh, _) = pe_assets::extract_identity_and_main_icon_cached(&path);
                reason = classify_roblox_attacker(name, &path, &sig, Some(&id_fresh), Some(&pe_fresh));
            }

            if let Some(why) = reason {
                if alerted_pids.insert(pid) {
                    let killed = terminate_process_by_pid(pid).is_ok();
                    let ev = RobloxGuardEvent {
                        timestamp: now_str.clone(),
                        kind: if killed {
                            "ĐÃ CHẶN LUA EXECUTOR / INJECTOR".to_string()
                        } else {
                            "PHÁT HIỆN LUA EXECUTOR / INJECTOR".to_string()
                        },
                        target_roblox_pid: primary_rblx_pid,
                        attacker_pid: pid,
                        attacker_name: name.clone(),
                        attacker_path: path.clone(),
                        blocked_and_killed: killed,
                        detail: format!(
                            "{} '{}' (PID {}): {}",
                            if killed { "ĐÃ CHẶN VÀ ĐÓNG NGAY" } else { "Phát hiện" },
                            name,
                            pid,
                            why
                        ),
                        severity: Severity::Critical,
                    };
                    push_guard_event(&shared, ev);
                }
            }
        }

        if let Ok(mut g) = shared.lock() {
            g.snapshot.roblox_running = true;
            g.snapshot.roblox_pids = roblox_pids;
            g.snapshot.baseline_dll_count = total_baseline_dlls;
            g.snapshot.last_scan_at = now_str;
        }

        tick_count = tick_count.wrapping_add(1);
        thread::sleep(Duration::from_millis(1100));
    }
}

fn find_untrusted_handles_to_targets(
    nt_query: NtQuerySystemInformationFn,
    target_pids: &HashSet<u32>,
    current_pid: u32,
    proc_names: &HashMap<u32, String>,
) -> Vec<(u32, u32, String, String, u32)> {
    let Ok(self_h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, current_pid) })
    else {
        return Vec::new();
    };
    let self_h_val = self_h.0 as usize;

    let mut buf_size = 4 * 1024 * 1024usize;
    let mut buf: Vec<u8> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf.resize(buf_size, 0);
        let mut ret = 0u32;
        let st = unsafe {
            nt_query(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut ret,
            )
        };
        if st == 0 {
            ok = true;
            break;
        } else if st == STATUS_INFO_LENGTH_MISMATCH {
            buf_size = (ret as usize + 512 * 1024).max(buf_size * 2).min(48 * 1024 * 1024);
        } else {
            break;
        }
    }
    if !ok || buf.len() < 16 {
        unsafe {
            let _ = CloseHandle(self_h);
        }
        return Vec::new();
    }

    let handle_count = unsafe { *(buf.as_ptr() as *const usize) };
    let hdr = std::mem::size_of::<usize>() * 2;
    let esz = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let count = handle_count.min(buf.len().saturating_sub(hdr) / esz);
    let entries = unsafe {
        std::slice::from_raw_parts(buf.as_ptr().add(hdr) as *const SystemHandleTableEntryInfoEx, count)
    };

    let mut proc_type_idx: Option<u16> = None;
    for e in entries {
        if e.unique_process_id == current_pid as usize && e.handle_value == self_h_val {
            proc_type_idx = Some(e.object_type_index);
            break;
        }
    }
    unsafe {
        let _ = CloseHandle(self_h);
    }
    let Some(pti) = proc_type_idx else {
        return Vec::new();
    };

    let our_proc = unsafe { GetCurrentProcess() };
    let mut opened_src: HashMap<u32, Option<HANDLE>> = HashMap::new();
    // (path, sig, is_trusted_companion, is_verified_vn_ime)
    let mut checked_src_info: HashMap<u32, (String, SignatureStatus, bool, bool)> = HashMap::new();
    let mut results: Vec<(u32, u32, String, String, u32)> = Vec::new();
    let mut seen_pair: HashSet<(u32, u32)> = HashSet::new();

    for e in entries {
        if e.object_type_index != pti || (e.granted_access & (ACCESS_INJECT_MASK | ACCESS_VM_READ)) == 0 {
            continue;
        }
        let src_pid = e.unique_process_id as u32;
        if src_pid <= 4 || src_pid == current_pid || target_pids.contains(&src_pid) {
            continue;
        }
        let Some(src_name) = proc_names.get(&src_pid) else {
            continue;
        };
        if is_system_process_name(src_name) {
            continue;
        }

        let (src_path, sig, trusted, is_vn_ime) = checked_src_info
            .entry(src_pid)
            .or_insert_with(|| {
                let p = query_process_basics(src_pid).0.unwrap_or_default();
                let s = if p.is_empty() {
                    SignatureStatus::AccessDenied
                } else {
                    verify_signature_cached(&p)
                };
                let tr = is_signed_trusted_companion(src_name, &p, &s);
                let ime = if !p.is_empty() && !tr {
                    let pe = pe_analyzer::analyze_file_cached(&p);
                    let (id, _) = pe_assets::extract_identity_and_main_icon_cached(&p);
                    is_verified_legit_vietnamese_ime(src_name, Some(&id), Some(&pe))
                } else {
                    false
                };
                (p, s, tr, ime)
            })
            .clone();

        if trusted {
            continue;
        }

        let has_inject = (e.granted_access & ACCESS_INJECT_MASK) != 0;
        // Genuine Vietnamese IMEs (EVKey / UniKey / OpenKey) legitimately call GetModuleFileNameExW
        // (requiring read-only PROCESS_VM_READ) to check their "Exclude Apps" list — NEVER block them for VM_READ!
        // (If a disguised cheat named EVKey.exe opens VM_WRITE/CREATE_THREAD, `has_inject` is true and it IS blocked!)
        if is_vn_ime && !has_inject {
            continue;
        }

        let unsigned_read = !matches!(sig, SignatureStatus::SignedValid) && (e.granted_access & ACCESS_VM_READ) != 0;
        if !has_inject && !unsigned_read {
            continue;
        }

        let src_h = *opened_src.entry(src_pid).or_insert_with(|| unsafe {
            OpenProcess(PROCESS_DUP_HANDLE, false, src_pid).ok()
        });
        let Some(sh) = src_h else {
            continue;
        };

        let mut dup = HANDLE::default();
        let dup_ok = unsafe {
            DuplicateHandle(
                sh,
                HANDLE(e.handle_value as *mut c_void),
                our_proc,
                &mut dup,
                PROCESS_QUERY_LIMITED_INFORMATION.0,
                false,
                windows::Win32::Foundation::DUPLICATE_HANDLE_OPTIONS(0),
            )
            .is_ok()
        };
        if !dup_ok || dup.0.is_null() {
            continue;
        }
        let target_pid = unsafe { GetProcessId(dup) };
        unsafe {
            let _ = CloseHandle(dup);
        }

        if target_pids.contains(&target_pid) && seen_pair.insert((src_pid, target_pid)) {
            results.push((src_pid, target_pid, src_name.clone(), src_path, e.granted_access));
        }
    }

    for (_, h_opt) in opened_src {
        if let Some(h) = h_opt {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
    results
}

fn snapshot_all_procs() -> Vec<(u32, String)> {
    let mut out = Vec::with_capacity(200);
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let end = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                out.push((pe.th32ProcessID, String::from_utf16_lossy(&pe.szExeFile[..end])));
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

fn read_process_dll_paths(pid: u32) -> Option<Vec<(String, String)>> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid).ok()?;
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut out = Vec::new();
        if Module32FirstW(snap, &mut entry).is_ok() {
            loop {
                let name_end = entry.szModule.iter().position(|&c| c == 0).unwrap_or(entry.szModule.len());
                let path_end = entry.szExePath.iter().position(|&c| c == 0).unwrap_or(entry.szExePath.len());
                out.push((
                    String::from_utf16_lossy(&entry.szModule[..name_end]),
                    String::from_utf16_lossy(&entry.szExePath[..path_end]),
                ));
                if Module32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        Some(out)
    }
}

/// Offline safety & accuracy verification for Roblox Guard (ensures clean apps are NEVER killed and real injectors ARE blocked!)
pub fn run_roblox_guard_self_test() -> Value {
    let mut all_passed = true;
    let mut cases = Vec::new();

    let mut check = |name: &str, expected: &str, ok: bool| {
        all_passed &= ok;
        cases.push(json!({"case": name, "expected": expected, "passed": ok}));
    };

    // Clean signed apps MUST NEVER be blocked
    check(
        "allow_signed_discord",
        "not blocked",
        classify_roblox_attacker("Discord.exe", "C:\\Users\\A\\AppData\\Local\\Discord\\Discord.exe", &SignatureStatus::SignedValid, None, None).is_none(),
    );
    check(
        "allow_signed_obs",
        "not blocked",
        classify_roblox_attacker("obs64.exe", "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe", &SignatureStatus::SignedValid, None, None).is_none(),
    );
    let evkey_id = PeIdentity {
        original_filename: "EVKey.exe".to_string(),
        product_name: "EVKey Vietnamese Keyboard".to_string(),
        ..Default::default()
    };
    check(
        "allow_genuine_evkey",
        "not blocked",
        classify_roblox_attacker("EVKey.exe", "D:\\EVKey\\EVKey.exe", &SignatureStatus::Unsigned, Some(&evkey_id), None).is_none(),
    );

    // Real Roblox Lua Executors & DLL Injectors MUST BE BLOCKED!
    check(
        "block_solara_executor",
        "blocked",
        classify_roblox_attacker("Solara.exe", "C:\\Temp\\Solara.exe", &SignatureStatus::Unsigned, None, None).is_some(),
    );
    check(
        "block_extreme_injector",
        "blocked",
        classify_roblox_attacker("ExtremeInjector.exe", "C:\\Downloads\\ExtremeInjector.exe", &SignatureStatus::Unsigned, None, None).is_some(),
    );
    let lua_exec_pe = PeAnalysis {
        analyzed: true,
        is_pe: true,
        capabilities: vec![PeCapability::ProcessInjection, PeCapability::GameHackStrings],
        matched_strings: vec!["hookmetamethod".to_string(), "getgenv".to_string()],
        risk_score: 90,
        ..Default::default()
    };
    check(
        "block_renamed_lua_executor_by_pe",
        "blocked",
        classify_roblox_attacker("helper_app.exe", "C:\\Users\\A\\Desktop\\helper_app.exe", &SignatureStatus::Unsigned, None, Some(&lua_exec_pe)).is_some(),
    );

    let _ = win_api::is_elevated_admin();
    json!({
        "all_passed": all_passed,
        "cases": cases
    })
}
