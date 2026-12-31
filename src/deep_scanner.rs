use crate::kernel_hw_audit;
use crate::models::{
    DeepProcessFinding, DeepScanResult, DriverInfo, HandleThreat, MemoryRegionInfo,
    MemoryScanResult, ModuleInfo, PeCapability, ProcessInfo, Severity, SignatureStatus,
    SystemIntegrityInfo,
};
use crate::pe_analyzer::{self, fnv1a_lower};
use crate::scanner::{
    is_game_process_name, is_known_windows_system_path, is_major_trusted_signer,
    is_script_interpreter, is_verified_legit_vietnamese_ime, match_suspicious_keyword,
};
use crate::win_api::{
    begin_background_io_priority, end_background_io_priority, to_wide_null,
    verify_signature_cached,
};
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use std::time::Instant;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, DuplicateHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
};
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, OpenProcess, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
};

const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;

const ACCESS_VM_OPERATION: u32 = 0x0008;
const ACCESS_VM_READ: u32 = 0x0010;
const ACCESS_VM_WRITE: u32 = 0x0020;
const ACCESS_CREATE_THREAD: u32 = 0x0002;
const ACCESS_ALL_ACCESS_MASK: u32 = 0x001F0FFF;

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

fn get_nt_query_system_information() -> Option<NtQuerySystemInformationFn> {
    unsafe {
        let dll = to_wide_null("ntdll.dll");
        let hmod = GetModuleHandleW(PCWSTR(dll.as_ptr())).ok()?;
        let proc = GetProcAddress(hmod, PCSTR(b"NtQuerySystemInformation\0".as_ptr()))?;
        Some(std::mem::transmute(proc))
    }
}

/// Compile-time hashed BYOVD vulnerable driver lookup (no scary driver filenames embedded in .rdata!)
fn is_known_byovd_driver(file_name: &str) -> bool {
    const HASHES: &[u64] = &[
        fnv1a_lower(b"iqvw64e.sys"),
        fnv1a_lower(b"naldrv.sys"),
        fnv1a_lower(b"rtcore64.sys"),
        fnv1a_lower(b"rtcore32.sys"),
        fnv1a_lower(b"dbk64.sys"),
        fnv1a_lower(b"dbk32.sys"),
        fnv1a_lower(b"gdrv.sys"),
        fnv1a_lower(b"winring0x64.sys"),
        fnv1a_lower(b"winring0.sys"),
        fnv1a_lower(b"asio.sys"),
        fnv1a_lower(b"asio2.sys"),
        fnv1a_lower(b"asio3.sys"),
        fnv1a_lower(b"ene.sys"),
        fnv1a_lower(b"eneio64.sys"),
        fnv1a_lower(b"msio64.sys"),
        fnv1a_lower(b"glckio2.sys"),
        fnv1a_lower(b"cpuz141_x64.sys"),
        fnv1a_lower(b"amifldrv64.sys"),
        fnv1a_lower(b"dbutil_2_3.sys"),
        fnv1a_lower(b"capcom.sys"),
        fnv1a_lower(b"blackbone.sys"),
        fnv1a_lower(b"blackbonedrv10.sys"),
        fnv1a_lower(b"kprocesshacker.sys"),
        fnv1a_lower(b"procexp152.sys"),
        fnv1a_lower(b"zam64.sys"),
        fnv1a_lower(b"zamguard64.sys"),
        fnv1a_lower(b"mhyprot2.sys"),
        fnv1a_lower(b"phymem64.sys"),
        fnv1a_lower(b"rwdrv.sys"),
        fnv1a_lower(b"inpoutx64.sys"),
        fnv1a_lower(b"atillk64.sys"),
        fnv1a_lower(b"speedfan.sys"),
    ];
    HASHES.contains(&fnv1a_lower(file_name.as_bytes()))
}

/// Compile-time hashed cheat/macro/hook/automation DLL & Python `.pyd` module names.
/// Catches PyInstaller bundles, Lua executors, and renamed C++/C# cheats via their LIVE loaded modules in RAM!
fn is_cheat_or_macro_runtime_module(mod_name_lower: &str, mod_path_lower: &str, host_is_game: bool) -> Option<&'static str> {
    const ALWAYS_CHEAT_MODS: &[u64] = &[
        fnv1a_lower(b"interception.dll"),
        fnv1a_lower(b"minhook.dll"),
        fnv1a_lower(b"minhook.x64.dll"),
        fnv1a_lower(b"minhook.x86.dll"),
        fnv1a_lower(b"detours.dll"),
        fnv1a_lower(b"frida-agent.dll"),
        fnv1a_lower(b"dd64.dll"),
        fnv1a_lower(b"dd32.dll"),
        fnv1a_lower(b"ddhid.dll"),
        fnv1a_lower(b"kmnet.dll"),
        fnv1a_lower(b"kmboxnet.dll"),
        fnv1a_lower(b"makcu.dll"),
        fnv1a_lower(b"autohotkey.dll"),
        fnv1a_lower(b"autoitx3.dll"),
        fnv1a_lower(b"autoitx3_x64.dll"),
        fnv1a_lower(b"solara.dll"),
        fnv1a_lower(b"xeno.dll"),
        fnv1a_lower(b"seliware.dll"),
        fnv1a_lower(b"celery.dll"),
    ];
    let h = fnv1a_lower(mod_name_lower.as_bytes());
    if ALWAYS_CHEAT_MODS.contains(&h) {
        return Some("Nạp DLL chuyên dụng Hack / Hook / Giả lập đầu vào (Interception/MinHook/DD/KMBox)!");
    }

    // Outside real games, loading Lua/Luau VM or Python macro/memory automation packages inside an unsigned/script process!
    if !host_is_game {
        const NON_GAME_LUA_HASHES: &[u64] = &[
            fnv1a_lower(b"luau.dll"),
            fnv1a_lower(b"lua51.dll"),
            fnv1a_lower(b"lua54.dll"),
        ];
        if NON_GAME_LUA_HASHES.contains(&h) {
            return Some("Ứng dụng ngoài game đang nạp thư viện Lua/Luau VM (nghi vấn Executor / Script)!");
        }
        // Python/PyInstaller live automation/cheat package paths inside site-packages or %TEMP%\_MEI*
        for &(pat, desc) in &[
            ("pydirectinput", "Nạp module Python giả lập phím DirectInput (pydirectinput)!"),
            ("pyautogui", "Nạp module Python tự động điều khiển chuột/phím (pyautogui)!"),
            ("pynput", "Nạp module Python bắt/giả lập phím chuột (pynput)!"),
            ("pymem", "Nạp module Python đọc/ghi RAM tiến trình khác (pymem)!"),
            ("kmnet", "Nạp module điều khiển phần cứng KMBox (kmnet)!"),
            ("interception", "Nạp module Interception giả lập chuột/phím!"),
        ] {
            if mod_name_lower.contains(pat) || mod_path_lower.contains(pat) {
                return Some(desc);
            }
        }
    }
    None
}

/// Detects DLL Side-Loading / Hijacking (Proxy DLLs like unsigned `version.dll`, `dinput8.dll`, `dxgi.dll`,
/// `winmm.dll`, `dbghelp.dll` loaded from outside `C:\Windows\System32` / `SysWOW64` / `WinSxS`).
pub fn is_system_proxy_dll_hijack(mod_name: &str, mod_path: &str, sig: &SignatureStatus) -> bool {
    if matches!(sig, SignatureStatus::SignedValid) {
        return false;
    }
    let pl = mod_path.to_lowercase();
    if pl.starts_with("c:\\windows\\system32\\")
        || pl.starts_with("c:\\windows\\syswow64\\")
        || pl.starts_with("c:\\windows\\winsxs\\")
    {
        return false;
    }
    const PROXY_TARGETS: &[u64] = &[
        fnv1a_lower(b"version.dll"),
        fnv1a_lower(b"winmm.dll"),
        fnv1a_lower(b"ws2_32.dll"),
        fnv1a_lower(b"dbghelp.dll"),
        fnv1a_lower(b"cryptbase.dll"),
        fnv1a_lower(b"netapi32.dll"),
        fnv1a_lower(b"userenv.dll"),
        fnv1a_lower(b"uxtheme.dll"),
        fnv1a_lower(b"dwmapi.dll"),
        fnv1a_lower(b"wtsapi32.dll"),
        fnv1a_lower(b"secur32.dll"),
        fnv1a_lower(b"propsys.dll"),
        fnv1a_lower(b"winhttp.dll"),
        fnv1a_lower(b"wininet.dll"),
        fnv1a_lower(b"oleacc.dll"),
        fnv1a_lower(b"msimg32.dll"),
        fnv1a_lower(b"iphlpapi.dll"),
        fnv1a_lower(b"hid.dll"),
        fnv1a_lower(b"xinput1_3.dll"),
        fnv1a_lower(b"xinput1_4.dll"),
        fnv1a_lower(b"dinput8.dll"),
        fnv1a_lower(b"dxgi.dll"),
        fnv1a_lower(b"d3d11.dll"),
        fnv1a_lower(b"d3d9.dll"),
        fnv1a_lower(b"opengl32.dll"),
    ];
    PROXY_TARGETS.contains(&fnv1a_lower(mod_name.as_bytes()))
}

/// Deep Live Runtime Scan (Handles + Kernel Drivers + Code Integrity + Running PE + Game/Unsigned/Side-Load DLL/RAM)
pub fn run_deep_system_scan(processes: &[ProcessInfo]) -> DeepScanResult {
    begin_background_io_priority();
    let started = Instant::now();

    let system_integrity = inspect_system_integrity();
    let handle_threats = scan_cross_process_handles(processes);
    let (suspicious_drivers, total_drivers_checked) = scan_kernel_drivers();
    let recent_driver_installs = kernel_hw_audit::scan_recent_driver_installs_7045();
    let recent_closed_apps = kernel_hw_audit::scan_recent_closed_apps_bam(processes);
    let hardware_report = kernel_hw_audit::run_hardware_cheat_audit();

    let mut process_findings: Vec<DeepProcessFinding> = Vec::new();
    let mut seen_pe_paths: HashSet<String> = HashSet::new();
    let mut memory_rewrite_binaries_count = 0usize;
    let current_pid = unsafe { GetCurrentProcessId() };

    for (idx, proc) in processes.iter().enumerate() {
        if proc.pid == current_pid || proc.pid <= 4 {
            continue;
        }
        if idx % 8 == 7 {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        // 1. Live PE Rewrite-Memory / Injection analysis for running non-system apps
        if !proc.is_system_process && proc.file_exists && !proc.path.is_empty() {
            let path_lower = proc.path.to_lowercase();
            let in_pf = path_lower.starts_with("c:\\program files\\")
                || path_lower.starts_with("c:\\program files (x86)\\");
            if seen_pe_paths.insert(path_lower) {
                let actual_sig = if matches!(proc.signature, SignatureStatus::Pending) {
                    verify_signature_cached(&proc.path)
                } else {
                    proc.signature.clone()
                };
                let is_unsigned = !matches!(actual_sig, SignatureStatus::SignedValid);
                let actual_signer = if !is_unsigned {
                    if !proc.signer_name.trim().is_empty() {
                        proc.signer_name.clone()
                    } else {
                        crate::win_api::extract_signer_name_cached(&proc.path)
                    }
                } else {
                    String::new()
                };
                let pe = pe_analyzer::analyze_file_cached(&proc.path);
                let is_legit_ime = is_verified_legit_vietnamese_ime(
                    &proc.name,
                    proc.pe_identity.as_ref(),
                    Some(&pe),
                );

                if pe.is_pe && pe.is_suspicious() && !is_legit_ime {
                    let is_unknown_signer =
                        !actual_signer.trim().is_empty() && !is_major_trusted_signer(&actual_signer);
                    let allow = if is_unsigned {
                        true
                    } else if is_unknown_signer && !in_pf {
                        pe.has_memory_rewrite()
                            || pe.capabilities.contains(&PeCapability::GameHackStrings)
                            || pe.capabilities.contains(&PeCapability::DriverLoadByovd)
                            || pe.capabilities.contains(&PeCapability::OverlayStreamProof)
                    } else {
                        pe.capabilities.contains(&PeCapability::GameHackStrings)
                            || pe.capabilities.contains(&PeCapability::DriverLoadByovd)
                    };

                    if allow {
                        if pe.has_memory_rewrite() {
                            memory_rewrite_binaries_count += 1;
                        }
                        let sev = if is_unsigned && (pe.has_memory_rewrite() || pe.risk_score >= 60)
                        {
                            Severity::Critical
                        } else if pe.risk_score >= 45 {
                            Severity::High
                        } else {
                            Severity::Medium
                        };
                        let apis = if pe.matched_apis.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " | API: {}",
                                pe.matched_apis
                                    .iter()
                                    .take(6)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        };
                        let strs = if pe.matched_strings.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " | Dấu hiệu: {}",
                                pe.matched_strings
                                    .iter()
                                    .take(5)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        };
                        process_findings.push(DeepProcessFinding {
                            pid: proc.pid,
                            name: proc.name.clone(),
                            path: proc.path.clone(),
                            category: if pe.has_memory_rewrite() {
                                "Ứng dụng có khả năng Sửa RAM / Tiêm Code".to_string()
                            } else {
                                "Ứng dụng có dấu hiệu Hack".to_string()
                            },
                            detail: format!("{} ({}){}{}", pe.summary, actual_sig.label_vi(), apis, strs),
                            severity: sev,
                            score: pe.risk_score,
                        });
                    }
                }
            }
        }

        // 2. Inspect live loaded DLL / .pyd modules on:
        //    - Active games & high-risk apps
        //    - ALL unsigned non-IME apps & script interpreters
        //    - Signed non-system apps running OUTSIDE C:\Windows & Program Files (catches DLL Side-Loading / Hijacking!)
        let is_unsigned_non_ime = !proc.is_system_process
            && !matches!(proc.signature, SignatureStatus::SignedValid | SignatureStatus::AccessDenied)
            && !is_verified_legit_vietnamese_ime(
                &proc.name,
                proc.pe_identity.as_ref(),
                proc.pe_analysis.as_ref(),
            );
        let proc_path_low = proc.path.to_lowercase();
        let is_signed_outside_pf = !proc.is_system_process
            && matches!(proc.signature, SignatureStatus::SignedValid)
            && !proc_path_low.is_empty()
            && !proc_path_low.starts_with("c:\\windows\\")
            && !proc_path_low.starts_with("c:\\program files\\")
            && !proc_path_low.starts_with("c:\\program files (x86)\\");
        let should_inspect_mods = proc.is_game_process
            || proc.risk_score >= 45
            || is_unsigned_non_ime
            || is_script_interpreter(&proc.name)
            || is_signed_outside_pf;

        if should_inspect_mods {
            if proc.is_game_process || proc.risk_score >= 45 {
                let mem = scan_process_memory(proc.pid);
                if mem.max_private_exec_kb >= 2048 && proc.is_game_process {
                    process_findings.push(DeepProcessFinding {
                        pid: proc.pid,
                        name: proc.name.clone(),
                        path: proc.path.clone(),
                        category: "Vùng nhớ thực thi ẩn trong Game".to_string(),
                        detail: format!(
                            "Phát hiện vùng nhớ thực thi ẩn lớn ({:.1} MB MEM_PRIVATE) không gắn DLL — nghi vấn Manual-Map!",
                            mem.max_private_exec_kb as f64 / 1024.0
                        ),
                        severity: Severity::High,
                        score: 80,
                    });
                }
            }

            let proc_dir_low = Path::new(&proc.path)
                .parent()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let run_full_pe_on_dlls = proc.is_game_process || proc.risk_score >= 45;
            if let Ok(mods) = enumerate_process_modules(proc.pid, run_full_pe_on_dlls) {
                for m in mods {
                    let ml = m.name.to_lowercase();
                    let pl = m.path.to_lowercase();

                    // A. Catch cheat / macro / hook / Python-automation modules loaded live into RAM (even inside signed apps!)
                    if let Some(mod_reason) =
                        is_cheat_or_macro_runtime_module(&ml, &pl, proc.is_game_process)
                    {
                        process_findings.push(DeepProcessFinding {
                            pid: proc.pid,
                            name: format!("{} -> [Module: {}]", proc.name, m.name),
                            path: m.path.clone(),
                            category: "Module Hack / Macro Nạp Trong RAM".to_string(),
                            detail: format!("{} ({})", mod_reason, m.path),
                            severity: Severity::Critical,
                            score: 88,
                        });
                        continue;
                    }

                    // B. Catch DLL Side-Loading / Hijacking (unsigned System Proxy DLL like version.dll, dinput8.dll, dxgi.dll loaded outside System32!)
                    if is_system_proxy_dll_hijack(&ml, &pl, &m.signature) {
                        process_findings.push(DeepProcessFinding {
                            pid: proc.pid,
                            name: format!("{} -> [Proxy DLL: {}]", proc.name, m.name),
                            path: m.path.clone(),
                            category: "DLL Side-Loading / Hijacking!".to_string(),
                            detail: format!(
                                "Phát hiện Proxy DLL '{}' CHƯA KÝ SỐ giả dạng thư viện hệ thống Windows nạp ngoài System32 ({}) — kỹ thuật núp bóng app hợp pháp!",
                                m.name, m.path
                            ),
                            severity: Severity::Critical,
                            score: 92,
                        });
                        continue;
                    }

                    // C. Foreign unsigned DLL injected from a different folder into a signed app running outside Program Files!
                    if is_signed_outside_pf
                        && !m.is_system
                        && !matches!(m.signature, SignatureStatus::SignedValid | SignatureStatus::AccessDenied)
                        && !pl.starts_with("c:\\windows\\")
                        && !pl.starts_with("c:\\program files\\")
                        && !pl.starts_with("c:\\program files (x86)\\")
                        && (proc_dir_low.is_empty() || !pl.starts_with(&proc_dir_low))
                    {
                        let dll_pe = pe_analyzer::analyze_file_cached(&m.path);
                        let dll_dangerous = dll_pe.is_pe
                            && (dll_pe.has_memory_rewrite()
                                || dll_pe.capabilities.contains(&PeCapability::GameHackStrings)
                                || dll_pe.capabilities.contains(&PeCapability::OverlayStreamProof)
                                || dll_pe.capabilities.contains(&PeCapability::InputHookMacro));
                        if dll_dangerous {
                            process_findings.push(DeepProcessFinding {
                                pid: proc.pid,
                                name: format!("{} -> [DLL Lạ: {}]", proc.name, m.name),
                                path: m.path.clone(),
                                category: "DLL Hack Tiêm Vào App Hợp Pháp!".to_string(),
                                detail: format!(
                                    "DLL chưa ký số '{}' từ thư mục khác đang nạp vào app ký số '{}' với dấu hiệu: {} ({})",
                                    m.name, proc.name, dll_pe.summary, m.path
                                ),
                                severity: Severity::Critical,
                                score: 92,
                            });
                            continue;
                        }
                    }

                    // D. Standard injected / tampered / unsigned foreign DLL check on games & high-risk apps
                    if run_full_pe_on_dlls && !m.suspicious_reasons.is_empty() && !m.is_system {
                        let high = !m.exists_on_disk
                            || matches!(m.signature, SignatureStatus::InvalidSignature)
                            || m.pe_analysis.as_ref().map(|p| p.is_suspicious()).unwrap_or(false);
                        if high || proc.is_game_process {
                            process_findings.push(DeepProcessFinding {
                                pid: proc.pid,
                                name: format!("{} -> [DLL: {}]", proc.name, m.name),
                                path: m.path.clone(),
                                category: "DLL Tiêm Vào Nghi Vấn".to_string(),
                                detail: m.suspicious_reasons.join(" | "),
                                severity: if high { Severity::Critical } else { Severity::High },
                                score: if high { 85 } else { 55 },
                            });
                        }
                    }
                }
            }
        }
    }

    process_findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.score.cmp(&a.score)));
    end_background_io_priority();

    DeepScanResult {
        scanned_at: Local::now().format("%H:%M:%S %d/%m/%Y").to_string(),
        duration_ms: started.elapsed().as_millis() as u64,
        handle_threats,
        suspicious_drivers,
        total_drivers_checked,
        system_integrity,
        process_findings,
        memory_rewrite_binaries_count,
        recent_driver_installs,
        recent_closed_apps,
        hardware_report,
    }
}

/// Checks Windows Kernel Shield (Secure Boot, HVCI, VBS, DMA Protection, Blocklist, Test-Signing, Debug Mode)
pub fn inspect_system_integrity() -> SystemIntegrityInfo {
    kernel_hw_audit::inspect_kernel_shield()
}

/// Scans kernel handle table for non-system running processes holding VM_WRITE / VM_READ / CREATE_THREAD handles
pub fn scan_cross_process_handles(processes: &[ProcessInfo]) -> Vec<HandleThreat> {
    let Some(nt_query) = get_nt_query_system_information() else {
        return Vec::new();
    };

    let proc_map: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let current_pid = unsafe { GetCurrentProcessId() };

    let Ok(self_handle) =
        (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, current_pid) })
    else {
        return Vec::new();
    };
    let self_handle_val = self_handle.0 as usize;

    let mut buf_size: usize = 4 * 1024 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    let mut success = false;

    for _ in 0..5 {
        buf.resize(buf_size, 0);
        let mut ret_len = 0u32;
        let status = unsafe {
            nt_query(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == 0 {
            success = true;
            break;
        } else if status == STATUS_INFO_LENGTH_MISMATCH {
            buf_size = (ret_len as usize + 512 * 1024).max(buf_size * 2).min(64 * 1024 * 1024);
        } else {
            break;
        }
    }

    if !success || buf.len() < 16 {
        unsafe {
            let _ = CloseHandle(self_handle);
        }
        return Vec::new();
    }

    let handle_count = unsafe { *(buf.as_ptr() as *const usize) };
    let header_size = std::mem::size_of::<usize>() * 2;
    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let max_entries = (buf.len().saturating_sub(header_size)) / entry_size;
    let count = handle_count.min(max_entries);

    let entries = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().add(header_size) as *const SystemHandleTableEntryInfoEx,
            count,
        )
    };

    let mut process_type_index: Option<u16> = None;
    for e in entries {
        if e.unique_process_id == current_pid as usize && e.handle_value == self_handle_val {
            process_type_index = Some(e.object_type_index);
            break;
        }
    }
    unsafe {
        let _ = CloseHandle(self_handle);
    }

    let Some(proc_type_idx) = process_type_index else {
        return Vec::new();
    };

    let mut opened_sources: HashMap<u32, Option<HANDLE>> = HashMap::new();
    let mut dedup: HashSet<(u32, u32, u32)> = HashSet::new();
    let mut threats: Vec<HandleThreat> = Vec::new();
    const INTERESTING_MASK: u32 =
        ACCESS_VM_WRITE | ACCESS_VM_OPERATION | ACCESS_CREATE_THREAD | ACCESS_VM_READ;
    let our_proc = unsafe { GetCurrentProcess() };

    for e in entries {
        if e.object_type_index != proc_type_idx || (e.granted_access & INTERESTING_MASK) == 0 {
            continue;
        }
        let src_pid = e.unique_process_id as u32;
        if src_pid <= 4 || src_pid == current_pid {
            continue;
        }
        let Some(src_info) = proc_map.get(&src_pid) else {
            continue;
        };
        if src_info.is_system_process {
            continue;
        }
        // SECURITY FIX: Verify actual valid digital signature BEFORE trusting a handle holder by name!
        // Prevents a cheat renamed to `discord.exe` / `obs64.exe` from bypassing Handle RAM scanning!
        let src_sig_pre = if matches!(src_info.signature, SignatureStatus::Pending) && !src_info.path.is_empty() {
            verify_signature_cached(&src_info.path)
        } else {
            src_info.signature.clone()
        };
        if matches!(src_sig_pre, SignatureStatus::SignedValid)
            && is_trusted_handle_holder(&src_info.name, &src_info.path)
        {
            continue;
        }

        let src_h = *opened_sources.entry(src_pid).or_insert_with(|| unsafe {
            OpenProcess(PROCESS_DUP_HANDLE, false, src_pid).ok()
        });
        let Some(src_handle) = src_h else {
            continue;
        };

        let mut dup = HANDLE::default();
        let dup_ok = unsafe {
            DuplicateHandle(
                src_handle,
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

        if target_pid == 0 || target_pid == src_pid || target_pid == current_pid {
            continue;
        }

        let target_info = proc_map.get(&target_pid);
        if let Some(ti) = target_info {
            if (ti.ppid == src_pid && !ti.is_game_process)
                || ti.name.eq_ignore_ascii_case(&src_info.name)
            {
                continue;
            }
        }

        let target_name = target_info
            .map(|t| t.name.clone())
            .unwrap_or_else(|| format!("PID {}", target_pid));
        let target_is_game = target_info
            .map(|t| t.is_game_process)
            .unwrap_or_else(|| is_game_process_name(&target_name));

        let access = e.granted_access;
        let has_write = (access & ACCESS_VM_WRITE) != 0;
        let has_op = (access & ACCESS_VM_OPERATION) != 0;
        let has_thread = (access & ACCESS_CREATE_THREAD) != 0;
        let has_read = (access & ACCESS_VM_READ) != 0;
        let is_full = (access & ACCESS_ALL_ACCESS_MASK) == ACCESS_ALL_ACCESS_MASK;
        let actual_sig = src_sig_pre.clone();
        let is_unsigned = !matches!(actual_sig, SignatureStatus::SignedValid);

        // Allow genuine Vietnamese IMEs (EVKey / UniKey / OpenKey) holding read-only VM_READ (GetModuleFileNameExW for Exclude Apps)
        if !has_write && !has_op && !has_thread {
            let is_vn_ime = is_verified_legit_vietnamese_ime(
                &src_info.name,
                src_info.pe_identity.as_ref(),
                src_info.pe_analysis.as_ref(),
            );
            if is_vn_ime {
                continue;
            }
        }

        // Allow a game's own validly-signed crash handler / launcher living in the same version folder (e.g. RobloxCrashHandler.exe)
        if !is_unsigned {
            if let Some(ti) = target_info {
                let src_dir = Path::new(&src_info.path).parent().and_then(|d| d.to_str()).unwrap_or("");
                let tgt_dir = Path::new(&ti.path).parent().and_then(|d| d.to_str()).unwrap_or("");
                if !src_dir.is_empty() && src_dir.eq_ignore_ascii_case(tgt_dir) {
                    continue;
                }
            }
        }

        if !target_is_game && !(is_unsigned && (has_write || has_thread)) {
            continue;
        }
        if !dedup.insert((src_pid, target_pid, access & INTERESTING_MASK)) {
            continue;
        }

        let mut labels = Vec::new();
        if is_full {
            labels.push("Toàn quyền RAM".to_string());
        } else {
            if has_write {
                labels.push("Ghi RAM".to_string());
            }
            if has_op {
                labels.push("Can thiệp RAM".to_string());
            }
            if has_thread {
                labels.push("Tạo luồng từ xa".to_string());
            }
            if has_read {
                labels.push("Đọc RAM".to_string());
            }
        }

        let severity = if target_is_game && (has_write || has_thread || is_unsigned) {
            Severity::Critical
        } else if has_write || has_thread {
            Severity::High
        } else {
            Severity::Medium
        };

        let detail = if target_is_game {
            format!(
                "NGUY HIỂM: '{}' (PID {}) đang mở kết nối [{}] trực tiếp vào GAME '{}' (PID {})!",
                src_info.name,
                src_pid,
                labels.join(", "),
                target_name,
                target_pid
            )
        } else {
            format!(
                "App chưa ký số '{}' (PID {}) đang giữ quyền [{}] vào '{}' (PID {}).",
                src_info.name,
                src_pid,
                labels.join(", "),
                target_name,
                target_pid
            )
        };

        threats.push(HandleThreat {
            source_pid: src_pid,
            source_name: src_info.name.clone(),
            source_path: src_info.path.clone(),
            source_signed: actual_sig,
            target_pid,
            target_name,
            target_is_game,
            granted_access: access,
            access_labels: labels,
            severity,
            detail,
        });
    }

    for (_, maybe_h) in opened_sources {
        if let Some(h) = maybe_h {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }

    threats.sort_by(|a, b| {
        b.target_is_game
            .cmp(&a.target_is_game)
            .then(b.severity.cmp(&a.severity))
    });
    threats
}

fn is_trusted_handle_holder(name: &str, path: &str) -> bool {
    let n = name.to_lowercase();
    let p = path.to_lowercase();
    const SAFE: &[&str] = &[
        "taskmgr.exe",
        "perfmon.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "vgtray.exe",
        "vgc.exe",
        "easyanticheat",
        "beservice.exe",
        "steam.exe",
        "steamwebhelper.exe",
        "epicgameslauncher.exe",
        "riotclientservices.exe",
        "discord.exe",
        "obs64.exe",
        "nvidia",
        "nvcontainer.exe",
        "radeonsoftware.exe",
        "amdrsserv.exe",
        "rtss.exe",
        "msiafterburner.exe",
        "razer",
        "lghub",
        "corsair",
        "icue",
        "steelseries",
        "overwolf",
        "medal",
        "zalo",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "explorer.exe",
        "robloxplayerlauncher.exe",
        "robloxcrashhandler.exe",
        "robloxstudiobeta.exe",
        "parsec",
        "anydesk",
        "teamviewer",
        "foxit",
        "antigravity",
        "code.exe",
        "devenv.exe",
    ];
    SAFE.iter().any(|s| n.contains(s))
        || p.starts_with("c:\\windows\\system32\\")
        || p.starts_with("c:\\windows\\syswow64\\")
}

/// Scans loaded kernel drivers (.sys)
pub fn scan_kernel_drivers() -> (Vec<DriverInfo>, usize) {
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
        return (Vec::new(), 0);
    }

    let count = (needed as usize / std::mem::size_of::<*mut c_void>()).min(drivers.len());
    let mut suspicious: Vec<DriverInfo> = Vec::new();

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
        let path = normalize_driver_path(&raw_path);
        let name = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&raw_path)
            .to_string();
        let name_lower = name.to_lowercase();
        let path_lower = path.to_lowercase();

        let mut reasons = Vec::new();
        let mut is_byovd = false;
        let mut is_susp_path = false;
        let mut sev = Severity::Clean;

        if is_known_byovd_driver(&name_lower) {
            is_byovd = true;
            reasons.push("Driver BYOVD có lỗ hổng đọc/ghi bộ nhớ kernel thường bị hack lợi dụng!".to_string());
            sev = Severity::Critical;
        }

        let in_normal_dir = path_lower.starts_with("c:\\windows\\system32\\drivers\\")
            || path_lower.starts_with("c:\\windows\\system32\\driverstore\\")
            || path_lower.starts_with("c:\\windows\\system32\\")
            || path_lower.starts_with("c:\\windows\\syswow64\\")
            || path_lower.starts_with("c:\\program files\\")
            || path_lower.starts_with("c:\\program files (x86)\\");

        if !in_normal_dir {
            is_susp_path = true;
            reasons.push(format!("Driver nạp từ vị trí bất thường: {}", path));
            sev = sev.max(Severity::High);
            if let Some(kw) = match_suspicious_keyword(&name_lower) {
                reasons.push(format!("Tên driver trùng từ khóa nghi vấn '{}'", kw));
                sev = Severity::Critical;
            }
        }

        let file_deleted_after_load = !name_lower.starts_with("dump_")
            && path.contains(":\\")
            && !Path::new(&path).exists();
        if file_deleted_after_load {
            reasons.push("Driver .sys đã bị XÓA khỏi ổ đĩa sau khi nạp vào Kernel!".to_string());
            sev = Severity::Critical;
        }

        let signature = if !in_normal_dir || is_byovd || !reasons.is_empty() {
            let sig = verify_signature_cached(&path);
            match sig {
                SignatureStatus::Unsigned => {
                    reasons.push("Driver nhân KHÔNG CÓ CHỮ KÝ SỐ (Unsigned)!".to_string());
                    sev = Severity::Critical;
                }
                SignatureStatus::InvalidSignature => {
                    reasons.push("Chữ ký số Driver không hợp lệ!".to_string());
                    sev = Severity::Critical;
                }
                SignatureStatus::FileMissing => {
                    reasons.push("File .sys đã bị xóa khỏi ổ đĩa sau khi nạp!".to_string());
                    sev = Severity::Critical;
                }
                _ => {}
            }
            sig
        } else {
            SignatureStatus::SignedValid
        };

        if !reasons.is_empty() {
            suspicious.push(DriverInfo {
                name,
                path,
                base_addr: base as usize,
                signature,
                is_byovd_vulnerable: is_byovd,
                is_suspicious_path: is_susp_path,
                suspicious_reasons: reasons,
                severity: sev,
            });
        }
    }

    suspicious.sort_by(|a, b| b.severity.cmp(&a.severity));
    (suspicious, count)
}

fn normalize_driver_path(raw: &str) -> String {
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

/// Inspects loaded DLL modules of a running process (with PE Rewrite-Memory analysis on non-system DLLs)
pub fn enumerate_process_modules(pid: u32, run_pe_check: bool) -> Result<Vec<ModuleInfo>, String> {
    if pid <= 4 {
        return Err("Không thể đọc module của tiến trình nhân Windows.".to_string());
    }
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
            .map_err(|_| {
                "Không thể đọc danh sách DLL (cần bật quyền Admin hoặc tiến trình được bảo vệ Anti-Cheat)."
                    .to_string()
            })?;

        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };

        let mut modules = Vec::new();
        let mut host_dir_lower: Option<String> = None;
        if Module32FirstW(snap, &mut entry).is_ok() {
            loop {
                let name = utf16_z_to_string(&entry.szModule);
                let path = utf16_z_to_string(&entry.szExePath);
                let base_addr = entry.modBaseAddr as usize;
                let size_kb = (entry.modBaseSize as u64) / 1024;
                let is_system = is_known_windows_system_path(&path);
                let exists_on_disk = Path::new(&path).exists();

                let path_lower = path.to_lowercase();
                let name_lower = name.to_lowercase();
                if host_dir_lower.is_none() && name_lower.ends_with(".exe") {
                    if let Some(parent) = Path::new(&path_lower).parent().and_then(|p| p.to_str()) {
                        if !parent.is_empty() {
                            host_dir_lower = Some(format!("{}\\", parent.trim_end_matches('\\')));
                        }
                    }
                }
                let in_host_dir = host_dir_lower
                    .as_ref()
                    .map(|dir| path_lower.starts_with(dir))
                    .unwrap_or(false);

                let mut suspicious_reasons = Vec::new();
                if !exists_on_disk && !path.is_empty() {
                    suspicious_reasons.push("DLL đã bị xóa khỏi ổ đĩa sau khi nạp!".to_string());
                }

                if !is_system {
                    if path_lower.contains("\\temp\\")
                        || path_lower.contains("\\downloads\\")
                        || path_lower.contains("\\users\\public\\")
                    {
                        suspicious_reasons.push(format!("DLL nạp từ vị trí lạ: {}", path));
                    }
                    if let Some(kw) = match_suspicious_keyword(&name_lower) {
                        suspicious_reasons.push(format!("Tên DLL trùng từ khóa nghi vấn: '{}'", kw));
                    }
                }

                let signature = if is_system {
                    SignatureStatus::SignedValid
                } else {
                    let s = verify_signature_cached(&path);
                    match s {
                        // Only flag unsigned DLLs loaded from OUTSIDE the game/app's own install directory!
                        // (Games legitimately ship unsigned engine DLLs like fmod/openal/physx in their own folder)
                        SignatureStatus::Unsigned if !in_host_dir && name_lower.ends_with(".dll") => {
                            suspicious_reasons.push("DLL ngoài thư mục ứng dụng chưa ký số (Unsigned).".to_string());
                        }
                        SignatureStatus::InvalidSignature => {
                            suspicious_reasons.push("Chữ ký số DLL bị sửa đổi / thu hồi!".to_string());
                        }
                        _ => {}
                    }
                    s
                };

                let pe_analysis = if run_pe_check && !is_system && exists_on_disk && name_lower.ends_with(".dll") {
                    let pe = pe_analyzer::analyze_file_cached(&path);
                    if pe.is_pe && pe.is_suspicious() && !matches!(signature, SignatureStatus::SignedValid) {
                        // Inside the game's own folder, only flag DLLs with strong cheat traits (MemoryWrite/Inject/GameHack/Overlay)
                        let strong_cheat_dll = pe.has_memory_rewrite()
                            || pe.capabilities.contains(&PeCapability::GameHackStrings)
                            || pe.capabilities.contains(&PeCapability::OverlayStreamProof)
                            || pe.capabilities.contains(&PeCapability::DriverLoadByovd);
                        if !in_host_dir || strong_cheat_dll {
                            suspicious_reasons.push(format!("Phân tích DLL nghi vấn: {}", pe.summary));
                        }
                    }
                    Some(pe)
                } else {
                    None
                };

                modules.push(ModuleInfo {
                    name,
                    path,
                    base_addr,
                    size_kb,
                    exists_on_disk,
                    is_system,
                    signature,
                    pe_analysis,
                    suspicious_reasons,
                });

                if Module32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);

        modules.sort_by(|a, b| {
            b.suspicious_reasons
                .len()
                .cmp(&a.suspicious_reasons.len())
                .then(a.is_system.cmp(&b.is_system))
        });

        Ok(modules)
    }
}

/// Clean metadata-only RAM layout scanner using VirtualQueryEx (checks RWX & hidden MEM_PRIVATE exec regions)
pub fn scan_process_memory(pid: u32) -> MemoryScanResult {
    if pid <= 4 {
        return MemoryScanResult {
            pid,
            accessible: false,
            error: Some("Không thể soi bộ nhớ của tiến trình nhân Windows.".to_string()),
            rwx_count: 0,
            rwx_total_kb: 0,
            private_exec_count: 0,
            private_exec_total_kb: 0,
            max_private_exec_kb: 0,
            regions: Vec::new(),
            warnings: Vec::new(),
        };
    }

    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) else {
            return MemoryScanResult {
                pid,
                accessible: false,
                error: Some("Không có quyền soi bộ nhớ (hãy bật quyền Admin).".to_string()),
                rwx_count: 0,
                rwx_total_kb: 0,
                private_exec_count: 0,
                private_exec_total_kb: 0,
                max_private_exec_kb: 0,
                regions: Vec::new(),
                warnings: Vec::new(),
            };
        };

        let mut addr: usize = 0;
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        let mut rwx_count = 0usize;
        let mut rwx_total_kb = 0u64;
        let mut private_exec_count = 0usize;
        let mut private_exec_total_kb = 0u64;
        let mut max_private_exec_kb = 0u64;
        let mut regions: Vec<MemoryRegionInfo> = Vec::new();

        for _ in 0..30_000 {
            if VirtualQueryEx(h, Some(addr as *const c_void), &mut mbi, mbi_size) == 0 {
                break;
            }
            let next_addr = addr.saturating_add(mbi.RegionSize);
            if next_addr <= addr {
                break;
            }

            if mbi.State == MEM_COMMIT {
                let p = mbi.Protect;
                let is_rwx = p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
                let is_exec = is_rwx || p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ;
                let is_private = mbi.Type == MEM_PRIVATE;
                let size_kb = (mbi.RegionSize as u64) / 1024;

                if is_rwx {
                    rwx_count += 1;
                    rwx_total_kb += size_kb;
                }
                if is_private && is_exec {
                    private_exec_count += 1;
                    private_exec_total_kb += size_kb;
                    if size_kb > max_private_exec_kb {
                        max_private_exec_kb = size_kb;
                    }
                }

                if (is_rwx || (is_private && is_exec && size_kb >= 64)) && regions.len() < 32 {
                    let detail = if is_rwx && is_private {
                        "Vùng nhớ MEM_PRIVATE RWX (nghi vấn mã tiêm ẩn)".to_string()
                    } else if is_rwx {
                        "Vùng nhớ RWX (Đọc-Ghi-Thực thi)".to_string()
                    } else {
                        "Vùng nhớ thực thi ẩn MEM_PRIVATE (không gắn DLL)".to_string()
                    };
                    regions.push(MemoryRegionInfo {
                        base_addr: mbi.BaseAddress as usize,
                        size_kb,
                        protect: p.0,
                        mem_type: mbi.Type.0,
                        is_rwx,
                        is_private_exec: is_private && is_exec,
                        detail,
                    });
                }
            }
            addr = next_addr;
        }

        let _ = CloseHandle(h);

        let mut warnings = Vec::new();
        if rwx_count > 0 {
            warnings.push(format!(
                "Phát hiện {} vùng nhớ RWX ({} KB) — lưu ý: trình duyệt Chrome/Edge/Java có thể dùng JIT RWX.",
                rwx_count, rwx_total_kb
            ));
        }
        if max_private_exec_kb >= 1024 {
            warnings.push(format!(
                "Phát hiện vùng nhớ thực thi ẩn lớn ({:.1} MB MEM_PRIVATE) không gắn với DLL nào — giống kỹ thuật Manual-Map!",
                max_private_exec_kb as f64 / 1024.0
            ));
        }

        MemoryScanResult {
            pid,
            accessible: true,
            error: None,
            rwx_count,
            rwx_total_kb,
            private_exec_count,
            private_exec_total_kb,
            max_private_exec_kb,
            regions,
            warnings,
        }
    }
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}
