use crate::kernel_hw_audit;
use crate::models::{
    AntiCheatSnapshot, AntiCheatViolation, DeepScanResult, HwidInfo, MacroMonitorSnapshot,
    MouseAuditReport, RiskTier, RobloxGuardSnapshot, ScanSnapshot, SessionProofInfo, Severity,
    SignatureStatus,
};
use crate::roblox_guard;
use crate::win_api::{
    get_computer_and_user, set_thread_low_priority, to_wide_null, verify_signature_cached,
};
use chrono::Local;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{FILETIME, HMODULE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ,
    OPEN_EXISTING,
};
use windows::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, GetThreadContext, IsDebuggerPresent, CONTEXT,
    CONTEXT_DEBUG_REGISTERS_AMD64,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::SystemInformation::{
    GetSystemFirmwareTable, GetSystemInfo, FIRMWARE_TABLE_PROVIDER, SYSTEM_INFO,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, GetProcessTimes};

// Standard Win32 Security APIs for Process DACL Self-Hardening (zero extra crates, zero AV risk!)
#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        p_security_descriptor: *mut c_void,
        lpb_dacl_present: *mut i32,
        p_dacl: *mut *mut c_void,
        lpb_dacl_defaulted: *mut i32,
    ) -> i32;
    fn SetSecurityInfo(
        handle: *mut c_void,
        object_type: u32,
        security_info: u32,
        psid_owner: *mut c_void,
        psid_group: *mut c_void,
        pdacl: *mut c_void,
        psacl: *mut c_void,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
}

static SELF_EXE_LOCK_HANDLE: OnceLock<usize> = OnceLock::new();

/// Locks our own running executable with FILE_SHARE_READ only (omitting FILE_SHARE_DELETE & FILE_SHARE_WRITE)
/// so nobody can delete, rename, or overwrite PC-Check-Pro.exe while it is running.
/// Released automatically by Windows when PC Check Pro exits normally.
pub fn acquire_self_exe_delete_lock() -> bool {
    if SELF_EXE_LOCK_HANDLE.get().is_some() {
        return true;
    }
    let Ok(exe_path) = std::env::current_exe() else {
        return false;
    };
    let wide = to_wide_null(&exe_path.to_string_lossy());
    unsafe {
        if let Ok(h) = CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            if !h.is_invalid() {
                let _ = SELF_EXE_LOCK_HANDLE.set(h.0 as usize);
                return true;
            }
        }
    }
    false
}

/// Hardens the current PC Check Pro process DACL using a protected Allow-only SDDL:
///  - SYSTEM (SY): Full control (keeps Windows DWM/CSRSS/Defender 100% happy)
///  - Administrators (BA): Query + Synchronize only (blocks casual taskkill / suspend / inject without SeDebug)
///  - Everyone (WD): QueryLimited + Synchronize only (blocks all non-admin terminate / suspend / VM_WRITE)
pub fn harden_current_process_dacl() -> bool {
    const SDDL_REVISION_1: u32 = 1;
    const SE_KERNEL_OBJECT: u32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    let sddl = to_wide_null("D:P(A;;GA;;;SY)(A;;0x00101400;;;BA)(A;;0x00101000;;;WD)");
    unsafe {
        let mut sd: *mut c_void = std::ptr::null_mut();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        );
        if ok == 0 || sd.is_null() {
            return false;
        }
        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut p_dacl: *mut c_void = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted);
        let applied = if got != 0 && dacl_present != 0 && !p_dacl.is_null() {
            let status = SetSecurityInfo(
                GetCurrentProcess().0,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_dacl,
                std::ptr::null_mut(),
            );
            status == 0
        } else {
            false
        };
        let _ = LocalFree(sd);
        applied
    }
}

// ======================================================================================
// 1. PURE-RUST IEEE CRC32 & FIPS-180-4 SHA-256 (zero extra crates!)
// ======================================================================================

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ======================================================================================
// 2. HWID FINGERPRINTING (SMBIOS Mainboard UUID + System Disk Serial + Machine Spec)
// ======================================================================================

fn read_smbios_uuid() -> String {
    let provider = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let size = unsafe { GetSystemFirmwareTable(provider, 0, None) };
    if size > 16 && size < 1024 * 1024 {
        let mut buf = vec![0u8; size as usize];
        let got = unsafe { GetSystemFirmwareTable(provider, 0, Some(&mut buf)) };
        if got == size {
            let mut pos = 8usize;
            while pos + 4 <= buf.len() {
                let s_type = buf[pos];
                let s_len = buf[pos + 1] as usize;
                if s_len < 4 || pos + s_len > buf.len() {
                    break;
                }
                if s_type == 1 && s_len >= 24 {
                    let u = &buf[pos + 8..pos + 24];
                    if u.iter().any(|&b| b != 0) && u.iter().any(|&b| b != 0xff) {
                        return format!(
                            "SMBIOS:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                            u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                        );
                    }
                }
                pos += s_len;
                while pos + 1 < buf.len() && !(buf[pos] == 0 && buf[pos + 1] == 0) {
                    pos += 1;
                }
                pos += 2;
            }
        }
    }
    "SMBIOS:FALLBACK".to_string()
}

fn read_disk_serial() -> String {
    let root = to_wide_null("C:\\");
    let mut vol_serial = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(root.as_ptr()),
            None,
            Some(&mut vol_serial),
            None,
            None,
            None,
        )
        .is_ok()
    };
    if ok {
        format!("VOL:{:08X}", vol_serial)
    } else {
        "VOL:UNKNOWN".to_string()
    }
}

pub fn collect_hwid() -> HwidInfo {
    static CACHED_HWID: OnceLock<HwidInfo> = OnceLock::new();
    CACHED_HWID
        .get_or_init(|| {
            let mb = read_smbios_uuid();
            let disk = read_disk_serial();
            let (pc, _user) = get_computer_and_user();
            let cpu_id = std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_default();
            let cores = std::env::var("NUMBER_OF_PROCESSORS").unwrap_or_default();
            let machine = format!("{}|{}|{}", pc, cpu_id, cores);

            let mb_h = to_hex(&sha256(format!("pc-mb|{}", mb).as_bytes()))[..16].to_string();
            let dk_h = to_hex(&sha256(format!("pc-dk|{}", disk).as_bytes()))[..16].to_string();
            let mc_h = to_hex(&sha256(format!("pc-mc|{}", machine).as_bytes()))[..16].to_string();
            let composite = to_hex(&sha256(
                format!("PC-CHECK-HWID-V1|{}|{}|{}", mb, disk, machine).as_bytes(),
            ));

            HwidInfo {
                composite_hwid: composite,
                mainboard_hash: mb_h,
                disk_hash: dk_h,
                machine_hash: mc_h,
            }
        })
        .clone()
}

// ======================================================================================
// 3. SELF-INTEGRITY (.text CRC32/SHA-256, Loader API Hook, LdrNotify, Anti-Debug Dr0-Dr3)
// ======================================================================================

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct LdrDllLoadedData {
    flags: u32,
    full_dll_name: *const UnicodeString,
    base_dll_name: *const UnicodeString,
    dll_base: *mut c_void,
    size_of_image: u32,
}

type PfnLdrDllNotify = unsafe extern "system" fn(u32, *const LdrDllLoadedData, *mut c_void);
type PfnLdrRegister =
    unsafe extern "system" fn(u32, PfnLdrDllNotify, *mut c_void, *mut *mut c_void) -> i32;

static PENDING_LDR_DLLS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

unsafe extern "system" fn on_ldr_dll_loaded(
    reason: u32,
    data: *const LdrDllLoadedData,
    _ctx: *mut c_void,
) {
    // Runs under LdrpLoaderLock — ONLY enqueue path in < 1us, verify outside Loader Lock!
    if reason != 1 || data.is_null() {
        return;
    }
    let full = (*data).full_dll_name;
    if full.is_null() || (*full).buffer.is_null() || (*full).length == 0 {
        return;
    }
    let wlen = ((*full).length as usize) / 2;
    let slice = std::slice::from_raw_parts((*full).buffer, wlen);
    let path = String::from_utf16_lossy(slice);
    if let Some(q) = PENDING_LDR_DLLS.get() {
        if let Ok(mut vec) = q.try_lock() {
            if vec.len() < 128 {
                vec.push(path);
            }
        }
    }
}

struct TextBaseline {
    ptr: *const u8,
    len: usize,
    crc32: u32,
    sha256: [u8; 32],
}
unsafe impl Send for TextBaseline {}
unsafe impl Sync for TextBaseline {}

fn capture_self_text_baseline() -> Option<TextBaseline> {
    unsafe {
        let hmod: HMODULE = GetModuleHandleW(PCWSTR::null()).ok()?;
        let base = hmod.0 as *const u8;
        if base.is_null() || *base != b'M' || *base.add(1) != b'Z' {
            return None;
        }
        let lfanew = *(base.add(0x3c) as *const i32);
        if lfanew <= 0 || lfanew > 4096 {
            return None;
        }
        let nt = base.add(lfanew as usize);
        if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
            return None;
        }
        let num_sections = *(nt.add(6) as *const u16) as usize;
        let opt_hdr_size = *(nt.add(20) as *const u16) as usize;
        let sec_table = nt.add(24 + opt_hdr_size);

        for i in 0..num_sections {
            let sec = sec_table.add(i * 40);
            let name = std::slice::from_raw_parts(sec, 8);
            if &name[..5] == b".text" && name[5] == 0 {
                let vsize = *(sec.add(8) as *const u32) as usize;
                let vaddr = *(sec.add(12) as *const u32) as usize;
                if vsize > 0 && vsize <= 32 * 1024 * 1024 {
                    let ptr = base.add(vaddr);
                    let slice = std::slice::from_raw_parts(ptr, vsize);
                    return Some(TextBaseline {
                        ptr,
                        len: vsize,
                        crc32: crc32(slice),
                        sha256: sha256(slice),
                    });
                }
            }
        }
        None
    }
}

fn check_loader_apis_clean() -> bool {
    let targets: [(&str, &str); 3] = [
        ("kernel32.dll", "LoadLibraryA"),
        ("kernel32.dll", "LoadLibraryW"),
        ("ntdll.dll", "LdrLoadDll"),
    ];
    for (dll, func) in targets {
        let dll_w = to_wide_null(dll);
        let func_c = format!("{}\0", func);
        unsafe {
            if let Ok(hmod) = GetModuleHandleW(PCWSTR(dll_w.as_ptr())) {
                if let Some(proc_fn) =
                    GetProcAddress(hmod, windows::core::PCSTR(func_c.as_ptr()))
                {
                    let p = proc_fn as *const u8;
                    let b = std::slice::from_raw_parts(p, 16);
                    let hooked = b[0] == 0xE9
                        || b[0] == 0xEB
                        || (b[0] == 0xFF && b[1] == 0x25)
                        || (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0)
                        || (b[0] == 0x68 && b[5] == 0xC3);
                    if hooked {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn check_debugger_and_hw_bp() -> (bool, bool) {
    unsafe {
        let mut dbg = IsDebuggerPresent().as_bool();
        let mut remote = windows::Win32::Foundation::BOOL(0);
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote).is_ok() && remote.as_bool() {
            dbg = true;
        }
        let mut hw_bp = false;
        let mut ctx = CONTEXT::default();
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        if GetThreadContext(GetCurrentThread(), &mut ctx).is_ok() {
            if ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0 {
                hw_bp = true;
            }
        }
        (dbg, hw_bp)
    }
}

fn register_ldr_notification_once() {
    static REGISTERED: OnceLock<()> = OnceLock::new();
    REGISTERED.get_or_init(|| {
        let _ = PENDING_LDR_DLLS.set(Mutex::new(Vec::new()));
        let ntdll_w = to_wide_null("ntdll.dll");
        unsafe {
            if let Ok(hnt) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) {
                if let Some(proc_fn) = GetProcAddress(
                    hnt,
                    windows::core::PCSTR(b"LdrRegisterDllNotification\0".as_ptr()),
                ) {
                    let reg: PfnLdrRegister = std::mem::transmute(proc_fn);
                    let mut cookie: *mut c_void = std::ptr::null_mut();
                    let _ = reg(0, on_ldr_dll_loaded, std::ptr::null_mut(), &mut cookie);
                }
            }
        }
    });
}

// ======================================================================================
// 4. PROCESS RESOURCE SAMPLER
// ======================================================================================

struct ResourceSampler {
    prev_proc_100ns: u64,
    prev_wall: Instant,
    num_cpus: f64,
}

impl ResourceSampler {
    fn new() -> Self {
        let mut si = SYSTEM_INFO::default();
        unsafe { GetSystemInfo(&mut si) };
        let cpus = (si.dwNumberOfProcessors.max(1)) as f64;
        Self {
            prev_proc_100ns: Self::read_proc_time_100ns(),
            prev_wall: Instant::now(),
            num_cpus: cpus,
        }
    }

    fn read_proc_time_100ns() -> u64 {
        let (mut cr, mut ex, mut kr, mut us) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        unsafe {
            if GetProcessTimes(GetCurrentProcess(), &mut cr, &mut ex, &mut kr, &mut us).is_ok() {
                let k = ((kr.dwHighDateTime as u64) << 32) | (kr.dwLowDateTime as u64);
                let u = ((us.dwHighDateTime as u64) << 32) | (us.dwLowDateTime as u64);
                return k + u;
            }
        }
        0
    }

    fn sample(&mut self) -> (f64, f64) {
        let mut pmc = PROCESS_MEMORY_COUNTERS::default();
        let ram_mb = unsafe {
            if GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut pmc,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
            .is_ok()
            {
                pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)
            } else {
                0.0
            }
        };

        let cur_proc = Self::read_proc_time_100ns();
        let dt_sec = self.prev_wall.elapsed().as_secs_f64();
        let cpu_pct = if dt_sec >= 0.25 && cur_proc >= self.prev_proc_100ns {
            let dproc_sec = (cur_proc - self.prev_proc_100ns) as f64 / 10_000_000.0;
            self.prev_proc_100ns = cur_proc;
            self.prev_wall = Instant::now();
            ((dproc_sec / dt_sec) * (100.0 / self.num_cpus)).clamp(0.0, 100.0)
        } else {
            0.0
        };
        (cpu_pct, ram_mb)
    }
}

// ======================================================================================
// 5. UNIFIED LOCAL RISK SCORE ENGINE (0 - 100) + DUAL WATCHDOG (ANTI-SUSPEND)
// ======================================================================================

struct GuardShared {
    snapshot: AntiCheatSnapshot,
    seen_event_keys: HashSet<String>,
    seen_dlls: HashSet<String>,
}

fn compute_self_exe_sha256_short() -> String {
    let Ok(path) = std::env::current_exe() else {
        return "UNAVAILABLE".to_string();
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return "UNAVAILABLE".to_string();
    };
    let hex = to_hex(&sha256(&bytes)).to_uppercase();
    hex.chars().take(16).collect()
}

pub struct AntiCheatGuardHandle {
    shared: Arc<Mutex<GuardShared>>,
    shutdown: Arc<AtomicBool>,
    main_monitor_tick_ms: Arc<AtomicU64>,
    start_instant: Instant,
}

impl AntiCheatGuardHandle {
    pub fn start() -> Self {
        register_ldr_notification_once();
        let skip_dacl_for_test = std::env::args().any(|a| a == "--no-uac");
        let exe_delete_locked = acquire_self_exe_delete_lock();
        let dacl_hardened = if skip_dacl_for_test {
            false
        } else {
            harden_current_process_dacl()
        };
        let hwid = collect_hwid();
        let start_instant = Instant::now();
        let baseline = capture_self_text_baseline();
        let exe_sha256_short = compute_self_exe_sha256_short();

        let mut init_snap = AntiCheatSnapshot::default();
        let sess_seed = format!(
            "{}|{}|{}",
            hwid.composite_hwid,
            std::process::id(),
            Local::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let sess_hex = to_hex(&sha256(sess_seed.as_bytes())).to_uppercase();
        let session_id = format!("PC-{}-{}", &sess_hex[..4], &sess_hex[4..8]);
        let started_at = Local::now().format("%H:%M:%S %d/%m/%Y").to_string();
        init_snap.session = SessionProofInfo {
            session_id,
            match_code: String::new(),
            started_at,
            uptime_secs: 0,
            uptime_formatted: "00:00:00".to_string(),
            peak_risk_score: 0,
            watchdog_interruptions: 0,
            apps_opened_count: 0,
            apps_closed_count: 0,
            proof_code: String::new(),
            last_heartbeat_sent_at: "Chưa gửi".to_string(),
            total_heartbeats_sent: 0,
        };
        init_snap.hwid = hwid;
        if let Some(ref b) = baseline {
            init_snap.integrity.text_size = b.len;
            init_snap.integrity.text_crc32 = b.crc32;
            init_snap.integrity.text_sha256_short = to_hex(&b.sha256)[..16].to_string();
            init_snap.integrity.text_intact = true;
        }
        init_snap.integrity.loader_apis_clean = check_loader_apis_clean();
        init_snap.integrity.watchdog_healthy = true;
        init_snap.integrity.dacl_hardened = dacl_hardened;
        init_snap.integrity.exe_delete_locked = exe_delete_locked;
        init_snap.integrity.exe_sha256_short = exe_sha256_short;
        init_snap.integrity.clock_tamper_detected = false;

        let shared = Arc::new(Mutex::new(GuardShared {
            snapshot: init_snap,
            seen_event_keys: HashSet::new(),
            seen_dlls: HashSet::new(),
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let main_monitor_tick_ms = Arc::new(AtomicU64::new(0));

        // Dual Watchdog A <-> Watchdog B atomic ticks (Anti-Suspend / Anti-Freeze)
        let wd_a_tick = Arc::new(AtomicU64::new(0));
        let wd_b_tick = Arc::new(AtomicU64::new(0));

        {
            let sh = Arc::clone(&shared);
            let stop = Arc::clone(&shutdown);
            let a_t = Arc::clone(&wd_a_tick);
            let b_t = Arc::clone(&wd_b_tick);
            let m_t = Arc::clone(&main_monitor_tick_ms);
            thread::Builder::new()
                .name("ac-watchdog-a".to_string())
                .spawn(move || {
                    set_thread_low_priority();
                    while !stop.load(Ordering::Relaxed) {
                        let now = start_instant.elapsed().as_millis() as u64;
                        a_t.store(now, Ordering::Relaxed);
                        let b_last = b_t.load(Ordering::Relaxed);
                        let m_last = m_t.load(Ordering::Relaxed);
                        let b_stalled = now > 5000 && now.saturating_sub(b_last) > 3500;
                        let m_stalled = m_last > 0 && now.saturating_sub(m_last) > 8000;
                        if let Ok(mut guard) = sh.lock() {
                            guard.snapshot.integrity.watchdog_healthy = !b_stalled && !m_stalled;
                            if b_stalled || m_stalled {
                                guard.snapshot.session.watchdog_interruptions += 1;
                                let name = if b_stalled {
                                    "WatchdogThreadB"
                                } else {
                                    "LiveProcessMonitor"
                                };
                                push_violation_locked(
                                    &mut guard,
                                    "WATCHDOG_FREEZE",
                                    65,
                                    format!("Phát hiện luồng {} bị treo/đóng băng (Suspend)!", name),
                                );
                            }
                        }
                        thread::sleep(Duration::from_millis(500));
                    }
                })
                .ok();
        }

        {
            let sh = Arc::clone(&shared);
            let stop = Arc::clone(&shutdown);
            let a_t = Arc::clone(&wd_a_tick);
            let b_t = Arc::clone(&wd_b_tick);
            thread::Builder::new()
                .name("ac-watchdog-b".to_string())
                .spawn(move || {
                    set_thread_low_priority();
                    while !stop.load(Ordering::Relaxed) {
                        let now = start_instant.elapsed().as_millis() as u64;
                        b_t.store(now, Ordering::Relaxed);
                        let a_last = a_t.load(Ordering::Relaxed);
                        if now > 5000 && now.saturating_sub(a_last) > 3500 {
                            if let Ok(mut guard) = sh.lock() {
                                guard.snapshot.integrity.watchdog_healthy = false;
                                push_violation_locked(
                                    &mut guard,
                                    "WATCHDOG_FREEZE",
                                    65,
                                    "Phát hiện luồng WatchdogThreadA bị đóng băng (Suspend)!".to_string(),
                                );
                            }
                        }
                        thread::sleep(Duration::from_millis(500));
                    }
                })
                .ok();
        }

        // Self-Integrity + Resource Check worker (every 2.5s, 0 network traffic)
        {
            let sh = Arc::clone(&shared);
            let stop = Arc::clone(&shutdown);
            thread::Builder::new()
                .name("ac-self-integrity".to_string())
                .spawn(move || {
                    set_thread_low_priority();
                    self_integrity_loop(sh, stop, baseline);
                })
                .ok();
        }

        Self {
            shared,
            shutdown,
            main_monitor_tick_ms,
            start_instant,
        }
    }

    pub fn clone_monitor_pulse(&self) -> (Arc<AtomicU64>, Instant) {
        (Arc::clone(&self.main_monitor_tick_ms), self.start_instant)
    }

    pub fn record_process_activity(&self, opened: usize, closed: usize) {
        if let Ok(mut g) = self.shared.lock() {
            g.snapshot.session.apps_opened_count =
                g.snapshot.session.apps_opened_count.saturating_add(opened as u32);
            g.snapshot.session.apps_closed_count =
                g.snapshot.session.apps_closed_count.saturating_add(closed as u32);
        }
    }

    pub fn mark_session_heartbeat_sent(&self) {
        if let Ok(mut g) = self.shared.lock() {
            g.snapshot.session.total_heartbeats_sent += 1;
            g.snapshot.session.last_heartbeat_sent_at = Local::now().format("%H:%M:%S").to_string();
        }
    }

    pub fn sync_live_telemetry(
        &self,
        snap: &ScanSnapshot,
        deep: Option<&DeepScanResult>,
        mouse: &MouseAuditReport,
        macro_snap: &MacroMonitorSnapshot,
        roblox_guard_snap: &RobloxGuardSnapshot,
        match_code: &str,
    ) -> AntiCheatSnapshot {
        let mut g = match self.shared.lock() {
            Ok(guard) => guard,
            Err(_) => return AntiCheatSnapshot::default(),
        };

        let mut score: u32 = 0;
        let mut breakdown: Vec<(String, u32)> = Vec::new();

        // 1. Self-Integrity / Anti-Bypass
        if !g.snapshot.integrity.text_intact {
            score = (score + 90).min(100);
            breakdown.push(("Mã .text của PC Check bị sửa đổi (Byte Patch)".to_string(), 90));
        }
        if !g.snapshot.integrity.loader_apis_clean {
            score = (score + 65).min(100);
            breakdown.push(("Phát hiện Inline Hook trên LoadLibrary/LdrLoadDll".to_string(), 65));
        }
        if g.snapshot.integrity.debugger_detected {
            score = (score + 70).min(100);
            breakdown.push(("Phát hiện Debugger gắn vào tiến trình".to_string(), 70));
        }
        if g.snapshot.integrity.hw_breakpoint_detected {
            score = (score + 75).min(100);
            breakdown.push(("Phát hiện Hardware Breakpoint (Dr0-Dr3)".to_string(), 75));
        }
        if !g.snapshot.integrity.watchdog_healthy {
            score = (score + 65).min(100);
            breakdown.push(("Watchdog phát hiện luồng bị đóng băng (Suspend)".to_string(), 65));
        }
        if g.snapshot.integrity.clock_tamper_detected {
            score = (score + 75).min(100);
            breakdown.push(("Phát hiện chỉnh lùi / tua đồng hồ hệ thống (Clock Tamper)".to_string(), 75));
        }
        if !g.snapshot.integrity.unsigned_injected_dlls.is_empty() {
            score = (score + 50).min(100);
            breakdown.push((
                format!(
                    "DLL không chữ ký nạp vào PC Check Pro ({})",
                    g.snapshot.integrity.unsigned_injected_dlls.len()
                ),
                50,
            ));
        }

        // 2. Live Running Process Threats
        if snap.memory_rewrite_count > 0 {
            let pts = (snap.memory_rewrite_count as u32 * 40).min(70);
            score = (score + pts).min(100);
            breakdown.push((
                format!("App có khả năng sửa RAM/Inject ({})", snap.memory_rewrite_count),
                pts,
            ));
        }
        if snap.renamed_app_count > 0 {
            let pts = (snap.renamed_app_count as u32 * 35).min(55);
            score = (score + pts).min(100);
            breakdown.push((
                format!("App nghi đổi tên giả dạng ({})", snap.renamed_app_count),
                pts,
            ));
        }
        if snap.deleted_exe_count > 0 {
            score = (score + 55).min(100);
            breakdown.push((
                format!("App tự xóa file khi đang chạy ({})", snap.deleted_exe_count),
                55,
            ));
        }
        if snap.stream_proof_count > 0 {
            score = (score + 45).min(100);
            breakdown.push((
                format!("Cửa sổ chống quay màn hình ({})", snap.stream_proof_count),
                45,
            ));
        }
        if snap.high_risk_count > 0 && snap.memory_rewrite_count == 0 && snap.renamed_app_count == 0 {
            let pts = (snap.high_risk_count as u32 * 30).min(55);
            score = (score + pts).min(100);
            breakdown.push((format!("App rủi ro cao đang chạy ({})", snap.high_risk_count), pts));
        }

        for p in snap
            .processes
            .iter()
            .filter(|p| p.max_severity >= Severity::High)
            .take(4)
        {
            let reason = p
                .flags
                .first()
                .map(|f| f.label.as_str())
                .unwrap_or("App rủi ro cao");
            push_violation_locked(
                &mut g,
                "APP_NGHI_VAN",
                35,
                format!("{} (PID {}): {}", p.name, p.pid, reason),
            );
        }

        // 3. Deep RAM Handle / BYOVD Driver / Test-Signing
        if let Some(d) = deep {
            if !d.handle_threats.is_empty() {
                score = (score + 60).min(100);
                breakdown.push((
                    format!("Handle đọc/ghi RAM vào game ({})", d.handle_threats.len()),
                    60,
                ));
                for h in d.handle_threats.iter().take(2) {
                    push_violation_locked(&mut g, "HANDLE_RAM_GAME", 60, h.detail.clone());
                }
            }
            if !d.suspicious_drivers.is_empty() {
                score = (score + 65).min(100);
                breakdown.push((
                    format!("Driver nhân đáng ngờ / BYOVD ({})", d.suspicious_drivers.len()),
                    65,
                ));
                for drv in d.suspicious_drivers.iter().take(2) {
                    push_violation_locked(
                        &mut g,
                        "DRIVER_BYOVD",
                        65,
                        format!("Driver nhân đáng ngờ: {}", drv.name),
                    );
                }
            }
            if d.system_integrity.test_signing_enabled || d.system_integrity.debug_mode_enabled {
                score = (score + 35).min(100);
                breakdown.push(("Windows đang bật Test-Signing / Kernel Debug".to_string(), 35));
            }
            if d.system_integrity.vulnerable_driver_blocklist == Some(false) {
                score = (score + 25).min(100);
                breakdown.push(("Microsoft Vulnerable Driver Blocklist bị TẮT".to_string(), 25));
            }
            // Pillar 1: Suspicious recent kernel driver installs (Event 7045) & closed cheat apps (BAM)
            let crit_7045 = d
                .recent_driver_installs
                .iter()
                .filter(|r| r.severity >= Severity::High)
                .count();
            if crit_7045 > 0 {
                score = (score + 45).min(100);
                breakdown.push((
                    format!("Driver nhân lạ vừa nạp trong 24h (Event 7045: {})", crit_7045),
                    45,
                ));
                for r in d.recent_driver_installs.iter().filter(|r| r.severity >= Severity::High).take(2) {
                    push_violation_locked(
                        &mut g,
                        "DRIVER_7045",
                        45,
                        format!("{} ({}) — {}", r.service_name, r.time_created, r.reason),
                    );
                }
            }
            let crit_bam = d
                .recent_closed_apps
                .iter()
                .filter(|b| b.severity == Severity::Critical)
                .count();
            if crit_bam > 0 {
                score = (score + 45).min(100);
                breakdown.push((
                    format!("App nghi hack/macro vừa chạy rồi đóng (BAM: {})", crit_bam),
                    45,
                ));
                for b in d.recent_closed_apps.iter().filter(|b| b.severity == Severity::Critical).take(2) {
                    push_violation_locked(
                        &mut g,
                        "BAM_CLOSED_APP",
                        45,
                        format!("{} ({} phút trước) — {}", b.exe_name, b.minutes_ago, b.reason),
                    );
                }
            }
            // Pillar 2: Modern Hardware Cheat (PCIe DMA FPGA / KMBox / Makcu / USB Serial COM)
            if d.hardware_report.dma_risk_count > 0 {
                score = (score + 80).min(100);
                breakdown.push((
                    format!("Phát hiện phần cứng PCIe DMA / FPGA ({})", d.hardware_report.dma_risk_count),
                    80,
                ));
                for hw in d.hardware_report.findings.iter().filter(|f| f.severity == Severity::Critical).take(2) {
                    push_violation_locked(
                        &mut g,
                        "HARDWARE_DMA_KMBOX",
                        80,
                        format!("{}: {}", hw.kind, hw.device_name),
                    );
                }
            } else {
                let crit_hw = d
                    .hardware_report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Critical)
                    .count();
                let high_hw = d
                    .hardware_report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::High)
                    .count();
                if crit_hw > 0 {
                    score = (score + 75).min(100);
                    breakdown.push((format!("Mạch điều khiển KMBox / Makcu ({})", crit_hw), 75));
                } else if high_hw > 0 {
                    score = (score + 25).min(100);
                    breakdown.push((
                        format!("Cổng USB Serial / Vi điều khiển COM ({})", high_hw),
                        25,
                    ));
                }
            }
        }

        // 4. Live Roblox Guard Anti-Inject & Lua Executor Blocks
        if !roblox_guard_snap.events.is_empty() {
            score = (score + 90).min(100);
            breakdown.push((
                format!(
                    "Roblox Guard chặn tấn công tiêm DLL / Lua Executor ({})",
                    roblox_guard_snap.events.len()
                ),
                90,
            ));
            for ev in roblox_guard_snap.events.iter().take(3) {
                push_violation_locked(&mut g, "ROBLOX_INJECT_BLOCK", 90, ev.detail.clone());
            }
        }

        // 5. Live Macro Spam + Aimbot Snap + Uniform Randomizer + Mouse Suites / Drivers / Spoof HW
        for ma in &macro_snap.alerts {
            let pts = match ma.trigger_kind {
                crate::models::MacroTriggerKind::AimbotSnapTrigger => 50,
                crate::models::MacroTriggerKind::ComboReplayFingerprint => 45,
                crate::models::MacroTriggerKind::RoboticComboRhythm => 45,
                crate::models::MacroTriggerKind::SuperhumanSpeed => 40,
                crate::models::MacroTriggerKind::MultiKeyComboMacro => 40,
                crate::models::MacroTriggerKind::RoboticRegularity => 35,
                crate::models::MacroTriggerKind::UltraShortMacroPulse => 35,
                crate::models::MacroTriggerKind::SoftwareInjected => 35,
                crate::models::MacroTriggerKind::UniformRandomizerMacro => 35,
                crate::models::MacroTriggerKind::FixedCoordinateClick => 30,
            };
            score = (score + pts).min(100);
            breakdown.push((
                format!(
                    "{} — {} ({:.1}/s)",
                    ma.trigger_kind.label_vi(),
                    ma.key_name,
                    ma.peak_rate_per_sec
                ),
                pts,
            ));
            push_violation_locked(&mut g, "MACRO_SPAM", pts, ma.detail.clone());
        }

        let crit_mouse_drv = mouse
            .virtual_input_drivers
            .iter()
            .filter(|d| d.severity >= Severity::High)
            .count();
        if crit_mouse_drv > 0 {
            score = (score + 45).min(100);
            breakdown.push((format!("Driver chuột ảo / Interception ({})", crit_mouse_drv), 45));
        }
        let spoof_mice = mouse
            .connected_mice
            .iter()
            .filter(|m| m.is_hardware_spoof_risk)
            .count();
        if spoof_mice > 0 {
            score = (score + 55).min(100);
            breakdown.push((format!("Thiết bị phần cứng giả lập chuột ({})", spoof_mice), 55));
        }
        let crit_mouse_apps = mouse
            .running_mouse_apps
            .iter()
            .filter(|a| a.severity >= Severity::High)
            .count();
        if crit_mouse_apps > 0 {
            score = (score + 35).min(100);
            breakdown.push((
                format!("Công cụ Macro / AutoClick đang chạy ({})", crit_mouse_apps),
                35,
            ));
        } else if !mouse.running_mouse_apps.is_empty() {
            score = (score + 10).min(100);
            breakdown.push((
                format!("Phần mềm hãng chuột đang mở ({})", mouse.running_mouse_apps.len()),
                10,
            ));
        }

        g.snapshot.risk_score = score;
        g.snapshot.risk_tier = RiskTier::from_score(score);
        g.snapshot.risk_breakdown = breakdown;

        // Pillar 4: Update continuous Tournament Session Proof & Uptime
        let uptime_s = self.start_instant.elapsed().as_secs();
        let hrs = uptime_s / 3600;
        let mins = (uptime_s % 3600) / 60;
        let secs = uptime_s % 60;
        g.snapshot.session.match_code = match_code.trim().to_string();
        g.snapshot.session.uptime_secs = uptime_s;
        g.snapshot.session.uptime_formatted = format!("{:02}:{:02}:{:02}", hrs, mins, secs);
        if score > g.snapshot.session.peak_risk_score {
            g.snapshot.session.peak_risk_score = score;
        }
        let self_ok = g.snapshot.integrity.text_intact
            && g.snapshot.integrity.loader_apis_clean
            && g.snapshot.integrity.watchdog_healthy
            && !g.snapshot.integrity.debugger_detected
            && !g.snapshot.integrity.hw_breakpoint_detected
            && !g.snapshot.integrity.clock_tamper_detected;
        let proof_input = format!(
            "PCPRO-V26|{}|{}|{}|{}|{}|{}|{}|{}",
            g.snapshot.session.session_id,
            g.snapshot.session.match_code,
            g.snapshot.hwid.composite_hwid,
            g.snapshot.integrity.exe_sha256_short,
            g.snapshot.session.started_at,
            uptime_s / 30,
            g.snapshot.session.peak_risk_score,
            if self_ok { "OK" } else { "TAMPER" }
        );
        let ph = to_hex(&sha256(proof_input.as_bytes())).to_uppercase();
        g.snapshot.session.proof_code = format!("PROOF-{}-{}-{}", &ph[..4], &ph[4..8], &ph[8..12]);

        g.snapshot.clone()
    }

    pub fn get_snapshot(&self) -> AntiCheatSnapshot {
        self.shared
            .lock()
            .map(|g| g.snapshot.clone())
            .unwrap_or_default()
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn push_violation_locked(g: &mut GuardShared, category: &str, score_delta: u32, detail: String) {
    let key = format!("{}|{}", category, detail);
    if g.seen_event_keys.contains(&key) {
        return;
    }
    if g.seen_event_keys.len() > 200 {
        g.seen_event_keys.clear();
    }
    g.seen_event_keys.insert(key);

    let ts = Local::now().format("%H:%M:%S").to_string();
    g.snapshot.recent_violations.insert(
        0,
        AntiCheatViolation {
            timestamp: ts,
            category: category.to_string(),
            score_delta,
            detail,
        },
    );
    if g.snapshot.recent_violations.len() > 40 {
        g.snapshot.recent_violations.truncate(40);
    }
}

fn self_integrity_loop(
    shared: Arc<Mutex<GuardShared>>,
    shutdown: Arc<AtomicBool>,
    baseline: Option<TextBaseline>,
) {
    let mut sampler = ResourceSampler::new();
    let mut last_check = Instant::now() - Duration::from_secs(60);
    let mut prev_mono = Instant::now();
    let mut prev_wall = SystemTime::now();

    while !shutdown.load(Ordering::Relaxed) {
        if last_check.elapsed() >= Duration::from_millis(2500) {
            last_check = Instant::now();
            let (cpu_pct, ram_mb) = sampler.sample();

            // Anti-Clock-Tampering: detect system clock set backwards (>10s) or jumped abnormally (>45s vs monotonic QPC)
            let mono_step = prev_mono.elapsed().as_secs_f64();
            let now_wall = SystemTime::now();
            let wall_step = match now_wall.duration_since(prev_wall) {
                Ok(d) => d.as_secs_f64(),
                Err(e) => -(e.duration().as_secs_f64()),
            };
            prev_mono = Instant::now();
            prev_wall = now_wall;
            let clock_tampered_now = wall_step < -10.0 || (wall_step - mono_step).abs() > 45.0;

            let text_ok = if let Some(ref b) = baseline {
                let slice = unsafe { std::slice::from_raw_parts(b.ptr, b.len) };
                crc32(slice) == b.crc32 || sha256(slice) == b.sha256
            } else {
                true
            };
            let loader_ok = check_loader_apis_clean();
            let (dbg, hw_bp) = check_debugger_and_hw_bp();

            let mut new_dlls = Vec::new();
            if let Some(q) = PENDING_LDR_DLLS.get() {
                if let Ok(mut vec) = q.lock() {
                    new_dlls.append(&mut *vec);
                }
            }

            let mut unsigned_newly_found = Vec::new();
            for path in new_dlls {
                let low = path.to_lowercase();
                let already = shared
                    .lock()
                    .map(|g| g.seen_dlls.contains(&low))
                    .unwrap_or(true);
                if already {
                    continue;
                }
                if let Ok(mut g) = shared.lock() {
                    g.seen_dlls.insert(low.clone());
                }
                if low.starts_with("c:\\windows\\system32\\")
                    || low.starts_with("c:\\windows\\syswow64\\")
                    || low.starts_with("c:\\windows\\winsxs\\")
                {
                    continue;
                }
                let sig = verify_signature_cached(&path);
                if !matches!(sig, SignatureStatus::SignedValid) {
                    let fname = std::path::Path::new(&path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&path)
                        .to_string();
                    unsigned_newly_found.push(fname);
                }
            }

            if let Ok(mut g) = shared.lock() {
                g.snapshot.cpu_percent = cpu_pct;
                g.snapshot.ram_mb = ram_mb;
                g.snapshot.integrity.text_intact = text_ok;
                g.snapshot.integrity.loader_apis_clean = loader_ok;
                g.snapshot.integrity.debugger_detected = dbg;
                g.snapshot.integrity.hw_breakpoint_detected = hw_bp;
                if clock_tampered_now {
                    g.snapshot.integrity.clock_tamper_detected = true;
                }
                g.snapshot.integrity.last_checked_at = Local::now().format("%H:%M:%S").to_string();

                if clock_tampered_now {
                    push_violation_locked(
                        &mut g,
                        "CLOCK_TAMPER",
                        75,
                        format!(
                            "Phát hiện chỉnh đổi đồng hồ Windows bất thường (lệch {:.0}s so với đồng hồ thực)!",
                            wall_step - mono_step
                        ),
                    );
                }

                if !text_ok {
                    push_violation_locked(
                        &mut g,
                        "MEMORY_PATCH",
                        90,
                        "Phát hiện sửa đổi byte trong vùng mã .text của PC Check Pro!".to_string(),
                    );
                }
                if !loader_ok {
                    push_violation_locked(
                        &mut g,
                        "INLINE_API_HOOK",
                        65,
                        "Phát hiện Inline Hook trên LoadLibraryA/W hoặc LdrLoadDll!".to_string(),
                    );
                }
                if dbg {
                    push_violation_locked(
                        &mut g,
                        "DEBUGGER",
                        70,
                        "Phát hiện trình gỡ lỗi (Debugger) đang gắn vào PC Check Pro!".to_string(),
                    );
                }
                if hw_bp {
                    push_violation_locked(
                        &mut g,
                        "HW_BREAKPOINT",
                        75,
                        "Phát hiện thanh ghi Hardware Breakpoint (Dr0-Dr3) đang bật!".to_string(),
                    );
                }
                for fname in unsigned_newly_found {
                    if !g.snapshot.integrity.unsigned_injected_dlls.contains(&fname) {
                        g.snapshot.integrity.unsigned_injected_dlls.push(fname.clone());
                    }
                    push_violation_locked(
                        &mut g,
                        "UNSIGNED_DLL",
                        50,
                        format!("Phát hiện DLL không chữ ký nạp vào PC Check Pro: {}", fname),
                    );
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Offline self-test invoked via `--test-anticheat` to verify HWID, .text integrity,
/// loader API prologues, anti-debug & byte-patch detection.
pub fn run_anticheat_self_test() -> Value {
    let hwid = collect_hwid();
    let baseline = capture_self_text_baseline();
    let text_ok = baseline.as_ref().map(|b| b.len > 1000).unwrap_or(false);
    let loader_clean = check_loader_apis_clean();
    let (dbg, hw_bp) = check_debugger_and_hw_bp();
    let kernel_shield = kernel_hw_audit::inspect_kernel_shield();
    let drv_7045 = kernel_hw_audit::scan_recent_driver_installs_7045();
    let bam_closed = kernel_hw_audit::scan_recent_closed_apps_bam(&[]);
    let hw_audit = kernel_hw_audit::run_hardware_cheat_audit();
    let exe_delete_locked = acquire_self_exe_delete_lock();
    let dacl_hardened = harden_current_process_dacl();
    let exe_sha256_short = compute_self_exe_sha256_short();
    let roblox_guard_test = roblox_guard::run_roblox_guard_self_test();
    let roblox_guard_ok = roblox_guard_test
        .get("all_passed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut sim = vec![0x55u8, 0x48, 0x89, 0xE5, 0x8B, 0x45, 0x10, 0xC3];
    let c1 = crc32(&sim);
    let s1 = sha256(&sim);
    sim[4] = 0x90;
    let patch_detected = c1 != crc32(&sim) && s1 != sha256(&sim);

    let all_ok = hwid.composite_hwid.len() == 64
        && text_ok
        && loader_clean
        && !dbg
        && !hw_bp
        && patch_detected
        && exe_delete_locked
        && dacl_hardened
        && exe_sha256_short.len() == 16
        && roblox_guard_ok;

    json!({
        "all_passed": all_ok,
        "hwid": hwid,
        "exe_sha256_short": exe_sha256_short,
        "text_baseline_bytes": baseline.as_ref().map(|b| b.len).unwrap_or(0),
        "text_crc32": baseline.as_ref().map(|b| format!("{:08x}", b.crc32)).unwrap_or_default(),
        "loader_apis_clean": loader_clean,
        "debugger_detected": dbg,
        "hw_breakpoint_detected": hw_bp,
        "byte_patch_sim_detected": patch_detected,
        "exe_delete_locked": exe_delete_locked,
        "dacl_hardened": dacl_hardened,
        "roblox_guard_test": roblox_guard_test,
        "kernel_shield": kernel_shield,
        "event_7045_count": drv_7045.len(),
        "bam_recent_closed_count": bam_closed.len(),
        "hardware_audit": {
            "duration_ms": hw_audit.duration_ms,
            "total_pci_checked": hw_audit.total_pci_checked,
            "total_serial_ports": hw_audit.total_serial_ports,
            "dma_risk_count": hw_audit.dma_risk_count,
            "serial_board_count": hw_audit.serial_board_count,
            "findings_count": hw_audit.findings.len()
        }
    })
}
