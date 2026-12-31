use crate::models::SignatureStatus;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, BOOL, FILETIME, HANDLE, HWND, LPARAM, LUID, RECT,
};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTOPRIMARY,
};
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptQueryObject, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, HCERTSTORE,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_DATA_PROVIDER_FLAGS,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{GetFileAttributesW, FILE_ATTRIBUTE_HIDDEN};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, SetThreadPriority, TerminateProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, THREAD_MODE_BACKGROUND_BEGIN,
    THREAD_MODE_BACKGROUND_END, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_IDLE,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetClassNameW, GetForegroundWindow, GetLayeredWindowAttributes,
    GetSystemMetrics, GetWindowDisplayAffinity, GetWindowLongW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow,
    IsWindowVisible, SetLayeredWindowAttributes, SetWindowPos, ShowWindow, GWL_EXSTYLE,
    LAYERED_WINDOW_ATTRIBUTES_FLAGS, LWA_ALPHA, SET_WINDOW_POS_FLAGS, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNOACTIVATE,
    WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
};

const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID::from_values(
    0x00AAC56B,
    0xCD44,
    0x11d0,
    [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
);

#[derive(Clone, Hash, PartialEq, Eq)]
struct SigCacheKey {
    path_lower: String,
    file_size: u64,
    mtime_secs: u64,
}

static SIG_CACHE: OnceLock<Mutex<HashMap<SigCacheKey, SignatureStatus>>> = OnceLock::new();
static SIGNER_CACHE: OnceLock<Mutex<HashMap<SigCacheKey, String>>> = OnceLock::new();

fn sig_cache() -> &'static Mutex<HashMap<SigCacheKey, SignatureStatus>> {
    SIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn signer_cache() -> &'static Mutex<HashMap<SigCacheKey, String>> {
    SIGNER_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn sig_cache_size() -> usize {
    sig_cache().lock().map(|m| m.len()).unwrap_or(0)
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Set the current worker thread to low CPU priority so games NEVER stutter!
pub fn set_thread_low_priority() {
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

/// Set the current worker thread to IDLE + Background I/O mode for heavy disk/forensics scans.
pub fn begin_background_io_priority() {
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }
}

pub fn end_background_io_priority() {
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
    }
}

pub fn is_elevated_admin() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn enable_se_debug_privilege() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_err()
        {
            return false;
        }
        let priv_name = to_wide_null("SeDebugPrivilege");
        let mut luid = LUID::default();
        let ok = if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_name.as_ptr()), &mut luid)
            .is_ok()
        {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None).is_ok()
        } else {
            false
        };
        let _ = CloseHandle(token);
        ok
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Không lấy được đường dẫn exe: {e}"))?;
    let exe_str = exe.to_string_lossy().to_string();
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe_str);
    unsafe {
        let res = ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOW,
        );
        if (res.0 as isize) <= 32 {
            return Err("Người dùng từ chối quyền Admin hoặc lỗi UAC.".to_string());
        }
    }
    Ok(())
}

pub fn open_folder_and_select(path: &str) {
    let p = Path::new(path);
    let verb = to_wide_null("open");
    let explorer = to_wide_null("explorer.exe");
    let args = if p.exists() {
        format!("/select,\"{}\"", path)
    } else if let Some(parent) = p.parent() {
        format!("\"{}\"", parent.to_string_lossy())
    } else {
        return;
    };
    let args_w = to_wide_null(&args);
    unsafe {
        let _ = ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(explorer.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOW,
        );
    }
}

pub fn terminate_process_by_pid(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Không được phép dừng tiến trình nhân Windows (PID 0/4).".to_string());
    }
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, false, pid).map_err(|_| {
            "Không có quyền dừng tiến trình này (hãy thử chạy PC Check bằng quyền Admin)."
                .to_string()
        })?;
        let res = TerminateProcess(h, 1);
        let _ = CloseHandle(h);
        res.map_err(|_| {
            "TerminateProcess thất bại (tiến trình có thể được bảo vệ bởi Anti-Cheat / PPL)."
                .to_string()
        })
    }
}

pub fn get_virtual_screen_rect() -> [i32; 4] {
    unsafe {
        let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        [x, y, x + w, y + h]
    }
}

/// Detect whether the foreground window is currently running fullscreen (likely a game!)
pub fn is_foreground_fullscreen() -> bool {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return false;
        }
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect).is_err() {
            return false;
        }
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(hmon, &mut mi).as_bool() {
            return false;
        }
        let mon = mi.rcMonitor;
        rect.left <= mon.left
            && rect.top <= mon.top
            && rect.right >= mon.right
            && rect.bottom >= mon.bottom
    }
}

pub fn query_process_basics(pid: u32) -> (Option<String>, f64, u64, String) {
    if pid == 0 || pid == 4 {
        return (None, 0.0, 0, String::new());
    }
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return (None, 0.0, 0, String::new());
        };

        // Full exe path
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let path = if QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        };

        // Working set memory (MB)
        let mut pmc = PROCESS_MEMORY_COUNTERS::default();
        let mem_mb = if GetProcessMemoryInfo(
            h,
            &mut pmc,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
        .is_ok()
        {
            pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)
        } else {
            0.0
        };

        // Creation time
        let mut creation = FILETIME::default();
        let mut exit_t = FILETIME::default();
        let mut kernel_t = FILETIME::default();
        let mut user_t = FILETIME::default();
        let (ts, formatted) = if GetProcessTimes(
            h,
            &mut creation,
            &mut exit_t,
            &mut kernel_t,
            &mut user_t,
        )
        .is_ok()
        {
            filetime_to_unix_and_str(creation)
        } else {
            (0, String::new())
        };

        let _ = CloseHandle(h);
        (path, mem_mb, ts, formatted)
    }
}

/// Reads the full command line of any running process directly from the Windows kernel via
/// `NtQueryInformationProcess(ProcessCommandLineInformation = 60)` using ONLY `PROCESS_QUERY_LIMITED_INFORMATION`
/// (ZERO `ReadProcessMemory` / ZERO `PROCESS_VM_READ` / ZERO AV false positives!).
pub fn query_process_command_line(pid: u32) -> String {
    if pid <= 4 {
        return String::new();
    }
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC0000023u32 as i32;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    type NtQueryInfoProcFn = unsafe extern "system" fn(
        handle: HANDLE,
        info_class: u32,
        info: *mut std::ffi::c_void,
        info_len: u32,
        ret_len: *mut u32,
    ) -> i32;

    static NT_QIP: OnceLock<Option<NtQueryInfoProcFn>> = OnceLock::new();
    let Some(nt_qip) = *NT_QIP.get_or_init(|| unsafe {
        let dll = to_wide_null("ntdll.dll");
        let hmod = GetModuleHandleW(PCWSTR(dll.as_ptr())).ok()?;
        let p = GetProcAddress(hmod, windows::core::PCSTR(b"NtQueryInformationProcess\0".as_ptr()))?;
        Some(std::mem::transmute(p))
    }) else {
        return String::new();
    };

    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buf = vec![0u8; 2048];
        let mut ret_len = 0u32;
        let mut status = nt_qip(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            buf.len() as u32,
            &mut ret_len,
        );
        if (status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL)
            && ret_len > 0
            && ret_len <= 65536
        {
            buf.resize(ret_len as usize + 16, 0);
            status = nt_qip(
                h,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len() as u32,
                &mut ret_len,
            );
        }
        let _ = CloseHandle(h);
        if status != 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
            return String::new();
        }
        let us = &*(buf.as_ptr() as *const UnicodeString);
        if us.buffer.is_null() || us.length == 0 {
            return String::new();
        }
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + buf.len();
        let ptr_addr = us.buffer as usize;
        let byte_len = us.length as usize;
        if ptr_addr < buf_start || ptr_addr + byte_len > buf_end {
            return String::new();
        }
        let wslice = std::slice::from_raw_parts(us.buffer, (byte_len / 2).min(2048));
        String::from_utf16_lossy(wslice).trim().to_string()
    }
}

pub fn filetime_to_unix_and_str(ft: FILETIME) -> (u64, String) {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF_100NS {
        return (0, String::new());
    }
    let unix_secs = (ticks - EPOCH_DIFF_100NS) / 10_000_000;
    let formatted = chrono::DateTime::from_timestamp(unix_secs as i64, 0)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%H:%M:%S %d/%m/%Y")
                .to_string()
        })
        .unwrap_or_default();
    (unix_secs, formatted)
}

pub fn is_file_hidden_attr(path: &str) -> bool {
    let w = to_wide_null(path);
    unsafe {
        let attrs = GetFileAttributesW(PCWSTR(w.as_ptr()));
        attrs != u32::MAX && (attrs & FILE_ATTRIBUTE_HIDDEN.0) != 0
    }
}

/// Cached Authenticode signature verification using WTD_CACHE_ONLY_URL_RETRIEVAL
/// (never stalls waiting on network CRL servers — smooth during gaming!).
pub fn verify_signature_cached(path: &str) -> SignatureStatus {
    let p = Path::new(path);
    let meta = match std::fs::metadata(p) {
        Ok(m) if m.is_file() => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return SignatureStatus::FileMissing;
        }
        _ => return SignatureStatus::AccessDenied,
    };

    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let key = SigCacheKey {
        path_lower: path.to_lowercase(),
        file_size,
        mtime_secs,
    };

    if let Ok(cache) = sig_cache().lock() {
        if let Some(status) = cache.get(&key) {
            return status.clone();
        }
    }

    let status = verify_signature_raw(path);

    if let Ok(mut cache) = sig_cache().lock() {
        if cache.len() > 8192 {
            cache.clear();
        }
        cache.insert(key, status.clone());
    }

    status
}

pub fn get_cached_signature_only(path: &str) -> Option<SignatureStatus> {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).ok()?;
    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = SigCacheKey {
        path_lower: path.to_lowercase(),
        file_size,
        mtime_secs,
    };
    sig_cache().lock().ok()?.get(&key).cloned()
}

pub fn get_cached_signer_only(path: &str) -> Option<String> {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).ok()?;
    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = SigCacheKey {
        path_lower: path.to_lowercase(),
        file_size,
        mtime_secs,
    };
    signer_cache().lock().ok()?.get(&key).cloned()
}

/// Extracts Authenticode Signer / Publisher name (e.g. "Google LLC", "Microsoft Corporation")
pub fn extract_signer_name_cached(path: &str) -> String {
    let p = Path::new(path);
    let Ok(meta) = std::fs::metadata(p) else {
        return String::new();
    };
    let key = SigCacheKey {
        path_lower: path.to_lowercase(),
        file_size: meta.len(),
        mtime_secs: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    if let Ok(cache) = signer_cache().lock() {
        if let Some(s) = cache.get(&key) {
            return s.clone();
        }
    }

    let signer = extract_signer_name_raw(path);
    if let Ok(mut cache) = signer_cache().lock() {
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(key, signer.clone());
    }
    signer
}

fn extract_signer_name_raw(path: &str) -> String {
    let wide = to_wide_null(path);
    unsafe {
        let mut hstore = HCERTSTORE::default();
        let mut hmsg: *mut std::ffi::c_void = std::ptr::null_mut();
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const std::ffi::c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut hstore),
            Some(&mut hmsg),
            None,
        )
        .is_ok();

        if !ok || hstore.is_invalid() {
            if !hmsg.is_null() {
                let _ = CryptMsgClose(Some(hmsg));
            }
            return String::new();
        }

        // Walk certs in PKCS7 store; prefer leaf publisher (skip Timestamp/CA/Root certs)
        let mut best = String::new();
        let mut ctx = CertEnumCertificatesInStore(hstore, None);
        while !ctx.is_null() {
            let mut buf = [0u16; 256];
            let len = CertGetNameStringW(
                ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut buf),
            );
            if len > 1 {
                let name = String::from_utf16_lossy(&buf[..(len - 1) as usize])
                    .trim()
                    .to_string();
                let nl = name.to_lowercase();
                let is_ca_or_ts = nl.contains("timestamp")
                    || nl.contains("time stamping")
                    || nl.contains("root")
                    || nl.contains("authority")
                    || nl.contains("ca ")
                    || nl.ends_with(" ca")
                    || nl.contains("digicert")
                    || nl.contains("sectigo")
                    || nl.contains("globalsign")
                    || nl.contains("verisign")
                    || nl.contains("symantec")
                    || nl.contains("entrust");
                if !name.is_empty() && !is_ca_or_ts {
                    best = name;
                    let _ = CertFreeCertificateContext(Some(ctx));
                    break;
                } else if best.is_empty() && !name.is_empty() {
                    best = name;
                }
            }
            ctx = CertEnumCertificatesInStore(hstore, Some(ctx));
        }

        let _ = CertCloseStore(hstore, 0);
        if !hmsg.is_null() {
            let _ = CryptMsgClose(Some(hmsg));
        }
        best
    }
}

fn verify_signature_raw(path: &str) -> SignatureStatus {
    let wide = to_wide_null(path);
    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(WTD_CACHE_ONLY_URL_RETRIEVAL.0),
            ..Default::default()
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut _,
        );

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut _,
        );

        match status as u32 {
            0 => SignatureStatus::SignedValid,
            // TRUST_E_NOSIGNATURE (0x800B0100) / SUBJECT_FORM_UNKNOWN / PROVIDER_UNKNOWN
            0x800B0100 | 0x800B0003 | 0x800B0001 => SignatureStatus::Unsigned,
            // Expired / untrusted self-signed root / offline intermediate chain miss (common on
            // indie tools like EVKey/UniKey or offline PCs — NOT proof of file tampering!)
            0x800B0101 | 0x800B0109 | 0x800B010A => SignatureStatus::Unsigned,
            // Actual cryptographic tampering (BAD_DIGEST / TRUST_E_BAD_DIGEST),
            // revoked leaked cert (CERT_E_REVOKED), or explicit Microsoft distrust!
            0x80096010 | 0x80096004 | 0x800B010C | 0x800B0111 => {
                SignatureStatus::InvalidSignature
            }
            _ => SignatureStatus::Unsigned,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawWindow {
    pub hwnd: usize,
    pub pid: u32,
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
}

pub fn enumerate_all_windows() -> Vec<RawWindow> {
    let mut results: Vec<RawWindow> = Vec::with_capacity(256);

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let list = &mut *(lparam.0 as *mut Vec<RawWindow>);

        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == 0 {
            return BOOL(1);
        }

        let title_len = GetWindowTextLengthW(hwnd);
        let title = if title_len > 0 {
            let mut buf = vec![0u16; (title_len + 1) as usize];
            let n = GetWindowTextW(hwnd, &mut buf);
            String::from_utf16_lossy(&buf[..n as usize])
        } else {
            String::new()
        };

        let mut cls_buf = [0u16; 256];
        let cls_len = GetClassNameW(hwnd, &mut cls_buf);
        let class_name = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);

        let is_visible = IsWindowVisible(hwnd).as_bool();
        let is_minimized = IsIconic(hwnd).as_bool();

        let mut cloaked_reason = 0u32;
        let _ = DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            &mut cloaked_reason as *mut _ as *mut _,
            std::mem::size_of::<u32>() as u32,
        );
        let is_cloaked = cloaked_reason != 0;

        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        let is_topmost = (ex_style & WS_EX_TOPMOST.0) != 0;
        let is_layered = (ex_style & WS_EX_LAYERED.0) != 0;
        let is_transparent_clickthrough = (ex_style & WS_EX_TRANSPARENT.0) != 0;
        let is_tool_window = (ex_style & WS_EX_TOOLWINDOW.0) != 0;

        let mut alpha = 255u8;
        if is_layered {
            let mut cr_key = windows::Win32::Foundation::COLORREF(0);
            let mut a = 255u8;
            let mut flags = LAYERED_WINDOW_ATTRIBUTES_FLAGS(0);
            if GetLayeredWindowAttributes(hwnd, Some(&mut cr_key), Some(&mut a), Some(&mut flags))
                .is_ok()
                && (flags.0 & LWA_ALPHA.0) != 0
            {
                alpha = a;
            }
        }

        let mut affinity = 0u32;
        let _ = GetWindowDisplayAffinity(hwnd, &mut affinity);

        let mut r = RECT::default();
        let _ = GetWindowRect(hwnd, &mut r);

        list.push(RawWindow {
            hwnd: hwnd.0 as usize,
            pid,
            title,
            class_name,
            is_visible,
            is_minimized,
            is_cloaked,
            cloaked_reason,
            is_topmost,
            is_layered,
            is_transparent_clickthrough,
            is_tool_window,
            alpha,
            display_affinity: affinity,
            rect: [r.left, r.top, r.right, r.bottom],
        });

        BOOL(1)
    }

    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut results as *mut _ as isize));
    }
    results
}

#[derive(Debug, Clone)]
pub struct SavedWindowState {
    pub hwnd: usize,
    pub was_visible: bool,
    pub was_minimized: bool,
    pub prev_rect: [i32; 4],
    pub was_zero_alpha: bool,
    pub prev_alpha: u8,
}

pub fn unhide_window(hwnd_val: usize, state_hint: &SavedWindowState) -> bool {
    unsafe {
        let hwnd = HWND(hwnd_val as *mut _);
        if !IsWindow(hwnd).as_bool() {
            return false;
        }
        if state_hint.was_zero_alpha {
            let _ = SetLayeredWindowAttributes(hwnd, windows::Win32::Foundation::COLORREF(0), 255, LWA_ALPHA);
        }
        if state_hint.was_minimized {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }

        let vs = get_virtual_screen_rect();
        let r = state_hint.prev_rect;
        let w = (r[2] - r[0]).clamp(320, 1280);
        let h = (r[3] - r[1]).clamp(200, 820);
        let is_off = r[2] <= vs[0] || r[0] >= vs[2] || r[3] <= vs[1] || r[1] >= vs[3];
        if is_off {
            let _ = SetWindowPos(
                hwnd,
                HWND::default(),
                vs[0] + 120,
                vs[1] + 120,
                w,
                h,
                SET_WINDOW_POS_FLAGS(SWP_NOZORDER.0 | SWP_NOACTIVATE.0),
            );
        }
        let _ = BringWindowToTop(hwnd);
        true
    }
}

pub fn restore_window_state(state: &SavedWindowState) -> bool {
    unsafe {
        let hwnd = HWND(state.hwnd as *mut _);
        if !IsWindow(hwnd).as_bool() {
            return false;
        }
        if state.was_zero_alpha {
            let _ = SetLayeredWindowAttributes(
                hwnd,
                windows::Win32::Foundation::COLORREF(0),
                state.prev_alpha,
                LWA_ALPHA,
            );
        }
        let w = (state.prev_rect[2] - state.prev_rect[0]).max(1);
        let h = (state.prev_rect[3] - state.prev_rect[1]).max(1);
        let _ = SetWindowPos(
            hwnd,
            HWND::default(),
            state.prev_rect[0],
            state.prev_rect[1],
            w,
            h,
            SET_WINDOW_POS_FLAGS(SWP_NOZORDER.0 | SWP_NOACTIVATE.0),
        );
        if !state.was_visible {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        true
    }
}

pub fn open_url(url: &str) {
    let verb = to_wide_null("open");
    let target = to_wide_null(url);
    unsafe {
        let _ = ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOW,
        );
    }
}

pub fn clipboard_set_text(text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;
    let wide = to_wide_null(text);
    let byte_len = wide.len() * 2;
    unsafe {
        if OpenClipboard(HWND::default()).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
            let _ = CloseClipboard();
            return false;
        };
        let ptr = GlobalLock(hmem) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            let ok = SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0)).is_ok();
            let _ = CloseClipboard();
            return ok;
        }
        let _ = CloseClipboard();
        false
    }
}

pub fn clipboard_get_text() -> Option<String> {
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(HWND::default()).is_err() {
            return None;
        }
        let h = match GetClipboardData(CF_UNICODETEXT) {
            Ok(h) if !h.0.is_null() => h,
            _ => {
                let _ = CloseClipboard();
                return None;
            }
        };
        let ptr = GlobalLock(windows::Win32::Foundation::HGLOBAL(h.0)) as *const u16;
        let result = if !ptr.is_null() {
            let mut len = 0usize;
            while len < 8192 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let s = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(windows::Win32::Foundation::HGLOBAL(h.0));
            Some(s)
        } else {
            None
        };
        let _ = CloseClipboard();
        result
    }
}

pub fn get_computer_and_user() -> (String, String) {
    let pc = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Unknown-PC".to_string());
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "Unknown-User".to_string());
    (pc, user)
}

#[allow(dead_code)]
pub fn force_bring_top(hwnd_val: usize) {
    unsafe {
        let hwnd = HWND(hwnd_val as *mut _);
        if IsWindow(hwnd).as_bool() {
            let _ = SetWindowPos(
                hwnd,
                HWND::default(),
                0,
                0,
                0,
                0,
                SET_WINDOW_POS_FLAGS(SWP_NOMOVE.0 | SWP_NOSIZE.0 | SWP_NOZORDER.0),
            );
        }
    }
}

/// Prevents accidentally launching two PC Check Pro instances at once (which would scan & flag the sibling copy).
/// Brings the existing PC Check Pro window to the front and returns `None` if already running.
pub fn acquire_single_instance_guard() -> Option<usize> {
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };

    unsafe {
        let name = to_wide_null("Local\\PC_Check_Pro_SingleInstance_Guard");
        let Ok(h) = CreateMutexW(None, false, PCWSTR(name.as_ptr())) else {
            return Some(0);
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            let title = to_wide_null("PC Check Pro v2.6 — Tournament Edition");
            if let Ok(hwnd) = FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) {
                if !hwnd.0.is_null() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            return None;
        }
        Some(h.0 as usize)
    }
}
