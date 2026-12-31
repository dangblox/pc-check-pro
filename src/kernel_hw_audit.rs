use crate::models::{
    HardwareAuditReport, HardwareCheatFinding, ProcessInfo, RecentClosedApp, RecentDriverInstall,
    Severity, SystemIntegrityInfo,
};
use crate::pe_analyzer::fnv1a_lower;
use crate::scanner::match_suspicious_keyword;
use crate::win_api::{open_url, to_wide_null};
use chrono::{DateTime, Local, TimeZone, Utc};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
    SetupDiGetDeviceRegistryPropertyW, DIGCF_ALLCLASSES, DIGCF_PRESENT, SPDRP_DEVICEDESC,
    SPDRP_FRIENDLYNAME, SPDRP_HARDWAREID, SP_DEVINFO_DATA,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{
    FirmwareTypeUefi, GetFirmwareType, FIRMWARE_TYPE,
};

const SYSTEM_CODE_INTEGRITY_INFORMATION: u32 = 103;
const SYSTEM_SECURE_BOOT_INFORMATION: u32 = 145;
const SYSTEM_ISOLATED_USER_MODE_INFORMATION: u32 = 165;

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[repr(C)]
struct SystemCodeIntegrityInfo {
    length: u32,
    code_integrity_options: u32,
}

#[repr(C)]
struct SystemSecureBootInfo {
    secure_boot_enabled: u8,
    secure_boot_capable: u8,
}

#[repr(C)]
struct SystemIsolatedUserModeInfo {
    flags: u16,
    spare0: [u8; 6],
    spare1: u64,
}

fn get_nt_query() -> Option<NtQuerySystemInformationFn> {
    unsafe {
        let dll = to_wide_null("ntdll.dll");
        let hmod = GetModuleHandleW(PCWSTR(dll.as_ptr())).ok()?;
        let proc = GetProcAddress(hmod, PCSTR(b"NtQuerySystemInformation\0".as_ptr()))?;
        Some(std::mem::transmute(proc))
    }
}

fn read_reg_dword_hklm(subkey: &str, value_name: &str) -> Option<u32> {
    let sub_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();
    unsafe {
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let mut data: u32 = 0;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let mut reg_type = REG_VALUE_TYPE(0);
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if ok && reg_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

// ======================================================================================
// PILLAR 1A: KERNEL SHIELD (Secure Boot, HVCI, VBS, DMA Protection, Driver Blocklist)
// ======================================================================================

pub fn inspect_kernel_shield() -> SystemIntegrityInfo {
    let mut info = SystemIntegrityInfo::default();

    // 1. UEFI vs Legacy BIOS
    let mut fw = FIRMWARE_TYPE::default();
    if unsafe { GetFirmwareType(&mut fw).is_ok() } {
        info.is_uefi = fw == FirmwareTypeUefi;
    }

    if let Some(nt_query) = get_nt_query() {
        // 2. Code Integrity + HVCI (Memory Integrity) + VBS
        let mut ci = SystemCodeIntegrityInfo {
            length: std::mem::size_of::<SystemCodeIntegrityInfo>() as u32,
            code_integrity_options: 0,
        };
        let mut ret_len = 0u32;
        let st = unsafe {
            nt_query(
                SYSTEM_CODE_INTEGRITY_INFORMATION,
                &mut ci as *mut _ as *mut c_void,
                std::mem::size_of::<SystemCodeIntegrityInfo>() as u32,
                &mut ret_len,
            )
        };
        if st == 0 {
            info.code_integrity_options = ci.code_integrity_options;
            if (ci.code_integrity_options & 0x0002) != 0 {
                info.test_signing_enabled = true;
                info.notes.push(
                    "CẢNH BÁO: Windows đang bật TEST-SIGNING MODE (cho phép nạp driver hack chưa ký số)!"
                        .to_string(),
                );
            }
            if (ci.code_integrity_options & 0x0080) != 0 {
                info.debug_mode_enabled = true;
                info.notes.push(
                    "CẢNH BÁO: Windows đang bật KERNEL DEBUG MODE (dấu hiệu vượt bảo vệ nhân)!"
                        .to_string(),
                );
            }
            if (ci.code_integrity_options & 0x0400) != 0 {
                info.hvci_enabled = true;
            }
            if (ci.code_integrity_options & 0x2000) != 0 {
                info.vbs_enabled = true;
            }
        }

        // 3. Secure Boot state directly from kernel (NtQuerySystemInformation class 145)
        let mut sb = SystemSecureBootInfo {
            secure_boot_enabled: 0,
            secure_boot_capable: 0,
        };
        let mut sb_len = 0u32;
        let sb_st = unsafe {
            nt_query(
                SYSTEM_SECURE_BOOT_INFORMATION,
                &mut sb as *mut _ as *mut c_void,
                std::mem::size_of::<SystemSecureBootInfo>() as u32,
                &mut sb_len,
            )
        };
        if sb_st == 0 {
            info.secure_boot_enabled = Some(sb.secure_boot_enabled != 0);
        } else if let Some(val) =
            read_reg_dword_hklm("SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", "UEFISecureBootEnabled")
        {
            info.secure_boot_enabled = Some(val != 0);
        }

        // 4. Isolated User Mode / VBS / HVCI / Kernel DMA Protection (class 165)
        let mut ium = SystemIsolatedUserModeInfo {
            flags: 0,
            spare0: [0; 6],
            spare1: 0,
        };
        let mut ium_len = 0u32;
        let ium_st = unsafe {
            nt_query(
                SYSTEM_ISOLATED_USER_MODE_INFORMATION,
                &mut ium as *mut _ as *mut c_void,
                std::mem::size_of::<SystemIsolatedUserModeInfo>() as u32,
                &mut ium_len,
            )
        };
        if ium_st == 0 {
            if (ium.flags & 0x0001) != 0 {
                info.vbs_enabled = true;
            }
            if (ium.flags & 0x0002) != 0 {
                info.hvci_enabled = true;
            }
            if (ium.flags & 0x0200) != 0 {
                info.kernel_dma_protection = true;
            }
        }
    }

    // 5. Microsoft Vulnerable Driver Blocklist status
    if let Some(v) = read_reg_dword_hklm(
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        "VulnerableDriverBlocklistEnable",
    ) {
        info.vulnerable_driver_blocklist = Some(v != 0);
    } else if info.hvci_enabled {
        info.vulnerable_driver_blocklist = Some(true);
    }

    if info.secure_boot_enabled == Some(false) {
        info.notes.push(
            "Lưu ý bảo vệ nhân: Secure Boot đang TẮT (nhiều Kernel Cheat yêu cầu tắt Secure Boot)."
                .to_string(),
        );
    }
    if !info.hvci_enabled {
        info.notes.push(
            "Lưu ý bảo vệ nhân: HVCI (Memory Integrity) đang TẮT (KDMapper/BYOVD thường yêu cầu tắt mục này)."
                .to_string(),
        );
    }
    if info.vulnerable_driver_blocklist == Some(false) {
        info.notes.push(
            "CẢNH BÁO: Microsoft Vulnerable Driver Blocklist đang bị TẮT (dễ nạp driver BYOVD có lỗ hổng)!"
                .to_string(),
        );
    }

    info
}

pub fn open_core_isolation_settings() {
    open_url("windowsdefender://coreisolation");
}

pub fn reboot_to_uefi_bios() -> Result<(), String> {
    let mut fw = FIRMWARE_TYPE::default();
    let is_uefi = unsafe { GetFirmwareType(&mut fw).is_ok() } && fw == FirmwareTypeUefi;
    if !is_uefi {
        return Err("Máy này đang chạy BIOS Legacy (MBR), không hỗ trợ khởi động thẳng vào UEFI.".to_string());
    }
    Command::new("shutdown.exe")
        .args(["/r", "/fw", "/t", "5"])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Không gọi được lệnh khởi động lại vào BIOS UEFI: {}", e))
}

// ======================================================================================
// PILLAR 1B: WINDOWS EVENT LOG 7045 (NEW KERNEL DRIVERS / SERVICES LOADED IN LAST 24H)
// ======================================================================================

fn extract_xml_tag_data(xml: &str, attr_name: &str) -> String {
    let needle = format!("Name='{}'>", attr_name);
    if let Some(pos) = xml.find(&needle) {
        let rest = &xml[pos + needle.len()..];
        if let Some(end) = rest.find("</Data>") {
            return rest[..end].trim().to_string();
        }
    }
    let needle2 = format!("Name=\"{}\">", attr_name);
    if let Some(pos) = xml.find(&needle2) {
        let rest = &xml[pos + needle2.len()..];
        if let Some(end) = rest.find("</Data>") {
            return rest[..end].trim().to_string();
        }
    }
    String::new()
}

fn extract_xml_time_created(xml: &str) -> String {
    for pat in ["SystemTime='", "SystemTime=\""] {
        if let Some(pos) = xml.find(pat) {
            let rest = &xml[pos + pat.len()..];
            let quote = pat.chars().last().unwrap_or('\'');
            if let Some(end) = rest.find(quote) {
                let iso = &rest[..end];
                if let Ok(dt) = DateTime::parse_from_rfc3339(iso) {
                    return dt.with_timezone(&Local).format("%H:%M:%S %d/%m").to_string();
                }
                return iso.chars().take(19).collect();
            }
        }
    }
    String::new()
}

fn is_byovd_or_mapper_name(name_lower: &str) -> bool {
    const HASHES: &[u64] = &[
        fnv1a_lower(b"iqvw64e"),
        fnv1a_lower(b"iqvw64e.sys"),
        fnv1a_lower(b"rtcore64"),
        fnv1a_lower(b"rtcore64.sys"),
        fnv1a_lower(b"dbk64"),
        fnv1a_lower(b"dbk64.sys"),
        fnv1a_lower(b"dbutil_2_3"),
        fnv1a_lower(b"gdrv"),
        fnv1a_lower(b"winring0"),
        fnv1a_lower(b"capcom"),
        fnv1a_lower(b"kdmapper"),
        fnv1a_lower(b"interception"),
        fnv1a_lower(b"keyboard"),
        fnv1a_lower(b"mouse"),
        fnv1a_lower(b"processhacker"),
        fnv1a_lower(b"kprocesshacker"),
    ];
    HASHES.contains(&fnv1a_lower(name_lower.as_bytes()))
}

pub fn scan_recent_driver_installs_7045() -> Vec<RecentDriverInstall> {
    let channel = to_wide_null("System");
    // Last 24 hours (86,400,000 ms), newest first
    let query = to_wide_null("*[System[(EventID=7045) and TimeCreated[timediff(@SystemTime) <= 86400000]]]");

    let h_query = unsafe {
        match EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(query.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        ) {
            Ok(h) => h,
            Err(_) => return Vec::new(),
        }
    };

    let mut out = Vec::new();
    let mut handles = [0isize; 16];
    let mut returned = 0u32;

    while out.len() < 30 {
        let ok = unsafe { EvtNext(h_query, &mut handles, 1500, 0, &mut returned).is_ok() };
        if !ok || returned == 0 {
            break;
        }
        for &raw_h in &handles[..returned as usize] {
            let evt = EVT_HANDLE(raw_h);
            let mut buf_used = 0u32;
            let mut prop_count = 0u32;
            unsafe {
                let _ = EvtRender(
                    None,
                    evt,
                    EvtRenderEventXml.0,
                    0,
                    None,
                    &mut buf_used,
                    &mut prop_count,
                );
            }
            if buf_used > 0 && buf_used < 65536 {
                let mut wbuf = vec![0u16; (buf_used as usize / 2) + 2];
                let rendered = unsafe {
                    EvtRender(
                        None,
                        evt,
                        EvtRenderEventXml.0,
                        (wbuf.len() * 2) as u32,
                        Some(wbuf.as_mut_ptr() as *mut c_void),
                        &mut buf_used,
                        &mut prop_count,
                    )
                    .is_ok()
                };
                if rendered {
                    let end_nul = wbuf.iter().position(|&c| c == 0).unwrap_or(wbuf.len());
                    let xml = String::from_utf16_lossy(&wbuf[..end_nul]);
                    let svc_name = extract_xml_tag_data(&xml, "ServiceName");
                    let img_path = extract_xml_tag_data(&xml, "ImagePath");
                    let svc_type = extract_xml_tag_data(&xml, "ServiceType");
                    let time_str = extract_xml_time_created(&xml);

                    if !svc_name.is_empty() {
                        let svc_low = svc_name.to_lowercase();
                        let path_low = img_path.to_lowercase();
                        let type_low = svc_type.to_lowercase();
                        let is_kernel_drv =
                            type_low.contains("kernel") || path_low.ends_with(".sys");

                        let mut susp = false;
                        let mut sev = Severity::Info;
                        let mut reasons = Vec::new();

                        if is_byovd_or_mapper_name(&svc_low)
                            || match_suspicious_keyword(&svc_low).is_some()
                            || match_suspicious_keyword(&path_low).is_some()
                        {
                            susp = true;
                            sev = Severity::Critical;
                            reasons.push("Tên/đường dẫn trùng Driver BYOVD / KDMapper / Cheat!");
                        }

                        if is_kernel_drv
                            && (path_low.contains("\\temp\\")
                                || path_low.contains("\\downloads\\")
                                || path_low.contains("\\appdata\\")
                                || path_low.contains("\\desktop\\")
                                || path_low.contains("\\users\\"))
                        {
                            susp = true;
                            sev = Severity::Critical;
                            reasons.push("Driver nhân (.sys) được nạp từ thư mục người dùng/Temp!");
                        }

                        // Check if kernel driver .sys file was already deleted after loading (classic KDMapper trace!)
                        let clean_path = img_path
                            .trim_start_matches("\\??\\")
                            .trim_matches('"')
                            .to_string();
                        if is_kernel_drv
                            && clean_path.contains(":\\")
                            && !Path::new(&clean_path).exists()
                        {
                            susp = true;
                            sev = sev.max(Severity::High);
                            reasons.push("File .sys đã bị xóa sau khi cài (dấu hiệu Mapper tự xóa)!");
                        }

                        // Keep all kernel driver installs + any suspicious service install
                        if is_kernel_drv || susp {
                            out.push(RecentDriverInstall {
                                time_created: time_str,
                                service_name: svc_name,
                                image_path: img_path,
                                service_type: svc_type,
                                suspicious: susp,
                                reason: if reasons.is_empty() {
                                    "Driver/Service mới cài trong 24h".to_string()
                                } else {
                                    reasons.join(" | ")
                                },
                                severity: sev,
                            });
                        }
                    }
                }
            }
            unsafe {
                let _ = EvtClose(evt);
            }
        }
    }

    unsafe {
        let _ = EvtClose(h_query);
    }

    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out
}

// ======================================================================================
// PILLAR 1C: RECENTLY EXECUTED & CLOSED APPS (WINDOWS BAM TABLE — 0% DISK SCAN, <2ms!)
// ======================================================================================

fn build_device_to_drive_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_w = to_wide_null(&drive);
        let mut target = [0u16; 260];
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut target)) };
        if len > 0 {
            let end = target.iter().position(|&c| c == 0).unwrap_or(len as usize);
            let dev = String::from_utf16_lossy(&target[..end]);
            if !dev.is_empty() {
                map.push((dev.to_lowercase(), drive));
            }
        }
    }
    map.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    map
}

fn resolve_device_path(raw: &str, dev_map: &[(String, String)]) -> String {
    let low = raw.to_lowercase();
    for (dev, drive) in dev_map {
        if low.starts_with(dev) {
            return format!("{}{}", drive, &raw[dev.len()..]);
        }
    }
    raw.to_string()
}

fn filetime_to_unix_secs(ft: u64) -> Option<i64> {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = ft / 10_000_000;
    if secs > EPOCH_DIFF_SECS {
        Some((secs - EPOCH_DIFF_SECS) as i64)
    } else {
        None
    }
}

/// Reads Windows Kernel BAM (Background Activity Moderator) to catch cheat/macro/injector apps
/// that were executed within the last 2 hours and CLOSED right before opening PC Check Pro!
pub fn scan_recent_closed_apps_bam(running: &[ProcessInfo]) -> Vec<RecentClosedApp> {
    let dev_map = build_device_to_drive_map();
    let running_paths: HashSet<String> = running
        .iter()
        .filter(|p| !p.path.is_empty())
        .map(|p| p.path.to_lowercase())
        .collect();
    let running_names: HashSet<String> = running.iter().map(|p| p.name.to_lowercase()).collect();

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let max_age_secs: i64 = 120 * 60; // Last 2 hours

    let mut found: HashMap<String, RecentClosedApp> = HashMap::new();

    for base_subkey in [
        "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings",
    ] {
        let base_w = to_wide_null(base_subkey);
        let mut h_base = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(base_w.as_ptr()),
                0,
                KEY_READ,
                &mut h_base,
            )
            .is_err()
        } {
            continue;
        }

        let mut sid_idx = 0u32;
        loop {
            let mut sid_buf = [0u16; 128];
            let mut sid_len = sid_buf.len() as u32;
            let enum_ok = unsafe {
                RegEnumKeyExW(
                    h_base,
                    sid_idx,
                    windows::core::PWSTR(sid_buf.as_mut_ptr()),
                    &mut sid_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                )
                .is_ok()
            };
            if !enum_ok {
                break;
            }
            sid_idx += 1;

            let sid_str = String::from_utf16_lossy(&sid_buf[..sid_len as usize]);
            let full_sub = format!("{}\\{}", base_subkey, sid_str);
            let full_w = to_wide_null(&full_sub);
            let mut h_sid = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(full_w.as_ptr()),
                    0,
                    KEY_READ,
                    &mut h_sid,
                )
                .is_err()
            } {
                continue;
            }

            let mut val_idx = 0u32;
            loop {
                let mut name_buf = [0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut data_buf = [0u8; 64];
                let mut data_len = data_buf.len() as u32;
                let mut val_type = REG_VALUE_TYPE(0);

                let v_ok = unsafe {
                    RegEnumValueW(
                        h_sid,
                        val_idx,
                        windows::core::PWSTR(name_buf.as_mut_ptr()),
                        &mut name_len,
                        None,
                        Some(&mut val_type.0),
                        Some(data_buf.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                    .is_ok()
                };
                if !v_ok {
                    break;
                }
                val_idx += 1;

                if val_type != REG_BINARY || data_len < 8 {
                    continue;
                }
                let raw_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if !raw_name.to_lowercase().ends_with(".exe") {
                    continue;
                }
                let ft = u64::from_le_bytes([
                    data_buf[0], data_buf[1], data_buf[2], data_buf[3],
                    data_buf[4], data_buf[5], data_buf[6], data_buf[7],
                ]);
                let Some(exec_unix) = filetime_to_unix_secs(ft) else {
                    continue;
                };
                let age = now_unix.saturating_sub(exec_unix);
                if age < 0 || age > max_age_secs {
                    continue;
                }

                let resolved = resolve_device_path(&raw_name, &dev_map);
                let res_low = resolved.to_lowercase();
                let exe_name = Path::new(&resolved)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&resolved)
                    .to_string();
                let exe_low = exe_name.to_lowercase();

                // Skip apps that are STILL running (they're already audited live!) and core Windows binaries
                if running_paths.contains(&res_low) || running_names.contains(&exe_low) {
                    continue;
                }
                if res_low.starts_with("c:\\windows\\system32\\")
                    || res_low.starts_with("c:\\windows\\syswow64\\")
                    || res_low.starts_with("c:\\windows\\winsxs\\")
                    || res_low.starts_with("c:\\windows\\immersivecontrolpanel\\")
                {
                    continue;
                }

                let exists = Path::new(&resolved).exists();
                let is_benign_updater_or_installer = exe_low.contains("setup")
                    || exe_low.contains("install")
                    || exe_low.contains("update")
                    || exe_low.starts_with("unins")
                    || exe_low.starts_with("crashpad")
                    || exe_low == "werfault.exe"
                    || exe_low == "msiexec.exe"
                    || exe_low == "consent.exe"
                    || exe_low.starts_with("dism")
                    || exe_low.starts_with("pc-check")
                    || exe_low.starts_with("pc_check");

                let mut susp = false;
                let mut sev = Severity::Info;
                let mut reasons = Vec::new();

                if let Some(kw) = match_suspicious_keyword(&exe_low) {
                    susp = true;
                    sev = Severity::Critical;
                    reasons.push(format!("Tên file vừa đóng trùng từ khóa hack/macro '{}'", kw));
                }
                if !exists && !is_benign_updater_or_installer {
                    susp = true;
                    sev = sev.max(Severity::High);
                    reasons.push("File đã bị XÓA khỏi máy sau khi chạy (nghi vấn xóa dấu vết)!".to_string());
                }
                if !is_benign_updater_or_installer
                    && (res_low.contains("\\temp\\")
                        || res_low.contains("\\downloads\\")
                        || res_low.contains("\\recycle.bin\\"))
                {
                    susp = true;
                    sev = sev.max(Severity::Medium);
                    reasons.push("Chạy từ thư mục Temp / Downloads / Thùng rác".to_string());
                }

                let exec_str = Utc
                    .timestamp_opt(exec_unix, 0)
                    .single()
                    .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S").to_string())
                    .unwrap_or_else(|| "-".to_string());

                let item = RecentClosedApp {
                    exe_name,
                    full_path: resolved,
                    executed_at: exec_str,
                    minutes_ago: (age / 60) as u64,
                    exists_on_disk: exists,
                    suspicious: susp,
                    reason: if reasons.is_empty() {
                        "App đã chạy và đóng gần đây".to_string()
                    } else {
                        reasons.join(" | ")
                    },
                    severity: sev,
                };

                found
                    .entry(res_low)
                    .and_modify(|e| {
                        if item.minutes_ago < e.minutes_ago {
                            *e = item.clone();
                        }
                    })
                    .or_insert(item);
            }
            unsafe {
                let _ = RegCloseKey(h_sid);
            }
        }
        unsafe {
            let _ = RegCloseKey(h_base);
        }
    }

    // Pure-Registry PCA Store trace (0% disk scan, <1ms): catches cheat/macro/executor EXEs
    // even if BAM aged out or was cleared! Strictly limited to explicit cheat/macro keywords -> 0 false positives.
    let pca_sub = to_wide_null(
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
    );
    let mut h_pca = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(pca_sub.as_ptr()), 0, KEY_READ, &mut h_pca).is_ok() } {
        let mut val_idx = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut val_type = REG_VALUE_TYPE(0);
            let ok = unsafe {
                RegEnumValueW(
                    h_pca,
                    val_idx,
                    windows::core::PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut val_type.0),
                    None,
                    None,
                )
                .is_ok()
            };
            if !ok {
                break;
            }
            val_idx += 1;
            let full_path = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let path_low = full_path.to_lowercase();
            if !path_low.ends_with(".exe")
                || path_low.starts_with("c:\\windows\\")
                || found.contains_key(&path_low)
                || running_paths.contains(&path_low)
            {
                continue;
            }
            let exe_name = Path::new(&full_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&full_path)
                .to_string();
            let exe_low = exe_name.to_lowercase();
            if running_names.contains(&exe_low)
                || exe_low.starts_with("pc-check")
                || exe_low.starts_with("pc_check")
            {
                continue;
            }
            if let Some(kw) = match_suspicious_keyword(&exe_low) {
                let exists = Path::new(&full_path).exists();
                let mut reason = format!("PCA Registry: Phát hiện dấu vết file trùng từ khóa hack/macro '{}'", kw);
                if !exists {
                    reason.push_str(" (file đã bị xóa khỏi máy!)");
                }
                found.insert(
                    path_low,
                    RecentClosedApp {
                        exe_name,
                        full_path,
                        executed_at: "PCA Registry".to_string(),
                        minutes_ago: 0,
                        exists_on_disk: exists,
                        suspicious: true,
                        reason,
                        severity: Severity::Critical,
                    },
                );
            }
        }
        unsafe {
            let _ = RegCloseKey(h_pca);
        }
    }

    let mut list: Vec<RecentClosedApp> = found.into_values().collect();
    list.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.minutes_ago.cmp(&b.minutes_ago))
    });
    list.truncate(40);
    list
}

// ======================================================================================
// PILLAR 2: MODERN HARDWARE CHEAT AUDIT (PCIe DMA FPGA + USB Serial COM / KMBox / Arduino)
// ======================================================================================

fn get_dev_prop_string(
    dev_info: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    prop: windows::Win32::Devices::DeviceAndDriverInstallation::SETUP_DI_REGISTRY_PROPERTY,
) -> String {
    let mut buf = [0u8; 1024];
    let mut req = 0u32;
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            dev_info,
            dev_data,
            prop,
            None,
            Some(&mut buf),
            Some(&mut req),
        )
        .is_ok()
    };
    if !ok || req < 2 {
        return String::new();
    }
    let wlen = (req as usize / 2).min(buf.len() / 2);
    let mut u16s = Vec::with_capacity(wlen);
    for chunk in buf[..wlen * 2].chunks_exact(2) {
        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
        if ch == 0 {
            if !u16s.is_empty() && *u16s.last().unwrap_or(&0) != b' ' as u16 {
                u16s.push(b' ' as u16);
            }
        } else {
            u16s.push(ch);
        }
    }
    String::from_utf16_lossy(&u16s).trim().to_string()
}

fn extract_com_port(friendly: &str) -> String {
    if let Some(pos) = friendly.find("(COM") {
        let rest = &friendly[pos + 1..];
        if let Some(end) = rest.find(')') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

pub fn run_hardware_cheat_audit() -> HardwareAuditReport {
    let started = Instant::now();
    let mut report = HardwareAuditReport {
        scanned_at: Local::now().format("%H:%M:%S").to_string(),
        ..Default::default()
    };

    let dev_info = unsafe {
        match SetupDiGetClassDevsW(None, PCWSTR::null(), HWND::default(), DIGCF_PRESENT | DIGCF_ALLCLASSES) {
            Ok(h) => h,
            Err(_) => return report,
        }
    };

    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut idx = 0u32;

    loop {
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        let ok = unsafe { SetupDiEnumDeviceInfo(dev_info, idx, &mut dev_data).is_ok() };
        if !ok {
            break;
        }
        idx += 1;

        let hwid = get_dev_prop_string(dev_info, &dev_data, SPDRP_HARDWAREID);
        if hwid.is_empty() {
            continue;
        }
        let desc = get_dev_prop_string(dev_info, &dev_data, SPDRP_DEVICEDESC);
        let friendly = get_dev_prop_string(dev_info, &dev_data, SPDRP_FRIENDLYNAME);
        let display_name = if !friendly.is_empty() {
            friendly.clone()
        } else {
            desc.clone()
        };

        let hwid_up = hwid.to_uppercase();
        let combined_low = format!("{} {} {}", desc, friendly, hwid).to_lowercase();
        let com_port = extract_com_port(&friendly);

        if hwid_up.contains("PCI\\VEN_") {
            report.total_pci_checked += 1;
        }
        if !com_port.is_empty() {
            report.total_serial_ports += 1;
        }

        // 1. PCIe DMA / FPGA Cheat Card Detection
        let is_xilinx_pci = hwid_up.contains("PCI\\VEN_10EE");
        let is_dma_kw = combined_low.contains("pcileech")
            || combined_low.contains("ft601")
            || combined_low.contains("captaindma")
            || combined_low.contains("leetdma")
            || combined_low.contains("raptordma")
            || combined_low.contains("screamer")
            || combined_low.contains("xilinx")
            || (combined_low.contains("fpga") && hwid_up.contains("PCI\\"));

        if is_xilinx_pci || is_dma_kw {
            let key = format!("dma|{}", hwid_up.chars().take(48).collect::<String>());
            if seen_ids.insert(key) {
                report.dma_risk_count += 1;
                report.findings.push(HardwareCheatFinding {
                    kind: "PCIe DMA / FPGA Card".to_string(),
                    device_name: display_name,
                    hardware_id: hwid.chars().take(90).collect(),
                    port_name: com_port,
                    detail: "CẢNH BÁO ĐỎ: Phát hiện thiết bị FPGA / PCIe DMA (Xilinx / FT601 / PCILeech) — phần cứng đọc RAM trực tiếp né Anti-Cheat!".to_string(),
                    severity: Severity::Critical,
                });
                continue;
            }
        }

        // 2. KMBox / Makcu / Ferrum Hardware Aimbot Controller
        if combined_low.contains("kmbox")
            || combined_low.contains("makcu")
            || combined_low.contains("ferrum")
        {
            let key = format!("km|{}", hwid_up.chars().take(48).collect::<String>());
            if seen_ids.insert(key) {
                report.serial_board_count += 1;
                report.findings.push(HardwareCheatFinding {
                    kind: "KMBox / Makcu Hardware Aimbot".to_string(),
                    device_name: display_name,
                    hardware_id: hwid.chars().take(90).collect(),
                    port_name: com_port,
                    detail: "CẢNH BÁO ĐỎ: Phát hiện mạch điều khiển chuột phần cứng chuyên dùng cho Colorbot / DMA Aimbot!".to_string(),
                    severity: Severity::Critical,
                });
                continue;
            }
        }

        // 3. USB Serial / Microcontroller COM Boards (Arduino, Teensy, Pico, ESP32 = High; generic CH340/CP210x/FTDI = Medium)
        let board_match: Option<(&str, &str, Severity)> = if hwid_up.contains("VID_2341") || hwid_up.contains("VID_2A03") {
            Some(("Arduino USB Board", "Mạch Arduino đang cắm (thường dùng làm USB Host Shield / Colorbot Aimbot hoặc thiết bị dev).", Severity::High))
        } else if hwid_up.contains("VID_16C0") && (combined_low.contains("teensy") || !com_port.is_empty()) {
            Some(("Teensy Microcontroller", "Mạch Teensy đang cắm (hỗ trợ giả lập chuột/phím HID phần cứng).", Severity::High))
        } else if hwid_up.contains("VID_2E8A") {
            Some(("Raspberry Pi Pico", "Mạch Raspberry Pi Pico đang cắm (hỗ trợ giả lập HID / Macro phần cứng).", Severity::High))
        } else if hwid_up.contains("VID_303A") {
            Some(("Espressif ESP32", "Mạch ESP32 đang cắm (có thể dùng làm mạch cầu nối chuột/macro USB).", Severity::High))
        } else if hwid_up.contains("VID_1A86") && (!com_port.is_empty() || combined_low.contains("ch340") || combined_low.contains("ch341")) {
            Some(("WCH CH340/CH341 USB-Serial", "Chip cầu nối Serial CH340/CH341 đang hoạt động (trọng tài lưu ý: phổ biến trên KMBox / Arduino clone hoặc cáp nối tiếp).", Severity::Medium))
        } else if hwid_up.contains("VID_10C4") && (!com_port.is_empty() || combined_low.contains("cp210")) {
            Some(("Silicon Labs CP210x Serial", "Cổng Serial CP210x đang hoạt động (trọng tài lưu ý: có thể là KMBox/ESP32 hoặc thiết bị nối tiếp).", Severity::Medium))
        } else if hwid_up.contains("VID_0403") && (!com_port.is_empty() || combined_low.contains("ft601") || combined_low.contains("ft232")) {
            Some(("FTDI USB-Serial / FT601", "Chip cầu nối FTDI đang cắm (trọng tài lưu ý: thường thấy trên mạch FT601/Serial hoặc bộ chuyển USB).", Severity::Medium))
        } else {
            None
        };

        if let Some((label, note, sev)) = board_match {
            let key = format!("ser|{}|{}", label, com_port);
            if seen_ids.insert(key) {
                report.serial_board_count += 1;
                report.findings.push(HardwareCheatFinding {
                    kind: label.to_string(),
                    device_name: display_name,
                    hardware_id: hwid.chars().take(90).collect(),
                    port_name: com_port,
                    detail: note.to_string(),
                    severity: sev,
                });
            }
        }
    }

    unsafe {
        let _ = SetupDiDestroyDeviceInfoList(dev_info);
    }

    report.findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    report.duration_ms = started.elapsed().as_millis() as u64;
    report
}
