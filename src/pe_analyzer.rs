use crate::models::{PeAnalysis, PeCapability};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

const MAX_READ_BYTES: usize = 10 * 1024 * 1024;
const MAX_TOKEN_SCAN_BYTES: usize = 5 * 1024 * 1024;

/// Compile-time ASCII case-insensitive FNV-1a 64-bit hash.
/// Keeps binary clean from embedded indicator strings while enabling O(1) matching!
pub const fn fnv1a_lower(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        let mut b = bytes[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    path_lower: String,
    file_size: u64,
    mtime_secs: u64,
}

static PE_CACHE: OnceLock<Mutex<HashMap<CacheKey, PeAnalysis>>> = OnceLock::new();

fn pe_cache() -> &'static Mutex<HashMap<CacheKey, PeAnalysis>> {
    PE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn pe_cache_size() -> usize {
    pe_cache().lock().map(|m| m.len()).unwrap_or(0)
}

pub fn get_cached_pe_only(path: &str) -> Option<PeAnalysis> {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).ok()?;
    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = CacheKey {
        path_lower: path.to_lowercase(),
        file_size,
        mtime_secs,
    };
    pe_cache().lock().ok()?.get(&key).cloned()
}

pub fn analyze_file_cached(path: &str) -> PeAnalysis {
    let p = Path::new(path);
    let meta = match std::fs::metadata(p) {
        Ok(m) if m.is_file() => m,
        _ => return PeAnalysis::default(),
    };

    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let key = CacheKey {
        path_lower: path.to_lowercase(),
        file_size,
        mtime_secs,
    };

    if let Ok(cache) = pe_cache().lock() {
        if let Some(existing) = cache.get(&key) {
            return existing.clone();
        }
    }

    let file = match File::open(p) {
        Ok(f) => f,
        Err(_) => return PeAnalysis::default(),
    };

    let to_read = (file_size as usize).min(MAX_READ_BYTES);
    let mut buf = Vec::with_capacity(to_read);
    if file.take(to_read as u64).read_to_end(&mut buf).is_err() {
        return PeAnalysis::default();
    }

    let analysis = analyze_bytes(&buf, file_size);

    if let Ok(mut cache) = pe_cache().lock() {
        if cache.len() > 2048 {
            cache.clear();
        }
        cache.insert(key, analysis.clone());
    }

    analysis
}

#[derive(Debug, Clone)]
struct SectionHeader {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

pub fn analyze_bytes(data: &[u8], full_file_size: u64) -> PeAnalysis {
    let mut result = PeAnalysis {
        analyzed: true,
        file_size: full_file_size,
        ..Default::default()
    };

    if data.len() < 0x80 || data[0] != b'M' || data[1] != b'Z' {
        return result;
    }

    let pe_off = read_u32(data, 0x3C) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return result;
    }

    result.is_pe = true;
    let num_sections = read_u16(data, pe_off + 6) as usize;
    let opt_size = read_u16(data, pe_off + 20) as usize;
    let file_chars = read_u16(data, pe_off + 22);
    result.is_dll = (file_chars & 0x2000) != 0;

    let opt_off = pe_off + 24;
    if opt_off + opt_size > data.len() || opt_size < 0x60 {
        return result;
    }

    let magic = read_u16(data, opt_off);
    let (is_64bit, dd_off) = match magic {
        0x10B => (false, opt_off + 96),
        0x20B => (true, opt_off + 112),
        _ => return result,
    };
    result.is_64bit = is_64bit;

    let num_rva_and_sizes = if is_64bit {
        read_u32(data, opt_off + 108)
    } else {
        read_u32(data, opt_off + 92)
    }
    .min(16) as usize;

    let sec_table_off = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections.min(64));
    let mut caps_set: HashSet<PeCapability> = HashSet::new();
    let mut matched_apis_set: HashSet<String> = HashSet::new();
    let mut matched_strings_set: HashSet<String> = HashSet::new();

    for i in 0..num_sections.min(64) {
        let s_off = sec_table_off + i * 40;
        if s_off + 40 > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[s_off..s_off + 8])
            .trim_end_matches('\0')
            .to_string();
        let virtual_size = read_u32(data, s_off + 8);
        let virtual_address = read_u32(data, s_off + 12);
        let raw_size = read_u32(data, s_off + 16);
        let raw_ptr = read_u32(data, s_off + 20);
        let characteristics = read_u32(data, s_off + 36);

        if is_packer_section_hash(fnv1a_lower(name.as_bytes())) {
            result.packed_sections.push(name.clone());
            caps_set.insert(PeCapability::PackedHighEntropy);
        }

        let is_exec = (characteristics & 0x2000_0000) != 0;
        let is_write = (characteristics & 0x8000_0000) != 0;
        if is_exec && is_write {
            result.rwx_sections.push(name.clone());
            caps_set.insert(PeCapability::RwxSection);
        }

        if raw_size >= 4096 && (raw_ptr as usize) < data.len() {
            let start = raw_ptr as usize;
            let end = (start + (raw_size as usize).min(512 * 1024)).min(data.len());
            if end > start {
                let ent = shannon_entropy(&data[start..end]);
                if ent > result.max_entropy {
                    result.max_entropy = ent;
                }
                if ent >= 7.35 && (is_exec || raw_size > 65536) && !name.eq_ignore_ascii_case(".rsrc") {
                    caps_set.insert(PeCapability::PackedHighEntropy);
                }
            }
        }

        sections.push(SectionHeader {
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
        });
    }

    // 1. Export Directory
    if num_rva_and_sizes > 0 && dd_off + 8 <= data.len() {
        let exp_rva = read_u32(data, dd_off);
        let exp_size = read_u32(data, dd_off + 4);
        if exp_rva != 0 && exp_size != 0 {
            parse_exports(data, &sections, exp_rva, &mut result.suspicious_exports);
            if !result.suspicious_exports.is_empty() {
                caps_set.insert(PeCapability::SuspiciousExports);
            }
        }
    }

    // 2. Import Directory + Delay-Import Directory
    let mut imported_funcs: Vec<String> = Vec::new();
    if num_rva_and_sizes > 1 && dd_off + 16 <= data.len() {
        let imp_rva = read_u32(data, dd_off + 8);
        let imp_size = read_u32(data, dd_off + 12);
        if imp_rva != 0 && imp_size != 0 {
            parse_imports(data, &sections, imp_rva, is_64bit, &mut imported_funcs);
        }
    }
    if num_rva_and_sizes > 13 && dd_off + 14 * 8 <= data.len() {
        let dimp_rva = read_u32(data, dd_off + 13 * 8);
        let dimp_size = read_u32(data, dd_off + 13 * 8 + 4);
        if dimp_rva != 0 && dimp_size != 0 {
            parse_delay_imports(data, &sections, dimp_rva, is_64bit, &mut imported_funcs);
        }
    }

    classify_api_list(&imported_funcs, &mut caps_set, &mut matched_apis_set);

    // 3. Fast Token Hash Scan (catches dynamically resolved APIs & cheat identifiers without embedding strings in our exe!)
    let scan_slice = &data[..data.len().min(MAX_TOKEN_SCAN_BYTES)];
    scan_identifier_tokens(
        scan_slice,
        &mut caps_set,
        &mut matched_apis_set,
        &mut matched_strings_set,
    );

    // 4. Compiled Script / Single-File Bundler Detection (Ahk2Exe, AutoIt, PyInstaller, .NET Obfuscators!)
    // Catches single-file macros/colorbots/cheats that hide all Win32 APIs outside the main PE Import Table!
    detect_compiled_script_and_bundlers(data, &mut caps_set, &mut matched_strings_set, &mut result.packed_sections);

    let mut capabilities: Vec<PeCapability> = caps_set.into_iter().collect();
    capabilities.sort_by_key(|c| *c as u8);

    let mut matched_apis: Vec<String> = matched_apis_set.into_iter().collect();
    matched_apis.sort();

    let mut matched_strings: Vec<String> = matched_strings_set.into_iter().collect();
    matched_strings.sort();

    let risk_score = score_pe_capabilities(
        &capabilities,
        &matched_apis,
        &matched_strings,
        &result.packed_sections,
        &result.rwx_sections,
        result.max_entropy,
        result.is_dll,
    );

    result.capabilities = capabilities;
    result.matched_apis = matched_apis;
    result.matched_strings = matched_strings;
    result.risk_score = risk_score;
    result.summary = build_summary(&result);

    result
}

fn rva_to_offset(sections: &[SectionHeader], rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
            let delta = rva - sec.virtual_address;
            if delta < sec.raw_size {
                return Some((sec.raw_ptr as usize).saturating_add(delta as usize));
            }
        }
    }
    None
}

fn parse_imports(
    data: &[u8],
    sections: &[SectionHeader],
    imp_rva: u32,
    is_64bit: bool,
    out_funcs: &mut Vec<String>,
) {
    let Some(mut desc_off) = rva_to_offset(sections, imp_rva) else {
        return;
    };
    for _ in 0..256 {
        if desc_off + 20 > data.len() {
            break;
        }
        let orig_first_thunk = read_u32(data, desc_off);
        let name_rva = read_u32(data, desc_off + 12);
        let first_thunk = read_u32(data, desc_off + 16);
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let thunk_rva = if orig_first_thunk != 0 { orig_first_thunk } else { first_thunk };
        if let Some(mut t_off) = rva_to_offset(sections, thunk_rva) {
            let step = if is_64bit { 8 } else { 4 };
            for _ in 0..4096 {
                if t_off + step > data.len() {
                    break;
                }
                let entry = if is_64bit {
                    read_u64(data, t_off)
                } else {
                    read_u32(data, t_off) as u64
                };
                if entry == 0 {
                    break;
                }
                let is_ord = if is_64bit { (entry & (1u64 << 63)) != 0 } else { (entry & (1u64 << 31)) != 0 };
                if !is_ord {
                    let hn_rva = (entry & 0x7FFF_FFFF) as u32;
                    if let Some(hn_off) = rva_to_offset(sections, hn_rva) {
                        if hn_off + 2 < data.len() {
                            if let Some(fname) = read_cstr(data, hn_off + 2, 128) {
                                if !fname.is_empty() {
                                    out_funcs.push(fname);
                                }
                            }
                        }
                    }
                }
                t_off += step;
            }
        }
        desc_off += 20;
    }
}

fn parse_delay_imports(
    data: &[u8],
    sections: &[SectionHeader],
    dimp_rva: u32,
    is_64bit: bool,
    out_funcs: &mut Vec<String>,
) {
    let Some(mut desc_off) = rva_to_offset(sections, dimp_rva) else {
        return;
    };
    for _ in 0..128 {
        if desc_off + 32 > data.len() {
            break;
        }
        let attrs = read_u32(data, desc_off);
        let name_rva = read_u32(data, desc_off + 4);
        let int_rva = read_u32(data, desc_off + 16);
        if name_rva == 0 && int_rva == 0 {
            break;
        }
        if (attrs & 1) != 0 && int_rva != 0 {
            if let Some(mut t_off) = rva_to_offset(sections, int_rva) {
                let step = if is_64bit { 8 } else { 4 };
                for _ in 0..1024 {
                    if t_off + step > data.len() {
                        break;
                    }
                    let entry = if is_64bit {
                        read_u64(data, t_off)
                    } else {
                        read_u32(data, t_off) as u64
                    };
                    if entry == 0 {
                        break;
                    }
                    let is_ord = if is_64bit { (entry & (1u64 << 63)) != 0 } else { (entry & (1u64 << 31)) != 0 };
                    if !is_ord {
                        let hn_rva = (entry & 0x7FFF_FFFF) as u32;
                        if let Some(hn_off) = rva_to_offset(sections, hn_rva) {
                            if hn_off + 2 < data.len() {
                                if let Some(fname) = read_cstr(data, hn_off + 2, 128) {
                                    if !fname.is_empty() {
                                        out_funcs.push(fname);
                                    }
                                }
                            }
                        }
                    }
                    t_off += step;
                }
            }
        }
        desc_off += 32;
    }
}

fn parse_exports(
    data: &[u8],
    sections: &[SectionHeader],
    exp_rva: u32,
    out_suspicious: &mut Vec<String>,
) {
    let Some(exp_off) = rva_to_offset(sections, exp_rva) else {
        return;
    };
    if exp_off + 40 > data.len() {
        return;
    }
    let num_names = read_u32(data, exp_off + 24).min(2048) as usize;
    let names_rva = read_u32(data, exp_off + 32);
    let Some(names_off) = rva_to_offset(sections, names_rva) else {
        return;
    };
    for i in 0..num_names {
        let entry_off = names_off + i * 4;
        if entry_off + 4 > data.len() {
            break;
        }
        let name_rva = read_u32(data, entry_off);
        if let Some(n_off) = rva_to_offset(sections, name_rva) {
            if let Some(name) = read_cstr(data, n_off, 128) {
                if is_suspicious_export_hash(fnv1a_lower(name.as_bytes())) && !out_suspicious.contains(&name) {
                    out_suspicious.push(name);
                }
            }
        }
    }
}

// Compile-time hashed Win32/NT API capability lookup (ZERO literal API strings emitted in our .rdata!)
const H_WPM: u64 = fnv1a_lower(b"WriteProcessMemory");
const H_NT_WVM: u64 = fnv1a_lower(b"NtWriteVirtualMemory");
const H_ZW_WVM: u64 = fnv1a_lower(b"ZwWriteVirtualMemory");
const H_VPE: u64 = fnv1a_lower(b"VirtualProtectEx");
const H_NT_PVM: u64 = fnv1a_lower(b"NtProtectVirtualMemory");
const H_ZW_PVM: u64 = fnv1a_lower(b"ZwProtectVirtualMemory");
const H_NT_UMV: u64 = fnv1a_lower(b"NtUnmapViewOfSection");
const H_ZW_UMV: u64 = fnv1a_lower(b"ZwUnmapViewOfSection");
const H_NT_MV: u64 = fnv1a_lower(b"NtMapViewOfSection");
const H_ZW_MV: u64 = fnv1a_lower(b"ZwMapViewOfSection");

const H_VAE: u64 = fnv1a_lower(b"VirtualAllocEx");
const H_NT_AVM: u64 = fnv1a_lower(b"NtAllocateVirtualMemory");
const H_ZW_AVM: u64 = fnv1a_lower(b"ZwAllocateVirtualMemory");

const H_RPM: u64 = fnv1a_lower(b"ReadProcessMemory");
const H_NT_RVM: u64 = fnv1a_lower(b"NtReadVirtualMemory");
const H_ZW_RVM: u64 = fnv1a_lower(b"ZwReadVirtualMemory");
const H_TH_RPM: u64 = fnv1a_lower(b"Toolhelp32ReadProcessMemory");

const H_OP: u64 = fnv1a_lower(b"OpenProcess");
const H_NT_OP: u64 = fnv1a_lower(b"NtOpenProcess");
const H_ZW_OP: u64 = fnv1a_lower(b"ZwOpenProcess");

const H_CRT: u64 = fnv1a_lower(b"CreateRemoteThread");
const H_CRTX: u64 = fnv1a_lower(b"CreateRemoteThreadEx");
const H_NT_CT: u64 = fnv1a_lower(b"NtCreateThreadEx");
const H_ZW_CT: u64 = fnv1a_lower(b"ZwCreateThreadEx");
const H_RTL_CT: u64 = fnv1a_lower(b"RtlCreateUserThread");

const H_QAPC: u64 = fnv1a_lower(b"QueueUserAPC");
const H_NT_QAPC: u64 = fnv1a_lower(b"NtQueueApcThread");
const H_ZW_QAPC: u64 = fnv1a_lower(b"ZwQueueApcThread");
const H_STC: u64 = fnv1a_lower(b"SetThreadContext");
const H_NT_STC: u64 = fnv1a_lower(b"NtSetContextThread");
const H_ZW_STC: u64 = fnv1a_lower(b"ZwSetContextThread");

const H_SI: u64 = fnv1a_lower(b"SendInput");
const H_ME: u64 = fnv1a_lower(b"mouse_event");
const H_KE: u64 = fnv1a_lower(b"keybd_event");
const H_SWHA: u64 = fnv1a_lower(b"SetWindowsHookExA");
const H_SWHW: u64 = fnv1a_lower(b"SetWindowsHookExW");
const H_GAKS: u64 = fnv1a_lower(b"GetAsyncKeyState");
const H_SCP: u64 = fnv1a_lower(b"SetCursorPos");

const H_SWDA: u64 = fnv1a_lower(b"SetWindowDisplayAffinity");
const H_DWM_EXT: u64 = fnv1a_lower(b"DwmExtendFrameIntoClientArea");
const H_SLWA: u64 = fnv1a_lower(b"SetLayeredWindowAttributes");

const H_NT_LD: u64 = fnv1a_lower(b"NtLoadDriver");
const H_ZW_LD: u64 = fnv1a_lower(b"ZwLoadDriver");
const H_CSA: u64 = fnv1a_lower(b"CreateServiceA");
const H_CSW: u64 = fnv1a_lower(b"CreateServiceW");
const H_SSA: u64 = fnv1a_lower(b"StartServiceA");
const H_SSW: u64 = fnv1a_lower(b"StartServiceW");
const H_DIOC: u64 = fnv1a_lower(b"DeviceIoControl");

const H_IDP: u64 = fnv1a_lower(b"IsDebuggerPresent");
const H_CRDP: u64 = fnv1a_lower(b"CheckRemoteDebuggerPresent");
const H_NT_SIT: u64 = fnv1a_lower(b"NtSetInformationThread");
const H_NT_QIP: u64 = fnv1a_lower(b"NtQueryInformationProcess");
const H_LLA: u64 = fnv1a_lower(b"LoadLibraryA");
const H_LLW: u64 = fnv1a_lower(b"LoadLibraryW");

// Screen-capture & Serial COM APIs for Colorbot / Triggerbot detection
const H_BITBLT: u64 = fnv1a_lower(b"BitBlt");
const H_GETDIBITS: u64 = fnv1a_lower(b"GetDIBits");
const H_GETPIXEL: u64 = fnv1a_lower(b"GetPixel");
const H_DXGI_FAC: u64 = fnv1a_lower(b"CreateDXGIFactory1");
const H_PRINTWND: u64 = fnv1a_lower(b"PrintWindow");
const H_SETCOMM: u64 = fnv1a_lower(b"SetCommState");
const H_DUP_OUT: u64 = fnv1a_lower(b"DuplicateOutput");
const H_ACQ_FRM: u64 = fnv1a_lower(b"AcquireNextFrame");

fn classify_api_list(
    funcs: &[String],
    caps: &mut HashSet<PeCapability>,
    matched_apis: &mut HashSet<String>,
) {
    let mut has_open_proc = false;
    let mut has_virtual_alloc_ex = false;
    let mut has_write_mem = false;
    let mut has_read_mem = false;
    let mut has_load_lib = false;
    let mut has_set_win_hook = false;
    let mut has_sendinput = false;
    let mut has_mouse_event = false;
    let mut has_keybd_event = false;
    let mut has_get_async_key = false;
    let mut has_set_cursor = false;
    let mut has_layered = false;
    let mut has_dwm_extend = false;
    let mut has_create_service = false;
    let mut has_device_io = false;
    let mut has_pixel_read = false;
    let mut has_bitblt = false;
    let mut has_serial_comm = false;
    let mut anti_debug_hits = 0u32;

    for f in funcs {
        let h = fnv1a_lower(f.as_bytes());
        match h {
            H_WPM | H_NT_WVM | H_ZW_WVM | H_VPE | H_NT_PVM | H_ZW_PVM | H_NT_UMV | H_ZW_UMV
            | H_NT_MV | H_ZW_MV => {
                has_write_mem = true;
                matched_apis.insert(f.clone());
                caps.insert(PeCapability::MemoryWrite);
                if matches!(h, H_NT_WVM | H_ZW_WVM | H_NT_PVM | H_ZW_PVM | H_NT_UMV | H_ZW_UMV | H_NT_MV | H_ZW_MV) {
                    caps.insert(PeCapability::DirectSyscall);
                }
            }
            H_VAE | H_NT_AVM | H_ZW_AVM => {
                has_virtual_alloc_ex = true;
                matched_apis.insert(f.clone());
                if h == H_VAE {
                    caps.insert(PeCapability::MemoryWrite);
                } else {
                    caps.insert(PeCapability::DirectSyscall);
                }
            }
            H_RPM | H_NT_RVM | H_ZW_RVM | H_TH_RPM => {
                has_read_mem = true;
                matched_apis.insert(f.clone());
                caps.insert(PeCapability::MemoryRead);
                if matches!(h, H_NT_RVM | H_ZW_RVM) {
                    caps.insert(PeCapability::DirectSyscall);
                }
            }
            H_OP | H_NT_OP | H_ZW_OP => {
                has_open_proc = true;
                if matches!(h, H_NT_OP | H_ZW_OP) {
                    matched_apis.insert(f.clone());
                    caps.insert(PeCapability::DirectSyscall);
                }
            }
            H_CRT | H_CRTX | H_NT_CT | H_ZW_CT | H_RTL_CT => {
                matched_apis.insert(f.clone());
                caps.insert(PeCapability::ProcessInjection);
                if matches!(h, H_NT_CT | H_ZW_CT | H_RTL_CT) {
                    caps.insert(PeCapability::DirectSyscall);
                }
            }
            H_QAPC | H_NT_QAPC | H_ZW_QAPC | H_STC | H_NT_STC | H_ZW_STC => {
                matched_apis.insert(f.clone());
                caps.insert(PeCapability::ThreadHijack);
                if matches!(h, H_NT_QAPC | H_ZW_QAPC | H_NT_STC | H_ZW_STC) {
                    caps.insert(PeCapability::DirectSyscall);
                }
            }
            H_SI => {
                has_sendinput = true;
                matched_apis.insert(f.clone());
            }
            H_ME => {
                has_mouse_event = true;
                matched_apis.insert(f.clone());
            }
            H_KE => {
                has_keybd_event = true;
                matched_apis.insert(f.clone());
            }
            H_SWHA | H_SWHW => {
                has_set_win_hook = true;
                matched_apis.insert(f.clone());
            }
            H_GAKS => has_get_async_key = true,
            H_SCP => has_set_cursor = true,
            H_SWDA => {
                matched_apis.insert(f.clone());
                caps.insert(PeCapability::OverlayStreamProof);
            }
            H_DWM_EXT => has_dwm_extend = true,
            H_SLWA => has_layered = true,
            H_NT_LD | H_ZW_LD => {
                matched_apis.insert(f.clone());
                caps.insert(PeCapability::DriverLoadByovd);
                caps.insert(PeCapability::DirectSyscall);
            }
            H_CSA | H_CSW | H_SSA | H_SSW => has_create_service = true,
            H_DIOC => has_device_io = true,
            H_CRDP | H_NT_SIT | H_NT_QIP => {
                anti_debug_hits += 1;
                if matches!(h, H_NT_SIT | H_NT_QIP) {
                    matched_apis.insert(f.clone());
                }
            }
            H_IDP => anti_debug_hits += 1,
            H_LLA | H_LLW => has_load_lib = true,
            H_GETDIBITS | H_GETPIXEL | H_DXGI_FAC => {
                has_pixel_read = true;
            }
            H_BITBLT | H_PRINTWND => {
                has_bitblt = true;
            }
            H_SETCOMM => has_serial_comm = true,
            _ => {}
        }
    }

    let has_mouse_or_sendinput = has_sendinput || has_mouse_event || has_keybd_event;
    if has_open_proc && (has_write_mem || has_read_mem || has_virtual_alloc_ex) {
        matched_apis.insert("OpenProcess".to_string());
    }
    if has_virtual_alloc_ex && has_write_mem && has_load_lib {
        caps.insert(PeCapability::ProcessInjection);
    }
    if (has_mouse_or_sendinput && (has_get_async_key || has_set_cursor))
        || (has_set_win_hook && has_mouse_or_sendinput)
    {
        caps.insert(PeCapability::InputHookMacro);
    }
    // High-precision Colorbot/Pixelbot rule: requires actual pixel-read API (GetPixel/GetDIBits/DXGI)
    // OR BitBlt specifically paired with mouse_event + hotkey polling (avoids false positives on normal GDI GUI apps like EVKey/ShareX!)
    let real_colorbot = (has_pixel_read && (has_mouse_event || has_serial_comm))
        || (has_pixel_read && has_sendinput && (has_get_async_key || has_set_cursor))
        || (has_bitblt && has_mouse_event && has_get_async_key);
    if real_colorbot {
        matched_apis.insert("ScreenCapture+Input/COM".to_string());
        caps.insert(PeCapability::ColorbotScreenCapture);
    }
    if has_dwm_extend && has_layered {
        matched_apis.insert("DwmOverlay".to_string());
        caps.insert(PeCapability::OverlayStreamProof);
    }
    if has_create_service && has_device_io && (has_write_mem || has_virtual_alloc_ex) {
        matched_apis.insert("Service+DeviceIoControl".to_string());
        caps.insert(PeCapability::DriverLoadByovd);
    }
    if anti_debug_hits >= 2 {
        caps.insert(PeCapability::AntiDebugEvasion);
    }
}

/// Single-pass O(n) token extractor & compile-time hash matcher.
/// Extracts ASCII identifier tokens from the target PE and checks them against 64-bit hashes.
fn scan_identifier_tokens(
    data: &[u8],
    caps: &mut HashSet<PeCapability>,
    matched_apis: &mut HashSet<String>,
    matched_strings: &mut HashSet<String>,
) {
    let mut i = 0;
    let len = data.len();
    while i < len {
        let b = data[i];
        if is_ident_char(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_char(data[i]) && (i - start) < 40 {
                i += 1;
            }
            let tok_len = i - start;
            if tok_len >= 5 && tok_len <= 36 {
                let slice = &data[start..i];
                check_token_hash(slice, caps, matched_apis, matched_strings);
            }
        } else {
            i += 1;
        }
    }
}

#[inline]
fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

fn check_token_hash(
    slice: &[u8],
    caps: &mut HashSet<PeCapability>,
    matched_apis: &mut HashSet<String>,
    matched_strings: &mut HashSet<String>,
) {
    let h = fnv1a_lower(slice);
    // Dynamic API tokens
    match h {
        H_WPM | H_NT_WVM | H_ZW_WVM | H_VAE => {
            caps.insert(PeCapability::MemoryWrite);
            if matches!(h, H_NT_WVM | H_ZW_WVM) {
                caps.insert(PeCapability::DirectSyscall);
            }
            matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            return;
        }
        H_RPM | H_NT_RVM | H_ZW_RVM => {
            caps.insert(PeCapability::MemoryRead);
            if matches!(h, H_NT_RVM | H_ZW_RVM) {
                caps.insert(PeCapability::DirectSyscall);
            }
            matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            return;
        }
        H_CRT | H_CRTX | H_NT_CT | H_ZW_CT | H_RTL_CT => {
            caps.insert(PeCapability::ProcessInjection);
            if matches!(h, H_NT_CT | H_ZW_CT | H_RTL_CT) {
                caps.insert(PeCapability::DirectSyscall);
            }
            matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            return;
        }
        H_QAPC | H_NT_QAPC | H_STC | H_NT_STC => {
            caps.insert(PeCapability::ThreadHijack);
            matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            return;
        }
        H_SWDA => {
            caps.insert(PeCapability::OverlayStreamProof);
            matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            return;
        }
        H_NT_LD | H_ZW_LD => {
            caps.insert(PeCapability::DriverLoadByovd);
            caps.insert(PeCapability::DirectSyscall);
            matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            return;
        }
        H_DUP_OUT | H_ACQ_FRM => {
            if caps.contains(&PeCapability::InputHookMacro) {
                caps.insert(PeCapability::ColorbotScreenCapture);
                matched_apis.insert(String::from_utf8_lossy(slice).to_string());
            }
            return;
        }
        _ => {}
    }

    const COLORBOT_TOKEN_HASHES: &[u64] = &[
        fnv1a_lower(b"colorbot"),
        fnv1a_lower(b"kmboxnet"),
        fnv1a_lower(b"kmbox_net"),
        fnv1a_lower(b"makcu"),
        fnv1a_lower(b"coloraim"),
        fnv1a_lower(b"purpleaim"),
    ];
    if COLORBOT_TOKEN_HASHES.contains(&h) {
        caps.insert(PeCapability::ColorbotScreenCapture);
        matched_strings.insert(String::from_utf8_lossy(slice).to_string());
        return;
    }

    // Specific game-hack / BYOVD / injector / Lua / Python-cheat tokens (hashed at compile time!)
    const GAME_HACK_HASHES: &[u64] = &[
        fnv1a_lower(b"worldtoscreen"),
        fnv1a_lower(b"dwviewmatrix"),
        fnv1a_lower(b"dwentitylist"),
        fnv1a_lower(b"dwlocalplayer"),
        fnv1a_lower(b"bonematrix"),
        fnv1a_lower(b"getboneposition"),
        fnv1a_lower(b"aobscan"),
        fnv1a_lower(b"patternscan"),
        fnv1a_lower(b"sigscan"),
        fnv1a_lower(b"silentaim"),
        fnv1a_lower(b"triggerbot"),
        fnv1a_lower(b"aimassist"),
        fnv1a_lower(b"aimbot"),
        fnv1a_lower(b"wallhack"),
        fnv1a_lower(b"glowesp"),
        fnv1a_lower(b"boxesp"),
        fnv1a_lower(b"skeletonesp"),
        fnv1a_lower(b"radarhack"),
        fnv1a_lower(b"norecoil"),
        fnv1a_lower(b"fovchanger"),
        fnv1a_lower(b"speedhack"),
        fnv1a_lower(b"killaura"),
        fnv1a_lower(b"bunnyhop"),
        fnv1a_lower(b"autostrafe"),
        fnv1a_lower(b"mh_createhook"),
        fnv1a_lower(b"detourattach"),
        fnv1a_lower(b"cheatengine"),
        fnv1a_lower(b"hookmetamethod"),
        fnv1a_lower(b"fireclickdetector"),
        fnv1a_lower(b"firetouchinterest"),
        fnv1a_lower(b"getgenv"),
        fnv1a_lower(b"robloxplayerbeta"),
        fnv1a_lower(b"il2cpp_domain_get"),
        fnv1a_lower(b"mono_get_root_domain"),
        fnv1a_lower(b"pydirectinput"),
        fnv1a_lower(b"pyautogui"),
        fnv1a_lower(b"pymem"),
        fnv1a_lower(b"d3d11hook"),
        fnv1a_lower(b"kierohook"),
        fnv1a_lower(b"hellsgate"),
        fnv1a_lower(b"halosgate"),
        fnv1a_lower(b"tartarusgate"),
    ];

    // .NET & Native Obfuscator markers (commonly used to disguise C#/C++ cheats & loaders!)
    const OBFUSCATOR_HASHES: &[u64] = &[
        fnv1a_lower(b"confuserex"),
        fnv1a_lower(b"confuser.core"),
        fnv1a_lower(b"babelattribute"),
        fnv1a_lower(b"smartassembly"),
        fnv1a_lower(b"eazfuscator"),
        fnv1a_lower(b"dotfuscator"),
        fnv1a_lower(b"obfuscar"),
        fnv1a_lower(b"vmprotect"),
        fnv1a_lower(b"themida"),
    ];

    const INJECT_TOKEN_HASHES: &[u64] = &[
        fnv1a_lower(b"manualmap"),
        fnv1a_lower(b"reflectiveloader"),
        fnv1a_lower(b"extremeinjector"),
        fnv1a_lower(b"blackbone"),
    ];

    const BYOVD_TOKEN_HASHES: &[u64] = &[
        fnv1a_lower(b"kdmapper"),
        fnv1a_lower(b"iqvw64e"),
        fnv1a_lower(b"rtcore64"),
        fnv1a_lower(b"dbk64.sys"),
        fnv1a_lower(b"dbkproclist"),
        fnv1a_lower(b"winring0"),
        fnv1a_lower(b"vdm_ctx"),
        fnv1a_lower(b"drv_map"),
    ];

    if GAME_HACK_HASHES.contains(&h) {
        caps.insert(PeCapability::GameHackStrings);
        matched_strings.insert(String::from_utf8_lossy(slice).to_string());
    } else if INJECT_TOKEN_HASHES.contains(&h) {
        caps.insert(PeCapability::ProcessInjection);
        matched_strings.insert(String::from_utf8_lossy(slice).to_string());
    } else if BYOVD_TOKEN_HASHES.contains(&h) {
        caps.insert(PeCapability::DriverLoadByovd);
        matched_strings.insert(String::from_utf8_lossy(slice).to_string());
    } else if OBFUSCATOR_HASHES.contains(&h) {
        caps.insert(PeCapability::PackedHighEntropy);
        matched_strings.insert(format!("Obfuscator:{}", String::from_utf8_lossy(slice)));
    }
}

/// Detects compiled script executables (AutoHotkey Ahk2Exe, AutoIt3, PyInstaller single-file)
/// even when completely renamed and stripped of standard Win32 imports!
fn detect_compiled_script_and_bundlers(
    data: &[u8],
    caps: &mut HashSet<PeCapability>,
    matched_strings: &mut HashSet<String>,
    packed_sections: &mut Vec<String>,
) {
    // 1. Compiled AutoHotkey (Ahk2Exe embeds ">AUTOHOTKEY SCRIPT<" in RT_RCDATA — ASCII or UTF-16LE!)
    let ahk_ascii = b">AUTOHOTKEY SCRIPT<";
    let ahk_utf16: [u8; 38] = [
        b'>', 0, b'A', 0, b'U', 0, b'T', 0, b'O', 0, b'H', 0, b'O', 0, b'T', 0, b'K', 0, b'E', 0,
        b'Y', 0, b' ', 0, b'S', 0, b'C', 0, b'R', 0, b'I', 0, b'P', 0, b'T', 0, b'<', 0,
    ];
    let head = &data[..data.len().min(3 * 1024 * 1024)];
    if head.windows(ahk_ascii.len()).any(|w| w == ahk_ascii)
        || head.windows(ahk_utf16.len()).any(|w| w == ahk_utf16)
    {
        caps.insert(PeCapability::InputHookMacro);
        caps.insert(PeCapability::GameHackStrings);
        matched_strings.insert("Ahk2Exe_Compiled_Macro".to_string());
    }

    // 2. Compiled AutoIt3 script (`AU3!EA06` signature)
    let au3_sig = b"AU3!EA06";
    let tail_start = data.len().saturating_sub(2 * 1024 * 1024);
    if data[tail_start..].windows(au3_sig.len()).any(|w| w == au3_sig) {
        caps.insert(PeCapability::InputHookMacro);
        matched_strings.insert("AutoIt3_Compiled_Script".to_string());
    }

    // 3. PyInstaller single-file archive magic (`MEI\x0c\x0b\x0a\x0b\x0e` at archive cookie near EOF)
    let pyi_magic: [u8; 8] = [b'M', b'E', b'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E];
    let pyi_scan_start = data.len().saturating_sub(65536);
    if data[pyi_scan_start..]
        .windows(pyi_magic.len())
        .any(|w| w == pyi_magic)
        || head
            .windows(18)
            .any(|w| w == b"pyi-runtime-tmpdir")
    {
        caps.insert(PeCapability::PackedHighEntropy);
        matched_strings.insert("PyInstaller_Bundle".to_string());
        if !packed_sections.iter().any(|s| s == "PyInstaller") {
            packed_sections.push("PyInstaller".to_string());
        }
    }
}

fn is_packer_section_hash(h: u64) -> bool {
    const PACKER_HASHES: &[u64] = &[
        fnv1a_lower(b".vmp0"),
        fnv1a_lower(b".vmp1"),
        fnv1a_lower(b".vmp2"),
        fnv1a_lower(b".vmp"),
        fnv1a_lower(b".themida"),
        fnv1a_lower(b".winlice"),
        fnv1a_lower(b".enigma1"),
        fnv1a_lower(b".enigma2"),
        fnv1a_lower(b"upx0"),
        fnv1a_lower(b"upx1"),
        fnv1a_lower(b"upx2"),
        fnv1a_lower(b".upx"),
        fnv1a_lower(b".aspack"),
        fnv1a_lower(b".mpress1"),
        fnv1a_lower(b".mpress2"),
        fnv1a_lower(b".petite"),
        fnv1a_lower(b".nsp0"),
        fnv1a_lower(b".obsidiu"),
        fnv1a_lower(b".pelock"),
        fnv1a_lower(b".packed"),
        fnv1a_lower(b".protect"),
        fnv1a_lower(b".securom"),
    ];
    PACKER_HASHES.contains(&h)
}

fn is_suspicious_export_hash(h: u64) -> bool {
    const EXP_HASHES: &[u64] = &[
        fnv1a_lower(b"reflectiveloader"),
        fnv1a_lower(b"manualmap"),
        fnv1a_lower(b"startcheat"),
        fnv1a_lower(b"inithack"),
        fnv1a_lower(b"hookpresent"),
        fnv1a_lower(b"patchmemory"),
    ];
    EXP_HASHES.contains(&h)
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn score_pe_capabilities(
    caps: &[PeCapability],
    matched_apis: &[String],
    matched_strings: &[String],
    packed_sections: &[String],
    rwx_sections: &[String],
    max_entropy: f64,
    is_dll: bool,
) -> u32 {
    let has = |c: PeCapability| caps.contains(&c);
    let mut score: u32 = 0;

    if has(PeCapability::MemoryWrite) {
        score += 35;
    }
    if has(PeCapability::ProcessInjection) {
        score += 40;
    }
    if has(PeCapability::ThreadHijack) {
        score += 32;
    }
    if has(PeCapability::DriverLoadByovd) {
        score += 42;
    }
    if has(PeCapability::MemoryRead) {
        score += 18;
    }
    if has(PeCapability::DirectSyscall) {
        score += 20;
    }
    if has(PeCapability::OverlayStreamProof) {
        score += 22;
    }
    if has(PeCapability::InputHookMacro) {
        score += 18;
    }
    if has(PeCapability::ColorbotScreenCapture) {
        score += 38;
    }
    if has(PeCapability::GameHackStrings) {
        score += 28 + (matched_strings.len().min(6) as u32) * 12;
    }
    if has(PeCapability::SuspiciousExports) {
        score += 35;
    }
    if !packed_sections.is_empty() {
        score += 24;
    } else if has(PeCapability::PackedHighEntropy) && max_entropy >= 7.55 {
        score += 14;
    }
    if !rwx_sections.is_empty() {
        score += 22;
    }
    if has(PeCapability::AntiDebugEvasion)
        && (has(PeCapability::MemoryWrite) || has(PeCapability::PackedHighEntropy))
    {
        score += 12;
    }
    if has(PeCapability::MemoryWrite) && has(PeCapability::ProcessInjection) {
        score += 20;
    }
    if (has(PeCapability::MemoryRead) || has(PeCapability::MemoryWrite))
        && (has(PeCapability::OverlayStreamProof) || has(PeCapability::InputHookMacro))
    {
        score += 22;
    }
    if is_dll
        && (has(PeCapability::GameHackStrings)
            || has(PeCapability::OverlayStreamProof)
            || has(PeCapability::MemoryWrite))
    {
        score += 15;
    }
    if matched_apis.len() >= 2 && has(PeCapability::MemoryWrite) {
        score += 15;
    }

    score.min(100)
}

fn build_summary(pe: &PeAnalysis) -> String {
    if !pe.is_pe {
        return String::new();
    }
    let mut parts = Vec::new();
    if pe.capabilities.contains(&PeCapability::MemoryWrite) {
        parts.push("Ghi/sửa RAM tiến trình khác");
    }
    if pe.capabilities.contains(&PeCapability::ProcessInjection) {
        parts.push("Tiêm DLL/mã từ xa");
    }
    if pe.capabilities.contains(&PeCapability::ThreadHijack) {
        parts.push("Chiếm luồng / APC");
    }
    if pe.capabilities.contains(&PeCapability::DriverLoadByovd) {
        parts.push("Nạp Driver / BYOVD");
    }
    if pe.capabilities.contains(&PeCapability::GameHackStrings) {
        parts.push("Chứa định danh Hack Game");
    }
    if pe.capabilities.contains(&PeCapability::OverlayStreamProof) {
        parts.push("Overlay / Chống quay màn hình");
    }
    if pe.capabilities.contains(&PeCapability::ColorbotScreenCapture) {
        parts.push("Colorbot / Đọc màn hình + Tự điều khiển chuột");
    }
    if pe.capabilities.contains(&PeCapability::InputHookMacro) {
        parts.push("Macro / Giả lập chuột phím");
    }
    if pe.capabilities.contains(&PeCapability::MemoryRead)
        && !pe.capabilities.contains(&PeCapability::MemoryWrite)
    {
        parts.push("Đọc RAM tiến trình khác");
    }
    if !pe.packed_sections.is_empty() {
        parts.push("Đóng gói Packer/VMProtect");
    }
    if !pe.rwx_sections.is_empty() {
        parts.push("Section PE RWX");
    }
    if parts.is_empty() {
        format!(
            "PE {} {} | Entropy: {:.2}",
            if pe.is_64bit { "64-bit" } else { "32-bit" },
            if pe.is_dll { "DLL" } else { "EXE" },
            pe.max_entropy
        )
    } else {
        parts.join(" • ")
    }
}

fn read_u16(data: &[u8], off: usize) -> u16 {
    if off + 2 > data.len() {
        return 0;
    }
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn read_u32(data: &[u8], off: usize) -> u32 {
    if off + 4 > data.len() {
        return 0;
    }
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn read_u64(data: &[u8], off: usize) -> u64 {
    if off + 8 > data.len() {
        return 0;
    }
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

fn read_cstr(data: &[u8], start: usize, max_len: usize) -> Option<String> {
    if start >= data.len() {
        return None;
    }
    let end_limit = (start + max_len).min(data.len());
    let slice = &data[start..end_limit];
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let raw = &slice[..nul_pos];
    if raw.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        Some(String::from_utf8_lossy(raw).to_string())
    } else {
        None
    }
}
