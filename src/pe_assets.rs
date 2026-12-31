use crate::models::PeIdentity;
use chrono::DateTime;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

const MAX_PE_ASSET_READ: usize = 24 * 1024 * 1024; // Cap at 24 MB for resource/logo scanning
const MAX_DECODED_IMAGES: usize = 20;
const MAX_IMAGE_DIM: u32 = 512;

#[derive(Debug, Clone)]
pub struct ExtractedImage {
    pub label: String,
    pub source_kind: String, // "Icon (.ico)", "Logo PNG", "Bitmap (.bmp)", "RCDATA PNG"
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractedAssets {
    pub images: Vec<ExtractedImage>,
    pub total_icons_found: usize,
    pub total_logos_found: usize,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct FileKey {
    path_lower: String,
    size: u64,
    mtime: u64,
}

static IDENTITY_CACHE: OnceLock<Mutex<HashMap<FileKey, PeIdentity>>> = OnceLock::new();
static MAIN_ICON_CACHE: OnceLock<Mutex<HashMap<FileKey, Option<ExtractedImage>>>> = OnceLock::new();
static FULL_ASSETS_CACHE: OnceLock<Mutex<HashMap<FileKey, ExtractedAssets>>> = OnceLock::new();

fn id_cache() -> &'static Mutex<HashMap<FileKey, PeIdentity>> {
    IDENTITY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn main_icon_cache() -> &'static Mutex<HashMap<FileKey, Option<ExtractedImage>>> {
    MAIN_ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn full_assets_cache() -> &'static Mutex<HashMap<FileKey, ExtractedAssets>> {
    FULL_ASSETS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn make_file_key(path: &str) -> Option<(FileKey, u64)> {
    let meta = std::fs::metadata(Path::new(path)).ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((
        FileKey {
            path_lower: path.to_lowercase(),
            size,
            mtime,
        },
        size,
    ))
}

pub fn get_cached_identity_only(path: &str) -> Option<PeIdentity> {
    let (key, _) = make_file_key(path)?;
    id_cache().lock().ok()?.get(&key).cloned()
}

pub fn get_cached_main_icon_only(path: &str) -> Option<Option<ExtractedImage>> {
    let (key, _) = make_file_key(path)?;
    main_icon_cache().lock().ok()?.get(&key).cloned()
}

pub fn get_cached_full_assets_only(path: &str) -> Option<ExtractedAssets> {
    let (key, _) = make_file_key(path)?;
    full_assets_cache().lock().ok()?.get(&key).cloned()
}

/// Pure-Rust extraction of PE true identity (VersionInfo, PDB debug path, Manifest, Compile Timestamp)
/// PLUS the primary `.ico` icon — safe, read-only, never executes any code from target!
pub fn extract_identity_and_main_icon_cached(path: &str) -> (PeIdentity, Option<ExtractedImage>) {
    let Some((key, size)) = make_file_key(path) else {
        return (PeIdentity::default(), None);
    };

    let cached_id = id_cache().lock().ok().and_then(|m| m.get(&key).cloned());
    let cached_icon = main_icon_cache().lock().ok().and_then(|m| m.get(&key).cloned());
    if let (Some(id), Some(icon)) = (cached_id, cached_icon) {
        return (id, icon);
    }

    let Some(data) = read_file_bounded(path, size, MAX_PE_ASSET_READ) else {
        return (PeIdentity::default(), None);
    };

    let (identity, main_icon) = parse_pe_identity_and_icon(&data, path);

    if let Ok(mut m) = id_cache().lock() {
        if m.len() > 2048 {
            m.clear();
        }
        m.insert(key.clone(), identity.clone());
    }
    if let Ok(mut m) = main_icon_cache().lock() {
        if m.len() > 1024 {
            m.clear();
        }
        m.insert(key, main_icon.clone());
    }

    (identity, main_icon)
}

/// Deep extraction of ALL `.ico` icons, `RT_BITMAP` banners, and embedded `PNG` logos inside a PE binary!
pub fn extract_all_icons_and_logos_cached(path: &str) -> ExtractedAssets {
    let Some((key, size)) = make_file_key(path) else {
        return ExtractedAssets::default();
    };
    if let Ok(m) = full_assets_cache().lock() {
        if let Some(existing) = m.get(&key) {
            return existing.clone();
        }
    }

    let Some(data) = read_file_bounded(path, size, MAX_PE_ASSET_READ) else {
        return ExtractedAssets::default();
    };

    let assets = parse_all_pe_images(&data);

    if let Ok(mut m) = full_assets_cache().lock() {
        if m.len() > 256 {
            m.clear();
        }
        m.insert(key, assets.clone());
    }
    assets
}

fn read_file_bounded(path: &str, file_size: u64, max_bytes: usize) -> Option<Vec<u8>> {
    let file = File::open(Path::new(path)).ok()?;
    let to_read = (file_size as usize).min(max_bytes);
    let mut buf = Vec::with_capacity(to_read);
    file.take(to_read as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[derive(Debug, Clone)]
struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

struct PeLayout {
    sections: Vec<Section>,
    compile_timestamp: u32,
    rsrc_rva: u32,
    rsrc_size: u32,
    debug_rva: u32,
    debug_size: u32,
}

fn parse_pe_layout(data: &[u8]) -> Option<PeLayout> {
    if data.len() < 0x80 || data[0] != b'M' || data[1] != b'Z' {
        return None;
    }
    let pe_off = read_u32(data, 0x3C) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sections = read_u16(data, pe_off + 6) as usize;
    let compile_timestamp = read_u32(data, pe_off + 8);
    let opt_size = read_u16(data, pe_off + 20) as usize;
    let opt_off = pe_off + 24;
    if opt_off + opt_size > data.len() || opt_size < 0x60 {
        return None;
    }

    let magic = read_u16(data, opt_off);
    let (is_64, dd_off) = match magic {
        0x10B => (false, opt_off + 96),
        0x20B => (true, opt_off + 112),
        _ => return None,
    };
    let num_dd = if is_64 {
        read_u32(data, opt_off + 108)
    } else {
        read_u32(data, opt_off + 92)
    }
    .min(16) as usize;

    let (rsrc_rva, rsrc_size) = if num_dd > 2 && dd_off + 24 <= data.len() {
        (read_u32(data, dd_off + 16), read_u32(data, dd_off + 20))
    } else {
        (0, 0)
    };
    let (debug_rva, debug_size) = if num_dd > 6 && dd_off + 56 <= data.len() {
        (read_u32(data, dd_off + 48), read_u32(data, dd_off + 52))
    } else {
        (0, 0)
    };

    let sec_off = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections.min(64));
    for i in 0..num_sections.min(64) {
        let s = sec_off + i * 40;
        if s + 40 > data.len() {
            break;
        }
        sections.push(Section {
            virtual_size: read_u32(data, s + 8),
            virtual_address: read_u32(data, s + 12),
            raw_size: read_u32(data, s + 16),
            raw_ptr: read_u32(data, s + 20),
        });
    }

    Some(PeLayout {
        sections,
        compile_timestamp,
        rsrc_rva,
        rsrc_size,
        debug_rva,
        debug_size,
    })
}

fn rva_to_off(sections: &[Section], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_ptr as usize).saturating_add(delta as usize));
            }
        }
    }
    None
}

struct RsrcLeaf {
    type_id: u32,
    type_name: String,
    res_id: u32,
    res_name: String,
    data_rva: u32,
    data_size: u32,
}

/// Walks the 3-level PE Resource Directory (.rsrc) safely without executing anything
fn collect_resource_leaves(data: &[u8], layout: &PeLayout) -> Vec<RsrcLeaf> {
    let mut leaves = Vec::new();
    if layout.rsrc_rva == 0 || layout.rsrc_size == 0 {
        return leaves;
    }
    let Some(rsrc_base) = rva_to_off(&layout.sections, layout.rsrc_rva) else {
        return leaves;
    };

    // Level 1: Resource Type (RT_BITMAP=2, RT_ICON=3, RT_RCDATA=10, RT_VERSION=16, RT_MANIFEST=24, or named)
    for (t_id, t_name, t_off, t_is_dir) in read_rsrc_dir_entries(data, rsrc_base, 0) {
        if !t_is_dir {
            continue;
        }
        // Level 2: Resource Name / ID
        for (r_id, r_name, r_off, r_is_dir) in read_rsrc_dir_entries(data, rsrc_base, t_off) {
            if !r_is_dir {
                continue;
            }
            // Level 3: Language -> Data Entry
            for (_, _, l_off, l_is_dir) in read_rsrc_dir_entries(data, rsrc_base, r_off) {
                if l_is_dir {
                    continue;
                }
                let de_off = rsrc_base.saturating_add(l_off);
                if de_off + 16 <= data.len() {
                    let data_rva = read_u32(data, de_off);
                    let data_size = read_u32(data, de_off + 4);
                    if data_rva != 0 && data_size > 0 && data_size <= 12 * 1024 * 1024 {
                        leaves.push(RsrcLeaf {
                            type_id: t_id,
                            type_name: t_name.clone(),
                            res_id: r_id,
                            res_name: r_name.clone(),
                            data_rva,
                            data_size,
                        });
                    }
                }
                if leaves.len() >= 512 {
                    return leaves;
                }
                break; // First language entry is sufficient per resource ID
            }
        }
    }
    leaves
}

fn read_rsrc_dir_entries(
    data: &[u8],
    rsrc_base: usize,
    dir_rel: usize,
) -> Vec<(u32, String, usize, bool)> {
    let mut out = Vec::new();
    let dir_off = rsrc_base.saturating_add(dir_rel);
    if dir_off + 16 > data.len() {
        return out;
    }
    let named_count = read_u16(data, dir_off + 12) as usize;
    let id_count = read_u16(data, dir_off + 14) as usize;
    let total = (named_count + id_count).min(256);

    for i in 0..total {
        let e_off = dir_off + 16 + i * 8;
        if e_off + 8 > data.len() {
            break;
        }
        let name_or_id = read_u32(data, e_off);
        let offset_to_data = read_u32(data, e_off + 4);
        let is_dir = (offset_to_data & 0x8000_0000) != 0;
        let child_rel = (offset_to_data & 0x7FFF_FFFF) as usize;

        let (id, name) = if (name_or_id & 0x8000_0000) != 0 {
            let str_rel = (name_or_id & 0x7FFF_FFFF) as usize;
            let s_off = rsrc_base.saturating_add(str_rel);
            let s = read_rsrc_utf16_str(data, s_off);
            (0, s)
        } else {
            (name_or_id, String::new())
        };

        out.push((id, name, child_rel, is_dir));
    }
    out
}

fn read_rsrc_utf16_str(data: &[u8], off: usize) -> String {
    if off + 2 > data.len() {
        return String::new();
    }
    let len = (read_u16(data, off) as usize).min(64);
    let byte_end = off + 2 + len * 2;
    if byte_end > data.len() {
        return String::new();
    }
    let mut u16s = Vec::with_capacity(len);
    for i in 0..len {
        u16s.push(read_u16(data, off + 2 + i * 2));
    }
    String::from_utf16_lossy(&u16s)
}

fn leaf_slice<'a>(data: &'a [u8], layout: &PeLayout, leaf: &RsrcLeaf) -> Option<&'a [u8]> {
    let off = rva_to_off(&layout.sections, leaf.data_rva)?;
    let end = off.checked_add(leaf.data_size as usize)?;
    if end <= data.len() {
        Some(&data[off..end])
    } else {
        None
    }
}

fn parse_pe_identity_and_icon(data: &[u8], path: &str) -> (PeIdentity, Option<ExtractedImage>) {
    let mut id = PeIdentity::default();
    let Some(layout) = parse_pe_layout(data) else {
        return (id, None);
    };

    // Compile timestamp (ignore bogus 0 or Reproducible-build hashes far in the future/past)
    if layout.compile_timestamp > 946_684_800 && layout.compile_timestamp < 2_208_988_800 {
        if let Some(dt) = DateTime::from_timestamp(layout.compile_timestamp as i64, 0) {
            id.compile_time = dt
                .with_timezone(&chrono::Local)
                .format("%H:%M %d/%m/%Y")
                .to_string();
        }
    }

    // 1. Extract Debug PDB Path (CodeView RSDS) — exposes cheat project paths even when renamed!
    id.pdb_path = extract_pdb_path(data, &layout);

    // 2. Walk .rsrc for RT_VERSION (16), RT_MANIFEST (24), RT_ICON (3), RT_BITMAP (2)
    let leaves = collect_resource_leaves(data, &layout);
    let mut icon_candidates: Vec<(u32, usize, &[u8])> = Vec::new();
    let mut logo_count = 0usize;

    for leaf in &leaves {
        let Some(slice) = leaf_slice(data, &layout, leaf) else {
            continue;
        };
        match leaf.type_id {
            16 => {
                // RT_VERSION (VS_VERSION_INFO)
                parse_version_info_strings(slice, &mut id);
            }
            24 => {
                // RT_MANIFEST (XML)
                parse_manifest_xml(slice, &mut id);
            }
            3 => {
                // RT_ICON
                icon_candidates.push((leaf.res_id, slice.len(), slice));
            }
            2 => {
                // RT_BITMAP
                logo_count += 1;
            }
            _ => {
                if slice.len() >= 64 && slice.starts_with(b"\x89PNG\r\n\x1a\n") {
                    logo_count += 1;
                }
            }
        }
    }

    id.icon_count = icon_candidates.len();
    id.embedded_logo_count = logo_count;

    // Detect if file was renamed compared to OriginalFilename / InternalName / Manifest name!
    let running_name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    check_rename_mismatch(&running_name, &mut id);

    // Pick best-looking primary icon (prefer 32-128px PNG or 32-bit DIB, highest resolution up to 256px)
    let mut best_icon: Option<(u32, ExtractedImage)> = None;
    for (res_id, _, slice) in &icon_candidates {
        if let Some(img) = decode_icon_or_png(slice, &format!("Icon #{}", res_id), "Icon (.ico)") {
            // Score prefers 48-256px square icons over tiny 16x16
            let score = img.width.min(img.height).min(256);
            if best_icon.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best_icon = Some((score, img));
            }
        }
    }

    (id, best_icon.map(|(_, img)| img))
}

/// Extracts ALL distinct icons (.ico), bitmaps (.bmp), and embedded PNG logos inside the PE!
fn parse_all_pe_images(data: &[u8]) -> ExtractedAssets {
    let mut out = ExtractedAssets::default();
    let Some(layout) = parse_pe_layout(data) else {
        return out;
    };

    let leaves = collect_resource_leaves(data, &layout);
    let mut seen_hashes: HashSet<u64> = HashSet::new();

    // First pass: RT_ICON (3) — sort largest first so best resolutions appear first
    let mut icons: Vec<&RsrcLeaf> = leaves.iter().filter(|l| l.type_id == 3).collect();
    icons.sort_by(|a, b| b.data_size.cmp(&a.data_size));

    for leaf in icons {
        if out.images.len() >= MAX_DECODED_IMAGES {
            break;
        }
        let Some(slice) = leaf_slice(data, &layout, leaf) else {
            continue;
        };
        let label = format!("Icon #{}", leaf.res_id);
        if let Some(img) = decode_icon_or_png(slice, &label, "Icon (.ico)") {
            let sig = image_fingerprint(&img);
            if seen_hashes.insert(sig) {
                out.total_icons_found += 1;
                out.images.push(img);
            }
        }
    }

    // Second pass: RT_BITMAP (2) & embedded PNGs inside RT_RCDATA (10) or custom resource sections!
    for leaf in &leaves {
        if out.images.len() >= MAX_DECODED_IMAGES {
            break;
        }
        if leaf.type_id == 3 || leaf.type_id == 16 || leaf.type_id == 24 {
            continue;
        }
        let Some(slice) = leaf_slice(data, &layout, leaf) else {
            continue;
        };
        let res_tag = if !leaf.res_name.is_empty() {
            leaf.res_name.clone()
        } else {
            format!("#{}", leaf.res_id)
        };
        let type_tag = if !leaf.type_name.is_empty() {
            leaf.type_name.clone()
        } else {
            match leaf.type_id {
                2 => "BITMAP".to_string(),
                10 => "RCDATA".to_string(),
                _ => format!("RES_{}", leaf.type_id),
            }
        };

        if leaf.type_id == 2 {
            // RT_BITMAP (DIB without BITMAPFILEHEADER)
            if let Some(img) = decode_dib_image(slice, false, &format!("Bitmap {}", res_tag), "Logo BMP") {
                if img.width >= 16 && img.height >= 16 && seen_hashes.insert(image_fingerprint(&img)) {
                    out.total_logos_found += 1;
                    out.images.push(img);
                }
            }
        } else if slice.starts_with(b"\x89PNG\r\n\x1a\n") {
            if let Some(img) = decode_png_image(
                slice,
                &format!("Logo {} {}", type_tag, res_tag),
                "Logo PNG",
            ) {
                if img.width >= 16 && img.height >= 16 && seen_hashes.insert(image_fingerprint(&img)) {
                    out.total_logos_found += 1;
                    out.images.push(img);
                }
            }
        } else if slice.len() > 100 && slice.len() <= 2 * 1024 * 1024 {
            // Some C#/ImGui/Rust apps store PNG blobs inside an RCDATA bundle -> scan for embedded PNG!
            if let Some(png_pos) = find_png_signature(slice) {
                if let Some(img) = decode_png_image(
                    &slice[png_pos..],
                    &format!("Logo nhúng {} {}", type_tag, res_tag),
                    "Logo PNG nhúng",
                ) {
                    if img.width >= 20 && img.height >= 20 && seen_hashes.insert(image_fingerprint(&img)) {
                        out.total_logos_found += 1;
                        out.images.push(img);
                    }
                }
            }
        }
    }

    // Third pass: Scan raw `.rdata` / binary up to 4MB for embedded PNG logos (catches ImGui/Rust/Go/C# embedded menu logos!)
    if out.images.len() < MAX_DECODED_IMAGES {
        let scan_end = data.len().min(4 * 1024 * 1024);
        let mut cursor = 0usize;
        let mut embedded_idx = 0usize;
        while cursor + 32 < scan_end && out.images.len() < MAX_DECODED_IMAGES && embedded_idx < 8 {
            let Some(rel) = find_png_signature(&data[cursor..scan_end]) else {
                break;
            };
            let pos = cursor + rel;
            cursor = pos + 8;
            // Find IEND chunk within 1.5MB to bound slice cleanly
            let max_end = (pos + 1536 * 1024).min(data.len());
            if let Some(img) = decode_png_image(
                &data[pos..max_end],
                &format!("Logo nhúng trong mã #{}", embedded_idx + 1),
                "Logo PNG nhúng",
            ) {
                if img.width >= 24 && img.height >= 24 && seen_hashes.insert(image_fingerprint(&img)) {
                    embedded_idx += 1;
                    out.total_logos_found += 1;
                    out.images.push(img);
                }
            }
        }
    }

    out
}

fn find_png_signature(haystack: &[u8]) -> Option<usize> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    haystack.windows(8).position(|w| w == SIG)
}

fn decode_icon_or_png(slice: &[u8], label: &str, kind: &str) -> Option<ExtractedImage> {
    if slice.len() < 24 {
        return None;
    }
    if slice.starts_with(b"\x89PNG\r\n\x1a\n") {
        decode_png_image(slice, label, kind)
    } else {
        // Classic RT_ICON DIB has doubled height (XOR + AND mask)
        decode_dib_image(slice, true, label, kind)
    }
}

fn decode_png_image(slice: &[u8], label: &str, kind: &str) -> Option<ExtractedImage> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(slice));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    if info.width == 0 || info.height == 0 || info.width > 2048 || info.height > 2048 {
        return None;
    }
    let buf_size = reader.output_buffer_size()?;
    if buf_size > 16 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; buf_size];
    let frame = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..frame.buffer_size()];
    let w = frame.width;
    let h = frame.height;

    let rgba = match frame.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((w * h * 4) as usize);
            for c in raw.chunks_exact(3) {
                out.extend_from_slice(&[c[0], c[1], c[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity((w * h * 4) as usize);
            for c in raw.chunks_exact(2) {
                out.extend_from_slice(&[c[0], c[0], c[0], c[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity((w * h * 4) as usize);
            for &g in raw {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        _ => return None,
    };

    let (rw, rh, final_rgba) = downscale_if_needed(w, h, rgba, MAX_IMAGE_DIM);
    Some(ExtractedImage {
        label: format!("{} ({}×{})", label, w, h),
        source_kind: kind.to_string(),
        width: rw,
        height: rh,
        rgba: final_rgba,
    })
}

/// Pure-Rust Windows DIB decoder for RT_ICON (is_icon=true) and RT_BITMAP (is_icon=false).
/// Handles 32-bit BGRA, 24-bit BGR, 8-bit, 4-bit, 1-bit palette + AND transparency mask!
fn decode_dib_image(
    slice: &[u8],
    is_icon: bool,
    label: &str,
    kind: &str,
) -> Option<ExtractedImage> {
    if slice.len() < 40 {
        return None;
    }
    let header_size = read_u32(slice, 0) as usize;
    if header_size < 40 || header_size > slice.len() {
        return None;
    }
    let width = read_i32(slice, 4);
    let raw_height = read_i32(slice, 8);
    let bpp = read_u16(slice, 14);
    let compression = read_u32(slice, 16);
    let clr_used = read_u32(slice, 32) as usize;

    if width <= 0 || width > 1024 || raw_height == 0 || (compression != 0 && compression != 3) {
        return None;
    }
    let top_down = raw_height < 0;
    let abs_h = raw_height.unsigned_abs();
    let height = if is_icon { abs_h / 2 } else { abs_h };
    if height == 0 || height > 1024 {
        return None;
    }
    let w = width as u32;
    let h = height;

    let palette_entries = if bpp <= 8 {
        if clr_used > 0 {
            clr_used.min(256)
        } else {
            1usize << (bpp as usize)
        }
    } else {
        0
    };
    let palette_off = header_size;
    let pixel_off = palette_off + palette_entries * 4;
    if pixel_off >= slice.len() {
        return None;
    }

    let xor_stride = (((w as usize) * (bpp as usize) + 31) / 32) * 4;
    let xor_size = xor_stride.checked_mul(h as usize)?;
    if pixel_off + xor_size > slice.len() {
        return None;
    }

    let xor_data = &slice[pixel_off..pixel_off + xor_size];
    let and_stride = (((w as usize) + 31) / 32) * 4;
    let and_off = pixel_off + xor_size;
    let has_and_mask = is_icon && (and_off + and_stride * (h as usize) <= slice.len());
    let and_data = if has_and_mask {
        &slice[and_off..and_off + and_stride * (h as usize)]
    } else {
        &[]
    };

    let mut rgba = vec![0u8; (w * h * 4) as usize];
    let mut any_nonzero_alpha = false;

    for y in 0..h as usize {
        let src_row = if top_down { y } else { (h as usize) - 1 - y };
        let row_bytes = &xor_data[src_row * xor_stride..(src_row + 1) * xor_stride];
        for x in 0..w as usize {
            let (r, g, b, mut a) = match bpp {
                32 => {
                    let o = x * 4;
                    let av = row_bytes[o + 3];
                    if av != 0 {
                        any_nonzero_alpha = true;
                    }
                    (row_bytes[o + 2], row_bytes[o + 1], row_bytes[o], av)
                }
                24 => {
                    let o = x * 3;
                    (row_bytes[o + 2], row_bytes[o + 1], row_bytes[o], 255)
                }
                8 => {
                    let idx = row_bytes[x] as usize;
                    palette_rgb(slice, palette_off, palette_entries, idx)
                }
                4 => {
                    let byte = row_bytes[x / 2];
                    let idx = if x % 2 == 0 { (byte >> 4) as usize } else { (byte & 0x0F) as usize };
                    palette_rgb(slice, palette_off, palette_entries, idx)
                }
                1 => {
                    let byte = row_bytes[x / 8];
                    let idx = ((byte >> (7 - (x % 8))) & 1) as usize;
                    palette_rgb(slice, palette_off, palette_entries, idx)
                }
                _ => return None,
            };

            if has_and_mask && bpp != 32 {
                let mask_byte = and_data[src_row * and_stride + (x / 8)];
                let transparent = ((mask_byte >> (7 - (x % 8))) & 1) != 0;
                if transparent {
                    a = 0;
                }
            }

            let dst = (y * (w as usize) + x) * 4;
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = a;
        }
    }

    // Legacy 32-bit DIBs with all-zero alpha channel use AND mask or opaque alpha
    if bpp == 32 && !any_nonzero_alpha {
        for y in 0..h as usize {
            let src_row = if top_down { y } else { (h as usize) - 1 - y };
            for x in 0..w as usize {
                let dst = (y * (w as usize) + x) * 4;
                if has_and_mask {
                    let mask_byte = and_data[src_row * and_stride + (x / 8)];
                    let transparent = ((mask_byte >> (7 - (x % 8))) & 1) != 0;
                    rgba[dst + 3] = if transparent { 0 } else { 255 };
                } else {
                    rgba[dst + 3] = 255;
                }
            }
        }
    }

    let (rw, rh, final_rgba) = downscale_if_needed(w, h, rgba, MAX_IMAGE_DIM);
    Some(ExtractedImage {
        label: format!("{} ({}×{})", label, w, h),
        source_kind: kind.to_string(),
        width: rw,
        height: rh,
        rgba: final_rgba,
    })
}

fn palette_rgb(slice: &[u8], pal_off: usize, pal_count: usize, idx: usize) -> (u8, u8, u8, u8) {
    if idx < pal_count && pal_off + (idx + 1) * 4 <= slice.len() {
        let o = pal_off + idx * 4;
        (slice[o + 2], slice[o + 1], slice[o], 255)
    } else {
        (0, 0, 0, 255)
    }
}

fn downscale_if_needed(w: u32, h: u32, rgba: Vec<u8>, max_dim: u32) -> (u32, u32, Vec<u8>) {
    if w <= max_dim && h <= max_dim {
        return (w, h, rgba);
    }
    let scale = (max_dim as f32 / w.max(h) as f32).min(1.0);
    let nw = ((w as f32 * scale).round() as u32).max(1);
    let nh = ((h as f32 * scale).round() as u32).max(1);
    let mut out = vec![0u8; (nw * nh * 4) as usize];
    for ny in 0..nh {
        let sy = ((ny as u64 * h as u64) / nh as u64) as usize;
        for nx in 0..nw {
            let sx = ((nx as u64 * w as u64) / nw as u64) as usize;
            let src = (sy * w as usize + sx) * 4;
            let dst = (ny as usize * nw as usize + nx as usize) * 4;
            out[dst..dst + 4].copy_from_slice(&rgba[src..src + 4]);
        }
    }
    (nw, nh, out)
}

fn image_fingerprint(img: &ExtractedImage) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    h ^= (img.width as u64) << 16 | (img.height as u64);
    let step = (img.rgba.len() / 512).max(1);
    let mut i = 0;
    while i < img.rgba.len() {
        h ^= img.rgba[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += step;
    }
    h
}

/// Extracts CodeView RSDS `.pdb` build path from PE Debug Directory (exposes original cheat folder/name!)
fn extract_pdb_path(data: &[u8], layout: &PeLayout) -> String {
    if layout.debug_rva == 0 || layout.debug_size < 28 {
        return String::new();
    }
    let Some(mut off) = rva_to_off(&layout.sections, layout.debug_rva) else {
        return String::new();
    };
    let count = (layout.debug_size as usize / 28).min(16);
    for _ in 0..count {
        if off + 28 > data.len() {
            break;
        }
        let dbg_type = read_u32(data, off + 12);
        let size_of_data = read_u32(data, off + 16) as usize;
        let ptr_raw = read_u32(data, off + 24) as usize;
        // IMAGE_DEBUG_TYPE_CODEVIEW == 2
        if dbg_type == 2 && size_of_data > 24 && ptr_raw + size_of_data <= data.len() {
            let cv = &data[ptr_raw..ptr_raw + size_of_data];
            if &cv[0..4] == b"RSDS" {
                let raw_path = &cv[24..];
                let nul = raw_path.iter().position(|&b| b == 0).unwrap_or(raw_path.len());
                let s = String::from_utf8_lossy(&raw_path[..nul]).trim().to_string();
                if !s.is_empty() {
                    return s;
                }
            }
        }
        off += 28;
    }
    String::new()
}

/// Parses UTF-16LE key-value strings from PE RT_VERSION (`VS_VERSION_INFO`) without calling external DLLs
fn parse_version_info_strings(slice: &[u8], id: &mut PeIdentity) {
    if slice.len() < 40 {
        return;
    }
    // Decode entire VS_VERSION_INFO block as UTF-16LE words and extract known keys cleanly
    let mut words = Vec::with_capacity(slice.len() / 2);
    for c in slice.chunks_exact(2) {
        words.push(u16::from_le_bytes([c[0], c[1]]));
    }

    let keys = [
        ("OriginalFilename", 0u8),
        ("InternalName", 1u8),
        ("ProductName", 2u8),
        ("FileDescription", 3u8),
        ("CompanyName", 4u8),
        ("FileVersion", 5u8),
    ];

    for (key_str, slot) in keys {
        if let Some(val) = find_version_kv(&words, key_str) {
            let clean = val.trim().to_string();
            if clean.is_empty() {
                continue;
            }
            match slot {
                0 => id.original_filename = clean,
                1 => id.internal_name = clean,
                2 => id.product_name = clean,
                3 => id.file_description = clean,
                4 => id.company_name = clean,
                5 => id.file_version = clean,
                _ => {}
            }
        }
    }
}

fn find_version_kv(words: &[u16], key: &str) -> Option<String> {
    let key_u16: Vec<u16> = key.encode_utf16().collect();
    let klen = key_u16.len();
    if words.len() < klen + 4 {
        return None;
    }
    for i in 0..words.len() - klen - 2 {
        if words[i..i + klen] == key_u16[..] && words[i + klen] == 0 {
            // Skip 1 or 2 padding NUL u16 words (4-byte alignment in VS_VERSIONINFO String struct)
            let mut v_start = i + klen + 1;
            let mut skips = 0;
            while v_start < words.len() && words[v_start] == 0 && skips < 2 {
                v_start += 1;
                skips += 1;
            }
            if v_start >= words.len() {
                return None;
            }
            let mut v_end = v_start;
            while v_end < words.len() && words[v_end] != 0 && (v_end - v_start) < 160 {
                v_end += 1;
            }
            if v_end > v_start {
                let s = String::from_utf16_lossy(&words[v_start..v_end]);
                // Sanity check: must contain printable text, not binary garbage
                if s.chars().all(|c| !c.is_control() || c == '\t') {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn parse_manifest_xml(slice: &[u8], id: &mut PeIdentity) {
    let text = String::from_utf8_lossy(slice);
    let lower = text.to_lowercase();
    if lower.contains("requireadministrator") {
        id.requests_admin_manifest = true;
    }
    if let Some(pos) = lower.find("<assemblyidentity") {
        let end = lower[pos..].find('>').map(|e| pos + e).unwrap_or(text.len());
        let tag = &text[pos..end];
        if let Some(name) = extract_xml_attr(tag, "name") {
            if !name.eq_ignore_ascii_case("Microsoft.Windows.Common-Controls") {
                id.manifest_name = name;
            }
        }
    }
    if let Some(s) = lower.find("<description>") {
        if let Some(e) = lower[s + 13..].find("</description>") {
            let desc = text[s + 13..s + 13 + e].trim().to_string();
            if !desc.is_empty() && desc.len() <= 160 {
                id.manifest_description = desc;
            }
        }
    }
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{}=", attr);
    let lower = tag.to_lowercase();
    let idx = lower.find(&needle)?;
    let rest = tag[idx + needle.len()..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    Some(inner[..end].trim().to_string())
}

/// Compares running exe filename against OriginalFilename inside PE to catch renamed hacks!
fn check_rename_mismatch(running_name: &str, id: &mut PeIdentity) {
    if running_name.is_empty() || id.original_filename.is_empty() {
        return;
    }
    let run_l = running_name.trim().to_lowercase();
    let orig_l = Path::new(&id.original_filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&id.original_filename)
        .trim()
        .to_lowercase();

    if orig_l.is_empty() || orig_l.ends_with(".dll") || orig_l.ends_with(".mui") {
        return;
    }
    let run_stem = run_l.trim_end_matches(".exe");
    let orig_stem = orig_l.trim_end_matches(".exe");
    if run_stem == orig_stem {
        return;
    }

    // Known benign Windows / browser / launcher / vendor-prefixed updater aliases
    // (e.g. FoxitReaderUpdateService.exe with OriginalFilename=UpdateService.exe, Electron apps, stubs)
    let benign_pair = matches!(
        (run_stem, orig_stem),
        ("runtimebroker", "runtimebroker")
            | ("msedge", "msedge")
            | ("chrome", "chrome")
            | ("code", "electron")
            | ("discord", "electron")
            | ("antigravity", "electron")
            | ("spotify", "spotify")
            | ("explorer", "explorer")
            | ("taskmgr", "taskmgr")
    ) || orig_stem == "electron"
        || orig_stem == "nw"
        || orig_stem == "cefclient"
        || orig_stem == "crashpad_handler"
        || orig_stem.contains("stub")
        || run_stem.starts_with(orig_stem)
        || run_stem.ends_with(orig_stem)
        || orig_stem.starts_with(run_stem)
        || orig_stem.ends_with(run_stem);

    if !benign_pair {
        id.is_renamed = true;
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

fn read_i32(data: &[u8], off: usize) -> i32 {
    read_u32(data, off) as i32
}
