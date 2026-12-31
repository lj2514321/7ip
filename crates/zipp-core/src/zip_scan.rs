use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use chardetng::EncodingDetector;
use crc32fast::Hasher;
use encoding_rs::Encoding;

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const CD_FILE_HEADER_SIG: u32 = 0x0201_4b50;
const UTF8_FLAG: u16 = 1 << 11;
const INFOZIP_UNICODE_PATH_ID: u16 = 0x7075;
const MAX_EOCD_SEARCH: u64 = 65_535 + 22;

#[derive(Debug, Clone)]
pub struct ZipEntryRaw {
    pub index: u32,
    pub flags: u16,
    pub raw_name: Vec<u8>,
    /// UTF-8 path extracted from Info-ZIP `0x7075` extra field (only if CRC32 matches).
    pub unicode_extra_path: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ZipScanWarning {
    Io(String),
    NotZipOrUnsupported(String),
}

#[derive(Debug, Clone)]
pub struct ZipScanResult {
    pub entries: Vec<ZipEntryRaw>,
    pub detected_encoding: Option<&'static Encoding>,
    pub decoded_overrides: HashMap<u32, String>,
    pub warnings: Vec<ZipScanWarning>,
}

impl ZipScanResult {
    pub fn empty_with_warning(warning: ZipScanWarning) -> Self {
        Self {
            entries: Vec::new(),
            detected_encoding: None,
            decoded_overrides: HashMap::new(),
            warnings: vec![warning],
        }
    }

    pub fn encoding_name(&self) -> Option<String> {
        self.detected_encoding.map(|e| e.name().to_string())
    }
}

/// Lightweight Central Directory scanner supporting Zip64, Info-ZIP `0x7075`, and legacy encoding detection.
///
/// # Contracts
/// - Searches only the trailing `min(file_len, 65_535 + 22)` bytes for EOCD and rejects central directories > 256 MiB.
/// - Decoding priority per entry: GPBF bit 11 (native UTF-8) → Info-ZIP `0x7075` (CRC32-verified) →
///   pure ASCII → `encoding_override` or `chardetng` auto-detection (uncertain UTF-8 falls back to `GB18030`).
/// - On I/O or non-ZIP inputs, returns warnings instead of panicking so callers can fall back to engine defaults.
pub fn scan_zip_entries(path: &Path, encoding_override: Option<&str>) -> ZipScanResult {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => return ZipScanResult::empty_with_warning(ZipScanWarning::Io(e.to_string())),
    };

    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => return ZipScanResult::empty_with_warning(ZipScanWarning::Io(e.to_string())),
    };

    if file_len < 22 {
        return ZipScanResult::empty_with_warning(ZipScanWarning::NotZipOrUnsupported(
            "file too small for ZIP EOCD".to_string(),
        ));
    }

    let tail_len = file_len.min(MAX_EOCD_SEARCH) as usize;
    let tail_start = file_len - tail_len as u64;
    if let Err(e) = file.seek(SeekFrom::Start(tail_start)) {
        return ZipScanResult::empty_with_warning(ZipScanWarning::Io(e.to_string()));
    }
    let mut tail = vec![0u8; tail_len];
    if let Err(e) = file.read_exact(&mut tail) {
        return ZipScanResult::empty_with_warning(ZipScanWarning::Io(e.to_string()));
    }

    let eocd_pos = match find_eocd(&tail) {
        Some(pos) => pos,
        None => {
            return ZipScanResult::empty_with_warning(ZipScanWarning::NotZipOrUnsupported(
                "EOCD signature not found".to_string(),
            ))
        }
    };

    let eocd = &tail[eocd_pos..];
    let mut total_entries = read_u16_le(eocd, 10) as u64;
    let mut cd_size = read_u32_le(eocd, 12) as u64;
    let mut cd_offset = read_u32_le(eocd, 16) as u64;

    // Handle Zip64 when classic fields saturate.
    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        if eocd_pos >= 20 {
            let loc = &tail[eocd_pos - 20..eocd_pos];
            if read_u32_le(loc, 0) == ZIP64_EOCD_LOCATOR_SIG {
                let z64_offset = read_u64_le(loc, 8);
                if file.seek(SeekFrom::Start(z64_offset)).is_ok() {
                    let mut z64 = [0u8; 56];
                    if file.read_exact(&mut z64).is_ok() && read_u32_le(&z64, 0) == ZIP64_EOCD_SIG {
                        total_entries = read_u64_le(&z64, 32);
                        cd_size = read_u64_le(&z64, 40);
                        cd_offset = read_u64_le(&z64, 48);
                    }
                }
            }
        }
    }

    if cd_offset.saturating_add(cd_size) > file_len || cd_size > 256 * 1024 * 1024 {
        return ZipScanResult::empty_with_warning(ZipScanWarning::NotZipOrUnsupported(
            "central directory out of bounds or split archive".to_string(),
        ));
    }

    if let Err(e) = file.seek(SeekFrom::Start(cd_offset)) {
        return ZipScanResult::empty_with_warning(ZipScanWarning::Io(e.to_string()));
    }
    let mut cd_buf = vec![0u8; cd_size as usize];
    if let Err(e) = file.read_exact(&mut cd_buf) {
        return ZipScanResult::empty_with_warning(ZipScanWarning::Io(e.to_string()));
    }

    let mut entries = Vec::new();
    let mut offset = 0usize;
    let mut index = 0u32;

    while offset + 46 <= cd_buf.len() && (index as u64) < total_entries {
        if read_u32_le(&cd_buf, offset) != CD_FILE_HEADER_SIG {
            break;
        }
        let flags = read_u16_le(&cd_buf, offset + 8);
        let name_len = read_u16_le(&cd_buf, offset + 28) as usize;
        let extra_len = read_u16_le(&cd_buf, offset + 30) as usize;
        let comment_len = read_u16_le(&cd_buf, offset + 32) as usize;

        let name_start = offset + 46;
        let extra_start = name_start + name_len;
        let next_offset = extra_start + extra_len + comment_len;
        if next_offset > cd_buf.len() {
            break;
        }

        let raw_name = cd_buf[name_start..extra_start].to_vec();
        let extra = &cd_buf[extra_start..extra_start + extra_len];
        let unicode_extra_path = parse_infozip_unicode_path(extra, &raw_name);

        entries.push(ZipEntryRaw {
            index,
            flags,
            raw_name,
            unicode_extra_path,
        });

        index += 1;
        offset = next_offset;
    }

    let detected_encoding = if let Some(label) = encoding_override {
        Encoding::for_label(label.as_bytes())
    } else {
        detect_legacy_encoding(&entries)
    };

    let mut decoded_overrides = HashMap::new();
    for entry in &entries {
        if entry.flags & UTF8_FLAG != 0 {
            continue;
        }
        if let Some(unicode_name) = &entry.unicode_extra_path {
            decoded_overrides.insert(entry.index, unicode_name.clone());
            continue;
        }
        if entry.raw_name.iter().all(|b| b.is_ascii()) {
            continue;
        }
        if let Some(enc) = detected_encoding {
            let decoded = decode_with_encoding(&entry.raw_name, enc);
            decoded_overrides.insert(entry.index, decoded);
        }
    }

    ZipScanResult {
        entries,
        detected_encoding,
        decoded_overrides,
        warnings: Vec::new(),
    }
}

pub fn decode_with_encoding(raw: &[u8], enc: &'static Encoding) -> String {
    let (cow, _, _) = enc.decode(raw);
    cow.into_owned()
}

fn detect_legacy_encoding(entries: &[ZipEntryRaw]) -> Option<&'static Encoding> {
    let mut detector = EncodingDetector::new();
    let mut sampled_bytes = 0usize;

    for entry in entries {
        if entry.flags & UTF8_FLAG != 0 || entry.unicode_extra_path.is_some() {
            continue;
        }
        if entry.raw_name.iter().all(|b| b.is_ascii()) {
            continue;
        }
        detector.feed(&entry.raw_name, false);
        detector.feed(b"\n", false);
        sampled_bytes += entry.raw_name.len();
        if sampled_bytes >= 8192 {
            break;
        }
    }

    if sampled_bytes == 0 {
        return None;
    }
    let (enc, confident) = detector.guess_assess(None, true);
    if enc == encoding_rs::UTF_8 && !confident {
        return Some(encoding_rs::GB18030);
    }
    Some(enc)
}

fn parse_infozip_unicode_path(extra: &[u8], raw_name: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let raw_crc = {
        let mut hasher = Hasher::new();
        hasher.update(raw_name);
        hasher.finalize()
    };

    while pos + 4 <= extra.len() {
        let id = read_u16_le(extra, pos);
        let len = read_u16_le(extra, pos + 2) as usize;
        pos += 4;
        if pos + len > extra.len() {
            break;
        }
        if id == INFOZIP_UNICODE_PATH_ID && len >= 5 {
            let version = extra[pos];
            let crc = read_u32_le(extra, pos + 1);
            if version == 1 && crc == raw_crc {
                if let Ok(s) = std::str::from_utf8(&extra[pos + 5..pos + len]) {
                    return Some(s.to_string());
                }
            }
        }
        pos += len;
    }
    None
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let max_start = tail.len() - 22;
    for i in (0..=max_start).rev() {
        if read_u32_le(tail, i) == EOCD_SIG {
            let comment_len = read_u16_le(tail, i + 20) as usize;
            if i + 22 + comment_len == tail.len() {
                return Some(i);
            }
        }
    }
    None
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}
