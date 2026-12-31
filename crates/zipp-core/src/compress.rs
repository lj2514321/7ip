use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::model::FileTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressFormat {
    Zip,
    SevenZip,
    Tar,
    TarGz,
    TarXz,
    TarBz2,
    Wim,
}

impl CompressFormat {
    /// File extension (without leading dot) used for default output names.
    pub fn extension(self) -> &'static str {
        match self {
            CompressFormat::Zip => "zip",
            CompressFormat::SevenZip => "7z",
            CompressFormat::Tar => "tar",
            CompressFormat::TarGz => "tar.gz",
            CompressFormat::TarXz => "tar.xz",
            CompressFormat::TarBz2 => "tar.bz2",
            CompressFormat::Wim => "wim",
        }
    }

    /// Canonical format identifier used in presets and CLI diagnostics.
    pub fn format_name(self) -> &'static str {
        self.extension()
    }

    /// Detect the target format from an output path (recognizes `.tar.gz`/`.tgz`/`.tar.xz`/`.txz`/`.tar.bz2`/`.tbz2`/`.wim`).
    pub fn from_output_path(path: &Path) -> Self {
        let lower = path
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            return CompressFormat::TarGz;
        }
        if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
            return CompressFormat::TarXz;
        }
        if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
            return CompressFormat::TarBz2;
        }
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("7z") => CompressFormat::SevenZip,
            Some("tar") => CompressFormat::Tar,
            Some("wim") => CompressFormat::Wim,
            _ => CompressFormat::Zip,
        }
    }

    /// Parse a persisted format identifier (as stored in `presets.tsv`).
    pub fn from_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "7z" => CompressFormat::SevenZip,
            "tar" => CompressFormat::Tar,
            "tar.gz" | "tgz" => CompressFormat::TarGz,
            "tar.xz" | "txz" => CompressFormat::TarXz,
            "tar.bz2" | "tbz2" => CompressFormat::TarBz2,
            "wim" => CompressFormat::Wim,
            _ => CompressFormat::Zip,
        }
    }

    /// True if this format requires a two-stage `tar` -> single-stream compression pipeline.
    pub fn outer_stream_handler(self) -> Option<&'static str> {
        match self {
            CompressFormat::TarGz => Some("gzip"),
            CompressFormat::TarXz => Some("xz"),
            CompressFormat::TarBz2 => Some("bzip2"),
            _ => None,
        }
    }

    pub fn supports_encryption(self) -> bool {
        matches!(self, CompressFormat::Zip | CompressFormat::SevenZip)
    }

    pub fn supports_header_encryption(self) -> bool {
        matches!(self, CompressFormat::SevenZip)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipEncryption {
    Aes256,
    ZipCrypto,
}

impl ZipEncryption {
    pub fn sevenz_method(self) -> &'static str {
        match self {
            ZipEncryption::Aes256 => "AES256",
            ZipEncryption::ZipCrypto => "ZipCrypto",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressPreset {
    pub id: String,
    pub label: String,
    pub format: CompressFormat,
    pub level: u32,
    pub encrypt_headers: bool,
    pub zip_encryption: ZipEncryption,
    pub volume_bytes: Option<u64>,
    pub exclude_junk: bool,
    pub exclude_dev: bool,
}

pub fn builtin_presets() -> Vec<CompressPreset> {
    vec![
        CompressPreset {
            id: "compat-zip".to_string(),
            label: "通用兼容 ZIP".to_string(),
            format: CompressFormat::Zip,
            level: 5,
            encrypt_headers: false,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: None,
            exclude_junk: true,
            exclude_dev: false,
        },
        CompressPreset {
            id: "balanced-7z".to_string(),
            label: "均衡推荐 7z".to_string(),
            format: CompressFormat::SevenZip,
            level: 5,
            encrypt_headers: true,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: None,
            exclude_junk: true,
            exclude_dev: false,
        },
        CompressPreset {
            id: "ultra-7z".to_string(),
            label: "极限压缩 7z".to_string(),
            format: CompressFormat::SevenZip,
            level: 9,
            encrypt_headers: true,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: None,
            exclude_junk: true,
            exclude_dev: false,
        },
        CompressPreset {
            id: "store-zip".to_string(),
            label: "仅打包不压缩".to_string(),
            format: CompressFormat::Zip,
            level: 0,
            encrypt_headers: false,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: None,
            exclude_junk: true,
            exclude_dev: false,
        },
        CompressPreset {
            id: "split-7z".to_string(),
            label: "大文件分卷 (100MB)".to_string(),
            format: CompressFormat::SevenZip,
            level: 5,
            encrypt_headers: true,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: Some(100 * 1024 * 1024),
            exclude_junk: true,
            exclude_dev: false,
        },
        CompressPreset {
            id: "linux-targz".to_string(),
            label: "Linux 通用 TAR.GZ".to_string(),
            format: CompressFormat::TarGz,
            level: 5,
            encrypt_headers: false,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: None,
            exclude_junk: true,
            exclude_dev: false,
        },
    ]
}

#[derive(Debug, Clone)]
pub struct FilterRules {
    pub exclude_junk: bool,
    pub exclude_dev: bool,
    pub custom_patterns: Vec<String>,
}

impl Default for FilterRules {
    fn default() -> Self {
        Self {
            exclude_junk: true,
            exclude_dev: false,
            custom_patterns: Vec::new(),
        }
    }
}

pub const JUNK_PATTERNS: &[&str] = &[
    "Thumbs.db",
    "desktop.ini",
    ".DS_Store",
    "__MACOSX",
    "*.tmp",
    "~$*",
];

pub const DEV_PATTERNS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    "*.pyc",
];

impl FilterRules {
    pub fn should_exclude(&self, rel_path: &str, name: &str, is_dir: bool) -> bool {
        let lower_name = name.to_ascii_lowercase();
        let lower_rel = rel_path.replace('\\', "/").to_ascii_lowercase();

        let matches_list = |patterns: &[&str]| -> bool {
            patterns.iter().any(|pat| {
                let p = pat.to_ascii_lowercase();
                glob_match(&p, &lower_name)
                    || (is_dir && p == lower_name)
                    || lower_rel
                        .split('/')
                        .any(|seg| glob_match(&p, seg))
            })
        };

        if self.exclude_junk && matches_list(JUNK_PATTERNS) {
            return true;
        }
        if self.exclude_dev && matches_list(DEV_PATTERNS) {
            return true;
        }
        for raw in &self.custom_patterns {
            let p = raw.trim().to_ascii_lowercase();
            if p.is_empty() || p.starts_with('#') {
                continue;
            }
            if glob_match(&p, &lower_name) || glob_match(&p, &lower_rel) {
                return true;
            }
            if !p.contains('/') && lower_rel.split('/').any(|seg| glob_match(&p, seg)) {
                return true;
            }
        }
        false
    }

    pub fn from_custom_text(exclude_junk: bool, exclude_dev: bool, text: &str) -> Self {
        let custom_patterns = text
            .split([',', ';', '\n', '\r'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            exclude_junk,
            exclude_dev,
            custom_patterns,
        }
    }
}

/// Simple wildcard matcher supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone)]
pub struct SourceItem {
    pub disk_path: PathBuf,
    /// Relative path inside the archive using `/` separators.
    pub archive_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: Option<FileTime>,
    pub attrib: u32,
}

#[derive(Debug, Clone, Default)]
pub struct CompressPlan {
    pub items: Vec<SourceItem>,
    pub included_files: u64,
    pub included_dirs: u64,
    pub excluded_count: u64,
    pub total_bytes: u64,
}

/// Recursively scan input files/folders in deterministic sorted order and apply exclusion rules.
///
/// Unreadable paths are skipped without aborting the scan. Archive paths always use `/` separators.
pub fn collect_compress_items(sources: &[PathBuf], filters: &FilterRules) -> CompressPlan {
    let mut plan = CompressPlan::default();
    for src in sources {
        let Ok(meta) = fs::metadata(src) else {
            continue;
        };
        let root_name = src
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "item".to_string());
        if meta.is_dir() {
            if filters.should_exclude(&root_name, &root_name, true) {
                plan.excluded_count += 1;
                continue;
            }
            walk_dir(src, &root_name, filters, &mut plan);
        } else if meta.is_file() {
            if filters.should_exclude(&root_name, &root_name, false) {
                plan.excluded_count += 1;
                continue;
            }
            push_item(src, root_name, false, &meta, &mut plan);
        }
    }
    plan
}

fn walk_dir(dir: &Path, rel_prefix: &str, filters: &FilterRules, plan: &mut CompressPlan) {
    if let Ok(meta) = fs::metadata(dir) {
        push_item(dir, rel_prefix.to_string(), true, &meta, plan);
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = read_dir.filter_map(|e| e.ok().map(|x| x.path())).collect();
    children.sort();

    for child in children {
        let name = child
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let rel = format!("{rel_prefix}/{name}");
        let Ok(meta) = fs::metadata(&child) else {
            continue;
        };
        if meta.is_dir() {
            if filters.should_exclude(&rel, &name, true) {
                plan.excluded_count += 1;
                continue;
            }
            walk_dir(&child, &rel, filters, plan);
        } else if meta.is_file() {
            if filters.should_exclude(&rel, &name, false) {
                plan.excluded_count += 1;
                continue;
            }
            push_item(&child, rel, false, &meta, plan);
        }
    }
}

fn push_item(
    disk_path: &Path,
    archive_path: String,
    is_dir: bool,
    meta: &fs::Metadata,
    plan: &mut CompressPlan,
) {
    let size = if is_dir { 0 } else { meta.len() };
    let mtime = meta.modified().ok().and_then(|st| {
        st.duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| FileTime {
                unix_seconds: d.as_secs() as i64,
            })
    });
    let attrib = if is_dir { 0x10 } else { 0x20 }; // FILE_ATTRIBUTE_DIRECTORY / FILE_ATTRIBUTE_ARCHIVE
    if is_dir {
        plan.included_dirs += 1;
    } else {
        plan.included_files += 1;
        plan.total_bytes = plan.total_bytes.saturating_add(size);
    }
    plan.items.push(SourceItem {
        disk_path: disk_path.to_path_buf(),
        archive_path,
        is_dir,
        size,
        mtime,
        attrib,
    });
}

#[derive(Debug, Clone)]
pub struct CompressOptions {
    pub output_path: PathBuf,
    pub sources: Vec<PathBuf>,
    pub format: CompressFormat,
    /// Compression level: 0 (store), 1 (fastest), 3 (fast), 5 (normal), 7 (max), 9 (ultra).
    pub level: u32,
    pub password: Option<String>,
    /// Encrypt archive headers/filenames (supported by 7z format).
    pub encrypt_headers: bool,
    pub zip_encryption: ZipEncryption,
    /// Optional split volume size in bytes (e.g. 100 * 1024 * 1024 for 100 MB).
    pub volume_bytes: Option<u64>,
    pub filters: FilterRules,
}

impl CompressOptions {
    pub fn from_preset(
        output_path: impl Into<PathBuf>,
        sources: Vec<PathBuf>,
        preset: &CompressPreset,
    ) -> Self {
        Self {
            output_path: output_path.into(),
            sources,
            format: preset.format,
            level: preset.level,
            password: None,
            encrypt_headers: preset.encrypt_headers,
            zip_encryption: preset.zip_encryption,
            volume_bytes: preset.volume_bytes,
            filters: FilterRules {
                exclude_junk: preset.exclude_junk,
                exclude_dev: preset.exclude_dev,
                custom_patterns: Vec::new(),
            },
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompressReport {
    pub output_files: Vec<PathBuf>,
    pub files_added: u64,
    pub dirs_added: u64,
    pub excluded_count: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
}

/// Load custom compression presets from a 9-column tab-separated file (`presets.tsv`).
///
/// Missing files or malformed lines are skipped gracefully.
pub fn load_custom_presets(path: &Path) -> Vec<CompressPreset> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut presets = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 9 {
            continue;
        }
        let format = CompressFormat::from_id(cols[2]);
        let zip_encryption = match cols[5] {
            "zipcrypto" => ZipEncryption::ZipCrypto,
            _ => ZipEncryption::Aes256,
        };
        let volume_bytes = cols[6].parse::<u64>().ok().filter(|v| *v > 0);
        presets.push(CompressPreset {
            id: cols[0].to_string(),
            label: cols[1].to_string(),
            format,
            level: cols[3].parse::<u32>().unwrap_or(5).min(9),
            encrypt_headers: cols[4] == "1",
            zip_encryption,
            volume_bytes,
            exclude_junk: cols[7] == "1",
            exclude_dev: cols[8] == "1",
        });
    }
    presets
}

/// Persist custom compression presets in 9-column tab-separated format (`presets.tsv`).
///
/// Creates parent directories automatically if missing.
pub fn save_custom_presets(path: &Path, presets: &[CompressPreset]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = String::from("# zipp custom presets (tab-separated)\n");
    for p in presets {
        let fmt = p.format.format_name();
        let ze = match p.zip_encryption {
            ZipEncryption::Aes256 => "aes256",
            ZipEncryption::ZipCrypto => "zipcrypto",
        };
        let vol = p.volume_bytes.unwrap_or(0);
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            p.id.replace(['\t', '\n'], " "),
            p.label.replace(['\t', '\n'], " "),
            fmt,
            p.level,
            if p.encrypt_headers { 1 } else { 0 },
            ze,
            vol,
            if p.exclude_junk { 1 } else { 0 },
            if p.exclude_dev { 1 } else { 0 },
        ));
    }
    fs::write(path, out)
}
