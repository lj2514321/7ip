use std::path::{Path, PathBuf};

/// Curated set of 26 high-frequency archive and disk-image extensions (lowercase, without leading dot).
///
/// Serves as the single source of truth for file dialogs, drag-in detection, nested archive opening,
/// classic HKCU context menus, and `OpenWithProgids` associations (excludes installers/office docs
/// like `.exe`, `.msi`, `.docx`).
pub const SUPPORTED_ARCHIVE_EXTS: &[&str] = &[
    "zip", "7z", "rar", "r00", "001", "tar", "gz", "tgz", "xz", "txz", "bz2", "tbz2", "zst",
    "tzst", "iso", "udf", "img", "wim", "esd", "cab", "dmg", "vhd", "vhdx", "lzma", "lzh", "arj",
];

/// Return `true` if `ext` (with or without leading `.`) is in [`SUPPORTED_ARCHIVE_EXTS`].
pub fn is_supported_archive_ext(ext: &str) -> bool {
    let clean = ext.trim_start_matches('.').to_ascii_lowercase();
    SUPPORTED_ARCHIVE_EXTS.contains(&clean.as_str())
}

/// Return `true` if `path` has an extension listed in [`SUPPORTED_ARCHIVE_EXTS`].
pub fn is_supported_archive_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(is_supported_archive_ext)
}

/// Archive entry index inside the underlying engine (0-based).
pub type EntryId = u32;

/// Timestamp stored as Unix seconds (UTC), if available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileTime {
    pub unix_seconds: i64,
}

impl FileTime {
    /// Convert Windows FILETIME (100ns intervals since 1601-01-01) to Unix seconds.
    pub fn from_windows_filetime(ft: u64) -> Option<Self> {
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        if ft == 0 {
            return None;
        }
        let unix_100ns = ft as i128 - EPOCH_DIFF_100NS as i128;
        Some(Self {
            unix_seconds: (unix_100ns / 10_000_000) as i64,
        })
    }

    pub fn to_system_time(self) -> std::time::SystemTime {
        if self.unix_seconds >= 0 {
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(self.unix_seconds as u64)
        } else {
            std::time::UNIX_EPOCH
                - std::time::Duration::from_secs(self.unix_seconds.unsigned_abs())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub id: EntryId,
    /// Path decoded using UTF-8, Info-ZIP 0x7075, detected legacy encoding, or engine default.
    pub path: String,
    /// Raw path reported directly by the archive engine (kept for diagnostics/comparison).
    pub engine_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub pack_size: Option<u64>,
    pub mtime: Option<FileTime>,
    pub crc: Option<u32>,
    pub encrypted: bool,
    pub method: Option<String>,
    /// True if `path` came from legacy ZIP encoding detection override.
    pub encoding_overridden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveInfo {
    pub path: PathBuf,
    pub format_name: String,
    pub entry_count: u32,
    pub total_size: u64,
    pub total_pack_size: Option<u64>,
    pub detected_encoding: Option<String>,
    pub has_encrypted_entries: bool,
    pub header_encrypted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveFormatInfo {
    pub name: String,
    pub extensions: Vec<String>,
    pub can_update: bool,
}
