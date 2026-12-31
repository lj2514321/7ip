use std::path::{Component, Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SafetyError {
    #[error("empty path")]
    Empty,
    #[error("absolute path is not allowed: {0}")]
    Absolute(String),
    #[error("parent traversal '..' is not allowed: {0}")]
    ParentTraversal(String),
    #[error("windows drive/UNC prefix is not allowed: {0}")]
    DriveOrUnc(String),
    #[error("contains control character: {0}")]
    ControlChar(String),
}

/// Sanitize a relative archive entry path to prevent Zip Slip and invalid Windows path tricks.
///
/// # Errors
/// - `SafetyError::Empty` when `raw` is empty or normalizes to no path segments.
/// - `SafetyError::ControlChar` when containing `\0` or any byte below `0x20`.
/// - `SafetyError::Absolute` when starting with `/` or `\`.
/// - `SafetyError::DriveOrUnc` when containing a drive prefix (e.g. `C:`) or UNC/root component.
/// - `SafetyError::ParentTraversal` when any segment is `..`.
pub fn sanitize_archive_path(raw: &str) -> Result<PathBuf, SafetyError> {
    if raw.is_empty() {
        return Err(SafetyError::Empty);
    }
    if raw.chars().any(|c| c == '\0' || (c as u32) < 0x20) {
        return Err(SafetyError::ControlChar(raw.to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(SafetyError::Absolute(raw.to_string()));
    }
    // Check explicit Windows drive prefix like "C:" or "C:\foo"
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(SafetyError::DriveOrUnc(raw.to_string()));
    }

    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();

    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(SafetyError::ParentTraversal(raw.to_string()));
        }
        let p = Path::new(part);
        for comp in p.components() {
            match comp {
                Component::Normal(s) => clean.push(s),
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(SafetyError::ParentTraversal(raw.to_string()));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(SafetyError::DriveOrUnc(raw.to_string()));
                }
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(SafetyError::Empty);
    }
    Ok(clean)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DangerReason {
    ExecutableExtension(String),
    DoubleExtension { inner: String, outer: String },
    BidiOverrideControl,
}

const DANGEROUS_EXTS: &[&str] = &[
    "exe", "bat", "cmd", "ps1", "msi", "lnk", "scr", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "com", "pif", "reg", "dll", "jar",
];

const DECOY_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp4",
    "mp3", "zip", "rar", "7z",
];

/// Detect potentially risky archive entries before opening them directly.
///
/// Flags Unicode bidi override controls (`U+202E`, `U+202D`, `U+2066`, `U+2067`),
/// executable/script outer extensions, and decoy double extensions (e.g. `.pdf.exe`).
/// Returns an empty `Vec` when no risk indicators match.
pub fn is_dangerous_entry(path: &str) -> Vec<DangerReason> {
    let mut reasons = Vec::new();
    if path.contains('\u{202E}')
        || path.contains('\u{202D}')
        || path.contains('\u{2066}')
        || path.contains('\u{2067}')
    {
        reasons.push(DangerReason::BidiOverrideControl);
    }

    let file_name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .trim_end_matches([' ', '.']);

    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() >= 2 {
        let outer = parts.last().unwrap().to_ascii_lowercase();
        if DANGEROUS_EXTS.contains(&outer.as_str()) {
            reasons.push(DangerReason::ExecutableExtension(outer.clone()));
            if parts.len() >= 3 {
                let inner = parts[parts.len() - 2].to_ascii_lowercase();
                if DECOY_EXTS.contains(&inner.as_str()) {
                    reasons.push(DangerReason::DoubleExtension { inner, outer });
                }
            }
        }
    }

    reasons
}
