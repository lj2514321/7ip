use std::path::{Path, PathBuf};

use crate::model::FileTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictAction {
    Prompt,
    Overwrite,
    OverwriteIfOlder,
    Skip,
    AutoRename,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictDecision {
    pub action: ConflictAction,
    pub apply_to_all: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    pub destination_path: PathBuf,
    pub existing_size: u64,
    pub existing_mtime: Option<FileTime>,
    pub incoming_size: u64,
    pub incoming_mtime: Option<FileTime>,
}

/// Strategy callback invoked before opening an output stream when a destination file already exists.
pub trait ConflictResolver {
    /// Decide how to handle a colliding destination file and whether to reuse the decision.
    fn resolve(&mut self, info: &ConflictInfo) -> ConflictDecision;
}

/// Produce a non-colliding sibling path like `name (2).ext`.
///
/// Returns `path` unchanged if it does not currently exist on disk.
/// Probes indices `2..=10_000` before falling back to `stem (copy).ext`.
pub fn auto_rename_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for index in 2u32..=10_000 {
        let candidate = parent.join(format!("{stem} ({index}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem} (copy){ext}"))
}
