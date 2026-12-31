use std::collections::HashMap;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::conflict::{ConflictAction, ConflictInfo};
use crate::model::{ArchiveEntry, ArchiveFormatInfo, ArchiveInfo, EntryId};
use crate::password::PasswordStage;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("engine library not found (searched: {searched:?})")]
    LibraryNotFound { searched: Vec<PathBuf> },
    #[error("failed to load engine library at {path}: {detail}")]
    LibraryLoadFailed { path: PathBuf, detail: String },
    #[error("unsupported archive format for {path}")]
    UnsupportedFormat { path: PathBuf },
    #[error("failed to open archive {path}: {detail}")]
    OpenFailed { path: PathBuf, detail: String },
    #[error("archive is password protected (stage: {stage:?})")]
    PasswordRequired { stage: PasswordStage },
    #[error("wrong password (stage: {stage:?})")]
    WrongPassword { stage: PasswordStage },
    #[error("operation cancelled by user")]
    Cancelled,
    #[error("unsafe archive entry path rejected: {detail}")]
    UnsafePath { detail: String },
    #[error("extraction failed with code {code}: {detail}")]
    ExtractFailed { code: i32, detail: String },
    #[error("compression failed: {detail}")]
    CompressFailed { detail: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("COM/ABI error (hr=0x{hr:08x}): {detail}")]
    ComError { hr: u32, detail: String },
}

pub type EngineResult<T> = Result<T, EngineError>;

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    Total {
        total_bytes: u64,
    },
    Update {
        completed_bytes: u64,
        total_bytes: u64,
        current_entry: Option<String>,
    },
}

/// Callback invoked on the worker thread. Return `false` to cancel the operation.
pub type ProgressCallback<'a> = &'a mut dyn FnMut(ProgressEvent) -> bool;

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub destination: PathBuf,
    /// Optional subset of entry IDs. `None` extracts all items.
    pub indices: Option<Vec<EntryId>>,
    /// If true, run integrity test without writing files.
    pub test_only: bool,
    /// Optional path overrides (e.g. decoded legacy ZIP filenames).
    pub path_overrides: HashMap<EntryId, String>,
    /// Optional password override (single password for direct calls).
    pub password: Option<String>,
    /// Optional default conflict action when no interactive resolver is provided.
    pub default_conflict_action: ConflictAction,
}

impl ExtractOptions {
    pub fn new(destination: impl Into<PathBuf>) -> Self {
        Self {
            destination: destination.into(),
            indices: None,
            test_only: false,
            path_overrides: HashMap::new(),
            password: None,
            default_conflict_action: ConflictAction::Overwrite,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExtractReport {
    pub extracted_files: u64,
    pub created_dirs: u64,
    pub skipped_files: u64,
    pub renamed_files: u64,
    pub bytes_written: u64,
    pub created_paths: Vec<PathBuf>,
    pub errors: Vec<String>,
}

/// Open archive handle bound to a specific engine backend and worker thread.
///
/// # Invariants
/// - Implementations wrapping `7z.dll` COM objects are thread-affine and must be used/dropped on the creating thread.
/// - Entry paths returned by [`ArchiveHandle::entries`] are normalized to `/` separators.
pub trait ArchiveHandle {
    /// Immutable archive metadata populated during `open`.
    fn info(&self) -> &ArchiveInfo;
    /// Slice of all archive entries indexed by 0-based `EntryId`.
    fn entries(&self) -> &[ArchiveEntry];
    /// Extract entries (or test archive integrity when `options.test_only` is `true`).
    ///
    /// # Contracts
    /// - Every output path is sanitized via `sanitize_archive_path` before creating streams.
    /// - Returning `false` from `on_progress` aborts extraction and yields `EngineError::Cancelled`.
    /// - `options.indices` are sorted and deduplicated; `None` extracts every entry.
    /// - Newly created paths are retained for post-cancel cleanup via [`ArchiveHandle::take_last_created_paths`].
    fn extract(
        &mut self,
        options: &ExtractOptions,
        on_progress: Option<ProgressCallback<'_>>,
        on_conflict: Option<&mut dyn FnMut(&ConflictInfo) -> ConflictAction>,
        on_password: Option<&mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> EngineResult<ExtractReport>;
    /// Extract a single entry directly into memory without touching disk.
    ///
    /// # Contracts
    /// - Output growth is strictly capped at `max_bytes`.
    fn extract_entry_to_memory(
        &mut self,
        entry_id: EntryId,
        max_bytes: u64,
        password: Option<&str>,
    ) -> EngineResult<Vec<u8>>;
    /// Drain paths created by the most recent `extract` call (useful for cleanup after cancel/error).
    ///
    /// Never includes pre-existing files in the destination directory.
    fn take_last_created_paths(&mut self) -> Vec<PathBuf> {
        Vec::new()
    }
}

/// Abstract archive backend capable of enumerating formats and opening archives.
pub trait ArchiveEngine {
    /// Formats reported by the underlying engine, including whether updates are supported.
    fn supported_formats(&self) -> &[ArchiveFormatInfo];
    /// Open an archive at `path`.
    ///
    /// # Contracts
    /// - For legacy ZIP archives, `encoding_override` accepts an `encoding_rs` label (e.g. `"gb18030"`).
    /// - If headers are encrypted and `on_password` returns `None`, returns `EngineError::PasswordRequired`.
    fn open(
        &self,
        path: &Path,
        encoding_override: Option<&str>,
        on_password: Option<&mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> EngineResult<Box<dyn ArchiveHandle>>;
}
