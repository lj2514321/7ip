pub mod compress;
pub mod conflict;
pub mod engine;
pub mod model;
pub mod password;
pub mod safety;
pub mod smart_extract;
pub mod zip_scan;

pub use compress::{
    builtin_presets, collect_compress_items, glob_match, load_custom_presets, save_custom_presets,
    CompressFormat, CompressOptions, CompressPlan, CompressPreset, CompressReport, FilterRules,
    SourceItem, ZipEncryption,
};
pub use conflict::{
    auto_rename_path, ConflictAction, ConflictDecision, ConflictInfo, ConflictResolver,
};
pub use engine::{
    ArchiveEngine, ArchiveHandle, EngineError, EngineResult, ExtractOptions, ExtractReport,
    ProgressCallback, ProgressEvent,
};
pub use model::{
    is_supported_archive_ext, is_supported_archive_path, ArchiveEntry, ArchiveFormatInfo,
    ArchiveInfo, EntryId, FileTime, SUPPORTED_ARCHIVE_EXTS,
};
pub use password::{PasswordAttempt, PasswordPrompt, PasswordStage, PasswordStateMachine};
pub use safety::{is_dangerous_entry, sanitize_archive_path, DangerReason, SafetyError};
pub use smart_extract::{
    deduplicate_volumes, plan_smart_extract, SmartExtractPlan, SmartExtractTarget,
};
pub use zip_scan::{
    decode_with_encoding, scan_zip_entries, ZipEntryRaw, ZipScanResult, ZipScanWarning,
};
