use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::model::ArchiveEntry;

const GENERIC_FOLDER_NAMES: &[&str] = &[
    "dist", "src", "build", "out", "output", "files", "release", "debug", "app", "data",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartExtractTarget {
    /// Extract directly into the destination folder (single root file or folder).
    Direct,
    /// Wrap inside a new folder named after the archive stem.
    WrapInFolder(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartExtractPlan {
    pub target: SmartExtractTarget,
    pub target_dir: PathBuf,
    pub top_level_items: Vec<String>,
    /// True if the archive has a single generic top-level directory name (e.g. `dist`, `src`).
    pub generic_single_folder_hint: Option<String>,
}

pub fn archive_stem(archive_path: &Path) -> String {
    let file_name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "extracted".to_string());

    let lower = file_name.to_ascii_lowercase();
    for suffix in [
        ".tar.gz",
        ".tar.xz",
        ".tar.bz2",
        ".tar.zst",
        ".7z.001",
        ".zip.001",
        ".rar.001",
    ] {
        if lower.ends_with(suffix) && file_name.len() > suffix.len() {
            return file_name[..file_name.len() - suffix.len()].to_string();
        }
    }

    if let Some(pos) = lower.rfind(".part") {
        let rest = &lower[pos + 5..];
        if let Some(dot) = rest.find('.') {
            if rest[..dot].chars().all(|c| c.is_ascii_digit()) {
                return file_name[..pos].to_string();
            }
        }
    }

    archive_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "extracted".to_string())
}

/// Compute the smart-extract destination strategy for an archive.
///
/// # Contracts
/// - `<= 1` distinct top-level entry extracts directly into `destination` (`SmartExtractTarget::Direct`),
///   emitting `generic_single_folder_hint` if the lone folder has a generic name such as `dist` or `src`.
/// - `>= 2` distinct top-level entries are wrapped inside `destination/<archive_stem>`.
pub fn plan_smart_extract(
    archive_path: &Path,
    destination: &Path,
    entries: &[ArchiveEntry],
) -> SmartExtractPlan {
    let mut top_level = BTreeSet::new();
    let mut single_is_dir = false;

    for entry in entries {
        let normalized = entry.path.replace('\\', "/");
        let first = normalized
            .trim_start_matches('/')
            .split('/')
            .find(|s| !s.is_empty() && *s != ".");
        if let Some(name) = first {
            if top_level.insert(name.to_string()) && top_level.len() == 1 {
                single_is_dir = entry.is_dir || normalized.trim_start_matches('/').contains('/');
            } else if top_level.len() == 1 && !single_is_dir {
                single_is_dir = entry.is_dir || normalized.trim_start_matches('/').contains('/');
            }
        }
    }

    let items: Vec<String> = top_level.into_iter().collect();
    let (target, target_dir, hint) = if items.len() <= 1 {
        let hint = if items.len() == 1
            && single_is_dir
            && GENERIC_FOLDER_NAMES.contains(&items[0].to_ascii_lowercase().as_str())
        {
            Some(items[0].clone())
        } else {
            None
        };
        (SmartExtractTarget::Direct, destination.to_path_buf(), hint)
    } else {
        let folder = archive_stem(archive_path);
        (
            SmartExtractTarget::WrapInFolder(folder.clone()),
            destination.join(folder),
            None,
        )
    };

    SmartExtractPlan {
        target,
        target_dir,
        top_level_items: items,
        generic_single_folder_hint: hint,
    }
}

/// Deduplicate multi-volume archive selections so only the primary first volume is queued.
///
/// Recognizes numeric splits (`.001`), split ZIP (`.z01` → `.zip`), and `.partN.rar` groups,
/// preferring the first volume path on disk when it exists.
pub fn deduplicate_volumes(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen_groups = BTreeSet::new();
    let mut result = Vec::new();

    for path in paths {
        let lower_name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let parent = path.parent().unwrap_or_else(|| Path::new(""));

        if let Some((group_key, primary_name)) = detect_volume_group(&lower_name) {
            let full_key = format!("{}|{}", parent.to_string_lossy().to_ascii_lowercase(), group_key);
            if seen_groups.insert(full_key) {
                let candidate = parent.join(&primary_name);
                if candidate.exists() {
                    result.push(candidate);
                } else {
                    result.push(path.clone());
                }
            }
        } else {
            result.push(path.clone());
        }
    }

    result
}

fn detect_volume_group(lower_name: &str) -> Option<(String, String)> {
    // e.g. archive.7z.001 / archive.7z.002 / archive.zip.001
    if let Some((base, ext)) = lower_name.rsplit_once('.') {
        if ext.len() == 3 && ext.chars().all(|c| c.is_ascii_digit()) {
            return Some((format!("num:{base}"), format!("{base}.001")));
        }
        // Split ZIP: .z01, .z02 ... primary is .zip
        if ext.starts_with('z')
            && ext.len() == 3
            && ext[1..].chars().all(|c| c.is_ascii_digit())
        {
            return Some((format!("zsplit:{base}"), format!("{base}.zip")));
        }
    }

    // e.g. archive.part1.rar / archive.part02.rar
    if let Some(pos) = lower_name.rfind(".part") {
        let after = &lower_name[pos + 5..];
        if let Some((digits, ext)) = after.split_once('.') {
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) && ext == "rar" {
                let base = &lower_name[..pos];
                let pad = digits.len();
                let first_num = format!("{:0width$}", 1, width = pad);
                return Some((
                    format!("partrar:{base}"),
                    format!("{base}.part{first_num}.rar"),
                ));
            }
        }
    }

    None
}
