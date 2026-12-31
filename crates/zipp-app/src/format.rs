use std::collections::BTreeMap;

use chrono::{DateTime, Local, TimeZone};
use zipp_core::safety::{is_dangerous_entry, DangerReason};
use zipp_core::{ArchiveEntry, EntryId, FileTime};

pub const MAX_TEXT_PREVIEW_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_IMAGE_PREVIEW_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DisplayItem {
    pub id: Option<EntryId>,
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub is_parent: bool,
    pub size: u64,
    pub pack_size: Option<u64>,
    pub mtime: Option<FileTime>,
    pub encrypted: bool,
    pub dangerous: bool,
    pub encoding_overridden: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewKind {
    Text,
    Image,
    Other,
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut unit = 0usize;
    while val >= 1024.0 && unit < UNITS.len() - 1 {
        val /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if val >= 100.0 {
        format!("{val:.0} {}", UNITS[unit])
    } else {
        format!("{val:.1} {}", UNITS[unit])
    }
}

pub fn format_time(ft: Option<FileTime>) -> String {
    let Some(ft) = ft else {
        return "—".to_string();
    };
    let dt: Option<DateTime<Local>> = Local.timestamp_opt(ft.unix_seconds, 0).single();
    dt.map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "—".to_string())
}

pub fn encoding_from_combo_index(idx: i32) -> Option<&'static str> {
    match idx {
        1 => Some("utf-8"),
        2 => Some("gb18030"),
        3 => Some("big5"),
        4 => Some("shift_jis"),
        5 => Some("euc-kr"),
        _ => None,
    }
}

pub fn preview_kind_for_path(path: &str) -> PreviewKind {
    let ext = path
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp"
    ) {
        return PreviewKind::Image;
    }
    if matches!(
        ext.as_str(),
        "txt"
            | "md"
            | "markdown"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "xml"
            | "html"
            | "htm"
            | "css"
            | "js"
            | "ts"
            | "rs"
            | "py"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "go"
            | "java"
            | "kt"
            | "sh"
            | "ps1"
            | "bat"
            | "ini"
            | "cfg"
            | "conf"
            | "log"
            | "csv"
            | "sql"
            | "slint"
            | "gitignore"
            | "env"
    ) {
        return PreviewKind::Text;
    }
    PreviewKind::Other
}

pub fn icon_kind_for_item(item: &DisplayItem) -> &'static str {
    if item.is_parent {
        return "parent";
    }
    if item.is_dir {
        return "folder";
    }
    if item.dangerous {
        return "danger";
    }
    if is_nested_archive(&item.name) {
        return "archive";
    }
    match preview_kind_for_path(&item.name) {
        PreviewKind::Image => "image",
        PreviewKind::Text => "text",
        PreviewKind::Other => "file",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Size,
    PackSize,
    MTime,
}

impl SortColumn {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => SortColumn::Size,
            2 => SortColumn::PackSize,
            3 => SortColumn::MTime,
            _ => SortColumn::Name,
        }
    }
}

pub fn sort_display_items(items: &mut [DisplayItem], column: SortColumn, ascending: bool) {
    items.sort_by(|a, b| {
        // Keep parent entry `..` pinned at top, and directories above files.
        match (a.is_parent, b.is_parent) {
            (true, false) => return std::cmp::Ordering::Less,
            (false, true) => return std::cmp::Ordering::Greater,
            _ => {}
        }
        if a.is_dir != b.is_dir {
            return b.is_dir.cmp(&a.is_dir);
        }
        let ord = match column {
            SortColumn::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            SortColumn::Size => a
                .size
                .cmp(&b.size)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
            SortColumn::PackSize => a
                .pack_size
                .unwrap_or(0)
                .cmp(&b.pack_size.unwrap_or(0))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
            SortColumn::MTime => a
                .mtime
                .cmp(&b.mtime)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
        };
        if ascending {
            ord
        } else {
            ord.reverse()
        }
    });
}

pub fn encoding_display_label(idx: i32, detected: Option<&str>) -> String {
    match idx {
        1 => "UTF-8".to_string(),
        2 => "GB18030".to_string(),
        3 => "Big5".to_string(),
        4 => "Shift-JIS".to_string(),
        5 => "EUC-KR".to_string(),
        _ => detected.unwrap_or("自动").to_string(),
    }
}

pub fn format_danger_reasons(path: &str) -> Option<String> {
    let reasons = is_dangerous_entry(path);
    if reasons.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for r in reasons {
        match r {
            DangerReason::ExecutableExtension(ext) => {
                parts.push(format!("检测到可执行/脚本扩展名（.{ext}）"))
            }
            DangerReason::DoubleExtension { inner, outer } => {
                parts.push(format!("检测到双扩展名伪装（.{inner}.{outer}）"))
            }
            DangerReason::BidiOverrideControl => {
                parts.push("检测到 Unicode 反向控制字符伪装（可能隐藏真实后缀）".to_string())
            }
        }
    }
    parts.push("建议先完整解压到独立文件夹，确认来源安全后再运行。".to_string());
    Some(parts.join("\n"))
}

pub fn build_breadcrumbs(archive_name: &str, current_dir: &str) -> Vec<(String, String)> {
    let mut crumbs = vec![(archive_name.to_string(), String::new())];
    let trimmed = current_dir.trim_matches('/');
    if trimmed.is_empty() {
        return crumbs;
    }
    let mut acc = String::new();
    for part in trimmed.split('/').filter(|p| !p.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(part);
        crumbs.push((part.to_string(), acc.clone()));
    }
    crumbs
}

/// Build the visible row list for a directory view or flat global search.
pub fn build_display_items(
    entries: &[ArchiveEntry],
    current_dir: &str,
    search_query: &str,
) -> Vec<DisplayItem> {
    let query = search_query.trim().to_ascii_lowercase();
    if !query.is_empty() {
        let mut matches: Vec<DisplayItem> = entries
            .iter()
            .filter(|e| e.path.to_ascii_lowercase().contains(&query))
            .map(|e| DisplayItem {
                id: Some(e.id),
                name: e.path.clone(),
                full_path: e.path.clone(),
                is_dir: e.is_dir,
                is_parent: false,
                size: e.size,
                pack_size: e.pack_size,
                mtime: e.mtime,
                encrypted: e.encrypted,
                dangerous: !e.is_dir && !is_dangerous_entry(&e.path).is_empty(),
                encoding_overridden: e.encoding_overridden,
            })
            .collect();
        matches.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        return matches;
    }

    let norm_dir = current_dir.trim_matches('/');
    let prefix = if norm_dir.is_empty() {
        String::new()
    } else {
        format!("{norm_dir}/")
    };

    let mut dirs: BTreeMap<String, DisplayItem> = BTreeMap::new();
    let mut files: Vec<DisplayItem> = Vec::new();

    for e in entries {
        let clean = e.path.trim_matches('/');
        if clean.is_empty() {
            continue;
        }
        let rel = if prefix.is_empty() {
            clean
        } else if let Some(rest) = clean.strip_prefix(&prefix) {
            rest
        } else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }

        if let Some((first, _rest)) = rel.split_once('/') {
            let full = if prefix.is_empty() {
                first.to_string()
            } else {
                format!("{prefix}{first}")
            };
            dirs.entry(first.to_ascii_lowercase()).or_insert_with(|| DisplayItem {
                id: None,
                name: first.to_string(),
                full_path: full,
                is_dir: true,
                is_parent: false,
                size: 0,
                pack_size: None,
                mtime: e.mtime,
                encrypted: false,
                dangerous: false,
                encoding_overridden: e.encoding_overridden,
            });
        } else if e.is_dir {
            let key = rel.to_ascii_lowercase();
            dirs.entry(key)
                .and_modify(|item| {
                    item.id = Some(e.id);
                    item.mtime = e.mtime.or(item.mtime);
                    item.encrypted |= e.encrypted;
                    item.encoding_overridden |= e.encoding_overridden;
                })
                .or_insert_with(|| DisplayItem {
                    id: Some(e.id),
                    name: rel.to_string(),
                    full_path: clean.to_string(),
                    is_dir: true,
                    is_parent: false,
                    size: 0,
                    pack_size: None,
                    mtime: e.mtime,
                    encrypted: e.encrypted,
                    dangerous: false,
                    encoding_overridden: e.encoding_overridden,
                });
        } else {
            files.push(DisplayItem {
                id: Some(e.id),
                name: rel.to_string(),
                full_path: clean.to_string(),
                is_dir: false,
                is_parent: false,
                size: e.size,
                pack_size: e.pack_size,
                mtime: e.mtime,
                encrypted: e.encrypted,
                dangerous: !is_dangerous_entry(clean).is_empty(),
                encoding_overridden: e.encoding_overridden,
            });
        }
    }

    let mut out = Vec::new();
    if !norm_dir.is_empty() {
        let parent = norm_dir
            .rsplit_once('/')
            .map(|(p, _)| p.to_string())
            .unwrap_or_default();
        out.push(DisplayItem {
            id: None,
            name: "..".to_string(),
            full_path: parent,
            is_dir: true,
            is_parent: true,
            size: 0,
            pack_size: None,
            mtime: None,
            encrypted: false,
            dangerous: false,
            encoding_overridden: false,
        });
    }

    out.extend(dirs.into_values());
    files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out.extend(files);
    out
}

pub fn is_nested_archive(path: &str) -> bool {
    let ext = path
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "zip" | "7z" | "rar" | "tar" | "gz" | "xz" | "bz2" | "zst" | "iso"
    )
}
