use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use zipp_core::conflict::{ConflictAction, ConflictInfo};
use zipp_core::engine::{
    ArchiveEngine, ArchiveHandle, EngineError, EngineResult, ExtractOptions, ExtractReport,
    ProgressCallback,
};
use zipp_core::model::{ArchiveEntry, ArchiveFormatInfo, ArchiveInfo, EntryId, FileTime};
use zipp_core::password::PasswordStage;
use zipp_core::zip_scan::scan_zip_entries;

use crate::callback::{
    op_res_is_wrong_password, ExtractCallback, MemoryExtractCallback, OpenCallback,
    SingleFileExtractCallback,
};
use crate::com::{
    InArchivePtr, PropVariant, E_ABORT, IID_IIN_ARCHIVE, KPID_CRC, KPID_ENCRYPTED, KPID_IS_DIR,
    KPID_METHOD, KPID_MTIME, KPID_PACK_SIZE, KPID_PATH, KPID_SIZE, S_OK,
};
use crate::loader::SevenZipLib;
use crate::stream::{InFileStream, MultiVolInStream};

const MAX_CHECK_START_POSITION: u64 = 4 * 1024 * 1024;
/// Probe header size (64 KiB covers ISO 9660 `0x8001`, UDF `0x8001/0x8801/0x9001`, and TAR `0x101`).
const HEADER_PROBE_LEN: usize = 65_536;
/// Maximum outer compressed archive size eligible for automatic compound `.tar.*` unwrapping.
pub const COMPOUND_MAX_OUTER_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum unwrapped inner `.tar` size eligible for automatic compound `.tar.*` unwrapping.
pub const COMPOUND_MAX_INNER_BYTES: u64 = 256 * 1024 * 1024;

static COMPOUND_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempBackingFile(PathBuf);

impl Drop for TempBackingFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Archive engine backed by dynamically loaded `7z.dll` / `7z.so`.
///
/// Handles created by [`SevenZipEngine::open`] are thread-affine COM wrappers and must
/// remain on the worker thread that created them.
pub struct SevenZipEngine {
    lib: Arc<SevenZipLib>,
    format_infos: Vec<ArchiveFormatInfo>,
}

impl SevenZipEngine {
    /// Load `7z.dll` / `7z.so` using the default absolute-path search order:
    /// `ZIPP_7Z_DLL` (if absolute) → `<exe_dir>/lib/7z.dll` → `<exe_dir>/7z.dll` → system 7-Zip path.
    pub fn load_default() -> EngineResult<Self> {
        let lib = Arc::new(SevenZipLib::load_default()?);
        let format_infos = lib.formats.iter().map(|f| f.info.clone()).collect();
        Ok(Self { lib, format_infos })
    }

    /// Load `7z.dll` / `7z.so` from an explicit path (resolved to absolute before loading).
    pub fn load_from_path(path: &Path) -> EngineResult<Self> {
        let lib = Arc::new(SevenZipLib::load_from_path(path)?);
        let format_infos = lib.formats.iter().map(|f| f.info.clone()).collect();
        Ok(Self { lib, format_infos })
    }

    /// Absolute path of the loaded `7z.dll` / `7z.so` library.
    pub fn dll_path(&self) -> &Path {
        &self.lib.dll_path
    }

    pub(crate) fn lib(&self) -> &SevenZipLib {
        &self.lib
    }
}

impl ArchiveEngine for SevenZipEngine {
    fn supported_formats(&self) -> &[ArchiveFormatInfo] {
        &self.format_infos
    }

    fn open(
        &self,
        path: &Path,
        encoding_override: Option<&str>,
        mut on_password: Option<&mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> EngineResult<Box<dyn ArchiveHandle>> {
        let numeric_split = detect_numeric_split_volumes(path)?;
        let (probe_path, volume_paths) = match numeric_split {
            Some((inner_path, vols)) => (inner_path, Some(vols)),
            None => (path.to_path_buf(), None),
        };

        let mut header = vec![0u8; HEADER_PROBE_LEN];
        let read_len = {
            let mut f = File::open(path)?;
            read_up_to(&mut f, &mut header)?
        };

        let candidates = self
            .lib
            .match_format_candidates(&probe_path, &header[..read_len]);
        if candidates.is_empty() {
            return Err(EngineError::UnsupportedFormat {
                path: path.to_path_buf(),
            });
        }

        let mut opened: Option<(InArchivePtr, String, bool)> = None;
        let mut last_hr: i32 = 0;
        let mut last_missing: Vec<String> = Vec::new();

        for format in candidates {
            let raw_archive = self.lib.create_object(&format.clsid, &IID_IIN_ARCHIVE)?;
            let archive = unsafe { InArchivePtr::from_raw(raw_archive.cast()) };

            let (in_stream_ptr, release_stream): (*mut std::ffi::c_void, unsafe fn(*mut std::ffi::c_void)) =
                if let Some(ref vols) = volume_paths {
                    let s = MultiVolInStream::open_volumes(vols)?;
                    unsafe fn rel_mvol(p: *mut std::ffi::c_void) {
                        let s = p.cast::<MultiVolInStream>();
                        let vtbl = (*s).vtbl;
                        ((*vtbl).base.base.release)(p);
                    }
                    (s.cast(), rel_mvol)
                } else {
                    let file = File::open(path)?;
                    let s = InFileStream::new(file);
                    unsafe fn rel_file(p: *mut std::ffi::c_void) {
                        let s = p.cast::<InFileStream>();
                        let vtbl = (*s).vtbl;
                        ((*vtbl).base.base.release)(p);
                    }
                    (s.cast(), rel_file)
                };

            let has_pw = on_password.is_some();
            let mut pw_fwd = |stage: PasswordStage| -> Option<String> {
                on_password.as_deref_mut().and_then(|cb| cb(stage))
            };
            let cb_opt: Option<&mut dyn FnMut(PasswordStage) -> Option<String>> = if has_pw {
                Some(&mut pw_fwd)
            } else {
                None
            };
            let open_cb = OpenCallback::new(path, cb_opt);

            let hr = unsafe {
                (archive.vtbl().open)(
                    archive.as_ptr(),
                    in_stream_ptr,
                    &MAX_CHECK_START_POSITION,
                    open_cb.cast(),
                )
            };

            let header_pw_requested = unsafe { (*open_cb).header_password_requested };
            let missing_volumes = unsafe { std::mem::take(&mut (*open_cb).missing_volumes) };
            unsafe {
                // Release our initial references (7z holds its own ref on in_stream while open).
                release_stream(in_stream_ptr);
                OpenCallback::release_raw(open_cb);
            }

            if hr == E_ABORT && header_pw_requested {
                return Err(EngineError::PasswordRequired {
                    stage: PasswordStage::OpenHeader,
                });
            }
            if hr == S_OK {
                opened = Some((archive, format.info.name.clone(), header_pw_requested));
                break;
            }
            if header_pw_requested {
                return Err(EngineError::WrongPassword {
                    stage: PasswordStage::OpenHeader,
                });
            }
            if !missing_volumes.is_empty() {
                last_missing = missing_volumes;
            }
            last_hr = hr;
        }

        let Some((archive, mut format_name, header_pw_requested)) = opened else {
            if !last_missing.is_empty() {
                return Err(EngineError::OpenFailed {
                    path: path.to_path_buf(),
                    detail: format!("分卷缺失：未找到 {}", last_missing.join(", ")),
                });
            }
            return Err(EngineError::OpenFailed {
                path: path.to_path_buf(),
                detail: format!("IInArchive::Open returned HRESULT 0x{:08x}", last_hr as u32),
            });
        };

        let (entries, total_size, total_pack_size, has_encrypted_entries, detected_encoding, zip_overrides) =
            read_archive_entries(
                &archive,
                &probe_path,
                &format_name,
                volume_paths.is_none(),
                encoding_override,
            )?;

        // Transparently unwrap compound single-stream `.tar.gz`/`.tar.xz`/`.tar.bz2`/`.tar.zst` archives.
        if is_single_stream_format(&format_name)
            && entries.len() == 1
            && !entries[0].is_dir
            && is_compound_tar_candidate(&probe_path, &entries[0].path)
        {
            let outer_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let declared_inner = entries[0].size;
            if outer_bytes <= COMPOUND_MAX_OUTER_BYTES
                && (declared_inner == 0 || declared_inner <= COMPOUND_MAX_INNER_BYTES)
            {
                if let Some(unwrapped) =
                    self.try_unwrap_compound_tar(path, &format_name, &archive, entries[0].id)
                {
                    return Ok(Box::new(unwrapped));
                }
            } else {
                format_name = format!("{format_name} (大文件未自动穿透)");
            }
        }

        let info = ArchiveInfo {
            path: path.to_path_buf(),
            format_name,
            entry_count: entries.len() as u32,
            total_size,
            total_pack_size,
            detected_encoding,
            has_encrypted_entries,
            header_encrypted: header_pw_requested,
        };

        Ok(Box::new(SevenZipArchive {
            _lib: Arc::clone(&self.lib),
            archive,
            _temp_backing_file: None,
            info,
            entries,
            default_zip_overrides: zip_overrides,
            last_created_paths: Vec::new(),
        }))
    }
}

impl SevenZipEngine {
    fn try_unwrap_compound_tar(
        &self,
        original_path: &Path,
        outer_format_name: &str,
        outer_archive: &InArchivePtr,
        inner_entry_id: EntryId,
    ) -> Option<SevenZipArchive> {
        let tar_fmt = self
            .lib
            .formats
            .iter()
            .find(|f| f.info.name.eq_ignore_ascii_case("tar"))?;

        let temp_dir = std::env::temp_dir().join("7ip-compound");
        std::fs::create_dir_all(&temp_dir).ok()?;
        let seq = COMPOUND_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_tar = temp_dir.join(format!("{}-{seq}.tar", std::process::id()));

        let idx = [inner_entry_id];
        let cb = SingleFileExtractCallback::new(
            inner_entry_id,
            temp_tar.clone(),
            COMPOUND_MAX_INNER_BYTES,
        );
        let hr = unsafe {
            (outer_archive.vtbl().extract)(
                outer_archive.as_ptr(),
                idx.as_ptr(),
                1,
                0,
                cb.cast(),
            )
        };
        let (exceeded, op_err) = SingleFileExtractCallback::finalize(cb);
        if hr != S_OK || exceeded || op_err.is_some() {
            let _ = std::fs::remove_file(&temp_tar);
            return None;
        }

        let raw_tar = self.lib.create_object(&tar_fmt.clsid, &IID_IIN_ARCHIVE).ok()?;
        let tar_archive = unsafe { InArchivePtr::from_raw(raw_tar.cast()) };
        let tar_file = match File::open(&temp_tar) {
            Ok(f) => f,
            Err(_) => {
                let _ = std::fs::remove_file(&temp_tar);
                return None;
            }
        };
        let in_stream = InFileStream::new(tar_file);
        let open_cb = OpenCallback::new(&temp_tar, None);
        let open_hr = unsafe {
            (tar_archive.vtbl().open)(
                tar_archive.as_ptr(),
                in_stream.cast(),
                &MAX_CHECK_START_POSITION,
                open_cb.cast(),
            )
        };
        unsafe {
            let vtbl = (*in_stream).vtbl;
            ((*vtbl).base.base.release)(in_stream.cast());
            OpenCallback::release_raw(open_cb);
        }
        if open_hr != S_OK {
            drop(tar_archive);
            let _ = std::fs::remove_file(&temp_tar);
            return None;
        }

        let Ok((entries, total_size, total_pack_size, has_encrypted_entries, detected_encoding, zip_overrides)) =
            read_archive_entries(&tar_archive, &temp_tar, "tar", false, None)
        else {
            drop(tar_archive);
            let _ = std::fs::remove_file(&temp_tar);
            return None;
        };

        let info = ArchiveInfo {
            path: original_path.to_path_buf(),
            format_name: format!("{outer_format_name}+tar"),
            entry_count: entries.len() as u32,
            total_size,
            total_pack_size,
            detected_encoding,
            has_encrypted_entries,
            header_encrypted: false,
        };

        Some(SevenZipArchive {
            _lib: Arc::clone(&self.lib),
            archive: tar_archive,
            _temp_backing_file: Some(TempBackingFile(temp_tar)),
            info,
            entries,
            default_zip_overrides: zip_overrides,
            last_created_paths: Vec::new(),
        })
    }
}

/// Open `7z.dll` `IInArchive` handle (thread-affine; closes and releases on drop).
pub struct SevenZipArchive {
    _lib: Arc<SevenZipLib>,
    /// IMPORTANT: declared before `_temp_backing_file` so COM handle closes before temp `.tar` removal.
    archive: InArchivePtr,
    _temp_backing_file: Option<TempBackingFile>,
    info: ArchiveInfo,
    entries: Vec<ArchiveEntry>,
    default_zip_overrides: HashMap<EntryId, String>,
    last_created_paths: Vec<std::path::PathBuf>,
}

impl SevenZipArchive {
    /// Query `(prop_id, name, vartype)` tuples reported by `IInArchive::GetPropertyInfo` (for diagnostics).
    pub fn dump_item_properties(&self) -> Vec<(u32, String, u16)> {
        let mut num_props = 0u32;
        let hr = unsafe { (self.archive.vtbl().get_number_of_properties)(self.archive.as_ptr(), &mut num_props) };
        if hr != S_OK {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in 0..num_props {
            let mut name_bstr: crate::com::Bstr = std::ptr::null_mut();
            let mut prop_id = 0u32;
            let mut vt = 0u16;
            let hr = unsafe {
                (self.archive.vtbl().get_property_info)(
                    self.archive.as_ptr(),
                    i,
                    &mut name_bstr,
                    &mut prop_id,
                    &mut vt,
                )
            };
            if hr == S_OK {
                let name = unsafe { crate::com::bstr_to_string(name_bstr) }.unwrap_or_default();
                unsafe { crate::com::free_bstr(name_bstr) };
                out.push((prop_id, name, vt));
            }
        }
        out
    }
}

impl ArchiveHandle for SevenZipArchive {
    fn info(&self) -> &ArchiveInfo {
        &self.info
    }

    fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    fn extract(
        &mut self,
        options: &ExtractOptions,
        on_progress: Option<ProgressCallback<'_>>,
        on_conflict: Option<&mut dyn FnMut(&ConflictInfo) -> ConflictAction>,
        on_password: Option<&mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> EngineResult<ExtractReport> {
        let mut merged_opts = options.clone();
        for (k, v) in &self.default_zip_overrides {
            merged_opts
                .path_overrides
                .entry(*k)
                .or_insert_with(|| v.clone());
        }

        if !merged_opts.test_only {
            std::fs::create_dir_all(&merged_opts.destination)?;
        }

        let mut sorted_indices: Option<Vec<u32>> = merged_opts.indices.clone();
        if let Some(ref mut v) = sorted_indices {
            v.sort_unstable();
            v.dedup();
        }
        let (indices_ptr, num_items) = match &sorted_indices {
            Some(v) => (v.as_ptr(), v.len() as u32),
            None => (std::ptr::null(), u32::MAX),
        };

        let cb = ExtractCallback::new(
            &self.entries,
            &merged_opts,
            on_progress,
            on_conflict,
            on_password,
        );

        let hr = unsafe {
            (self.archive.vtbl().extract)(
                self.archive.as_ptr(),
                indices_ptr,
                num_items,
                if merged_opts.test_only { 1 } else { 0 },
                cb.cast(),
            )
        };

        let (report, cancelled, unsafe_err, pw_req, op_err) = ExtractCallback::finalize(cb);
        self.last_created_paths = report.created_paths.clone();

        if let Some(detail) = unsafe_err {
            return Err(EngineError::UnsafePath { detail });
        }
        if cancelled || hr == E_ABORT {
            if pw_req && !cancelled {
                return Err(EngineError::PasswordRequired {
                    stage: PasswordStage::ExtractContent,
                });
            }
            return Err(EngineError::Cancelled);
        }
        if let Some((code, detail)) = op_err {
            if op_res_is_wrong_password(code, pw_req) {
                return Err(EngineError::WrongPassword {
                    stage: PasswordStage::ExtractContent,
                });
            }
            return Err(EngineError::ExtractFailed { code, detail });
        }
        if hr != S_OK {
            return Err(EngineError::ComError {
                hr: hr as u32,
                detail: "IInArchive::Extract failed".to_string(),
            });
        }

        Ok(report)
    }

    fn extract_entry_to_memory(
        &mut self,
        entry_id: EntryId,
        max_bytes: u64,
        password: Option<&str>,
    ) -> EngineResult<Vec<u8>> {
        let idx = [entry_id];
        let cb = MemoryExtractCallback::new(entry_id, max_bytes, password.map(str::to_string));

        let hr = unsafe {
            (self.archive.vtbl().extract)(self.archive.as_ptr(), idx.as_ptr(), 1, 0, cb.cast())
        };

        let (data, op_err) = MemoryExtractCallback::finalize(cb);

        if hr == E_ABORT {
            return Err(EngineError::Cancelled);
        }
        if let Some((code, detail)) = op_err {
            if op_res_is_wrong_password(code, password.is_some()) {
                return Err(EngineError::WrongPassword {
                    stage: PasswordStage::ExtractContent,
                });
            }
            return Err(EngineError::ExtractFailed { code, detail });
        }
        if hr != S_OK {
            return Err(EngineError::ComError {
                hr: hr as u32,
                detail: "memory Extract failed".to_string(),
            });
        }

        Ok(data)
    }

    fn take_last_created_paths(&mut self) -> Vec<std::path::PathBuf> {
        std::mem::take(&mut self.last_created_paths)
    }
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn is_single_stream_format(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "gzip" | "xz" | "bzip2" | "zstd"
    )
}

fn is_compound_tar_candidate(outer_path: &Path, inner_entry_path: &str) -> bool {
    let outer_lower = outer_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let compound_ext = [
        ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tbz", ".tar.zst", ".tzst",
    ]
    .iter()
    .any(|suf| outer_lower.ends_with(suf));
    compound_ext || inner_entry_path.to_ascii_lowercase().ends_with(".tar")
}

/// Detect `.001/.002/...` split volumes and validate sequence continuity.
fn detect_numeric_split_volumes(path: &Path) -> EngineResult<Option<(PathBuf, Vec<PathBuf>)>> {
    let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
        return Ok(None);
    };
    let Some((base, ext)) = file_name.rsplit_once('.') else {
        return Ok(None);
    };
    if !ext.eq_ignore_ascii_case("001") || base.is_empty() {
        return Ok(None);
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut vols = vec![path.to_path_buf()];
    let mut next_idx: u32 = 2;
    loop {
        let candidate = parent.join(format!("{base}.{next_idx:03}"));
        if candidate.is_file() {
            vols.push(candidate);
            next_idx += 1;
            if next_idx > 999 {
                break;
            }
        } else {
            // Look ahead a few indices to detect missing intermediate volume.
            for probe in (next_idx + 1)..=(next_idx + 5).min(999) {
                if parent.join(format!("{base}.{probe:03}")).is_file() {
                    return Err(EngineError::OpenFailed {
                        path: path.to_path_buf(),
                        detail: format!("分卷不完整：缺少 {base}.{next_idx:03}"),
                    });
                }
            }
            break;
        }
    }

    if vols.len() == 1 {
        // Single `.001` file: still strip `.001` so inner extension (e.g. `.7z`) is matched properly.
        return Ok(Some((parent.join(base), vols)));
    }
    Ok(Some((parent.join(base), vols)))
}

#[allow(clippy::type_complexity)]
fn read_archive_entries(
    archive: &InArchivePtr,
    path: &Path,
    format_name: &str,
    allow_zip_scan: bool,
    encoding_override: Option<&str>,
) -> EngineResult<(
    Vec<ArchiveEntry>,
    u64,
    Option<u64>,
    bool,
    Option<String>,
    HashMap<EntryId, String>,
)> {
    let mut num_items = 0u32;
    let hr = unsafe { (archive.vtbl().get_number_of_items)(archive.as_ptr(), &mut num_items) };
    if hr != S_OK {
        return Err(EngineError::ComError {
            hr: hr as u32,
            detail: "GetNumberOfItems failed".to_string(),
        });
    }

    let is_zip = format_name.eq_ignore_ascii_case("zip");
    let zip_scan = if is_zip && allow_zip_scan {
        Some(scan_zip_entries(path, encoding_override))
    } else {
        None
    };

    let mut entries = Vec::with_capacity(num_items as usize);
    let mut total_size = 0u64;
    let mut total_pack_size = 0u64;
    let mut has_pack_size = false;
    let mut has_encrypted_entries = false;
    let mut zip_overrides = HashMap::new();

    for id in 0..num_items {
        let engine_path = get_string_prop(archive, id, KPID_PATH).unwrap_or_default();
        let is_dir = get_bool_prop(archive, id, KPID_IS_DIR).unwrap_or(false);
        let size = get_u64_prop(archive, id, KPID_SIZE).unwrap_or(0);
        let pack_size = get_u64_prop(archive, id, KPID_PACK_SIZE);
        let mtime = get_filetime_prop(archive, id, KPID_MTIME);
        let crc = get_u32_prop(archive, id, KPID_CRC);
        let encrypted = get_bool_prop(archive, id, KPID_ENCRYPTED).unwrap_or(false);
        let method = get_string_prop(archive, id, KPID_METHOD);

        let (path_str, overridden) = if let Some(scan) = &zip_scan {
            if let Some(decoded) = scan.decoded_overrides.get(&id) {
                zip_overrides.insert(id, decoded.clone());
                (decoded.replace('\\', "/"), true)
            } else {
                (engine_path.replace('\\', "/"), false)
            }
        } else {
            (engine_path.replace('\\', "/"), false)
        };

        if !is_dir {
            total_size = total_size.saturating_add(size);
        }
        if let Some(ps) = pack_size {
            has_pack_size = true;
            total_pack_size = total_pack_size.saturating_add(ps);
        }
        if encrypted {
            has_encrypted_entries = true;
        }

        entries.push(ArchiveEntry {
            id,
            path: path_str,
            engine_path,
            is_dir,
            size,
            pack_size,
            mtime,
            crc,
            encrypted,
            method,
            encoding_overridden: overridden,
        });
    }

    let detected_encoding = zip_scan.as_ref().and_then(|s| s.encoding_name());
    let pack_opt = if has_pack_size {
        Some(total_pack_size)
    } else {
        None
    };
    Ok((
        entries,
        total_size,
        pack_opt,
        has_encrypted_entries,
        detected_encoding,
        zip_overrides,
    ))
}

fn get_string_prop(archive: &InArchivePtr, id: EntryId, prop_id: u32) -> Option<String> {
    let mut pv = PropVariant::empty();
    let hr = unsafe { (archive.vtbl().get_property)(archive.as_ptr(), id, prop_id, &mut pv) };
    if hr == S_OK {
        pv.as_string()
    } else {
        None
    }
}

fn get_bool_prop(archive: &InArchivePtr, id: EntryId, prop_id: u32) -> Option<bool> {
    let mut pv = PropVariant::empty();
    let hr = unsafe { (archive.vtbl().get_property)(archive.as_ptr(), id, prop_id, &mut pv) };
    if hr == S_OK {
        pv.as_bool()
    } else {
        None
    }
}

fn get_u64_prop(archive: &InArchivePtr, id: EntryId, prop_id: u32) -> Option<u64> {
    let mut pv = PropVariant::empty();
    let hr = unsafe { (archive.vtbl().get_property)(archive.as_ptr(), id, prop_id, &mut pv) };
    if hr == S_OK {
        pv.as_u64()
    } else {
        None
    }
}

fn get_u32_prop(archive: &InArchivePtr, id: EntryId, prop_id: u32) -> Option<u32> {
    let mut pv = PropVariant::empty();
    let hr = unsafe { (archive.vtbl().get_property)(archive.as_ptr(), id, prop_id, &mut pv) };
    if hr == S_OK {
        pv.as_u32()
    } else {
        None
    }
}

fn get_filetime_prop(archive: &InArchivePtr, id: EntryId, prop_id: u32) -> Option<FileTime> {
    let mut pv = PropVariant::empty();
    let hr = unsafe { (archive.vtbl().get_property)(archive.as_ptr(), id, prop_id, &mut pv) };
    if hr == S_OK {
        pv.as_filetime_u64().and_then(FileTime::from_windows_filetime)
    } else {
        None
    }
}
