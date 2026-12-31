use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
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
};
use crate::com::{
    InArchivePtr, PropVariant, E_ABORT, IID_IIN_ARCHIVE, KPID_CRC, KPID_ENCRYPTED, KPID_IS_DIR,
    KPID_METHOD, KPID_MTIME, KPID_PACK_SIZE, KPID_PATH, KPID_SIZE, S_FALSE, S_OK,
};
use crate::loader::SevenZipLib;
use crate::stream::InFileStream;

const MAX_CHECK_START_POSITION: u64 = 4 * 1024 * 1024;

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
        on_password: Option<&mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> EngineResult<Box<dyn ArchiveHandle>> {
        let mut header = [0u8; 512];
        let read_len = {
            let mut f = File::open(path)?;
            f.read(&mut header)?
        };

        let format = self
            .lib
            .match_format(path, &header[..read_len])
            .ok_or_else(|| EngineError::UnsupportedFormat {
                path: path.to_path_buf(),
            })?;

        let raw_archive = self.lib.create_object(&format.clsid, &IID_IIN_ARCHIVE)?;
        let archive = unsafe { InArchivePtr::from_raw(raw_archive.cast()) };

        let file = File::open(path)?;
        let in_stream = InFileStream::new(file);
        let open_cb = OpenCallback::new(on_password);

        let hr = unsafe {
            (archive.vtbl().open)(
                archive.as_ptr(),
                in_stream.cast(),
                &MAX_CHECK_START_POSITION,
                open_cb.cast(),
            )
        };

        let header_pw_requested = unsafe { (*open_cb).header_password_requested };
        unsafe {
            // Release our initial references (7z holds its own ref on in_stream while open).
            let vtbl = (*in_stream).vtbl;
            ((*vtbl).base.base.release)(in_stream.cast());
            OpenCallback::release_raw(open_cb);
        }

        if hr == E_ABORT && header_pw_requested {
            return Err(EngineError::PasswordRequired {
                stage: PasswordStage::OpenHeader,
            });
        }
        if hr == S_FALSE || hr != S_OK {
            if header_pw_requested {
                return Err(EngineError::WrongPassword {
                    stage: PasswordStage::OpenHeader,
                });
            }
            return Err(EngineError::OpenFailed {
                path: path.to_path_buf(),
                detail: format!("IInArchive::Open returned HRESULT 0x{:08x}", hr as u32),
            });
        }

        let mut num_items = 0u32;
        let hr = unsafe { (archive.vtbl().get_number_of_items)(archive.as_ptr(), &mut num_items) };
        if hr != S_OK {
            return Err(EngineError::ComError {
                hr: hr as u32,
                detail: "GetNumberOfItems failed".to_string(),
            });
        }

        let is_zip = format.info.name.eq_ignore_ascii_case("zip");
        let zip_scan = if is_zip {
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
            let engine_path = get_string_prop(&archive, id, KPID_PATH).unwrap_or_default();
            let is_dir = get_bool_prop(&archive, id, KPID_IS_DIR).unwrap_or(false);
            let size = get_u64_prop(&archive, id, KPID_SIZE).unwrap_or(0);
            let pack_size = get_u64_prop(&archive, id, KPID_PACK_SIZE);
            let mtime = get_filetime_prop(&archive, id, KPID_MTIME);
            let crc = get_u32_prop(&archive, id, KPID_CRC);
            let encrypted = get_bool_prop(&archive, id, KPID_ENCRYPTED).unwrap_or(false);
            let method = get_string_prop(&archive, id, KPID_METHOD);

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
        let info = ArchiveInfo {
            path: path.to_path_buf(),
            format_name: format.info.name.clone(),
            entry_count: num_items,
            total_size,
            total_pack_size: if has_pack_size {
                Some(total_pack_size)
            } else {
                None
            },
            detected_encoding,
            has_encrypted_entries,
            header_encrypted: header_pw_requested,
        };

        Ok(Box::new(SevenZipArchive {
            _lib: Arc::clone(&self.lib),
            archive,
            info,
            entries,
            default_zip_overrides: zip_overrides,
            last_created_paths: Vec::new(),
        }))
    }
}

/// Open `7z.dll` `IInArchive` handle (thread-affine; closes and releases on drop).
pub struct SevenZipArchive {
    _lib: Arc<SevenZipLib>,
    archive: InArchivePtr,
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
