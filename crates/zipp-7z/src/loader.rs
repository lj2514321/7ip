use std::ffi::c_void;
use std::path::{Path, PathBuf};

use libloading::{Library, Symbol};
use zipp_core::engine::{EngineError, EngineResult};
use zipp_core::model::ArchiveFormatInfo;

use crate::com::{
    Guid, HResult, PropVariant, HANDLER_PROP_CLASS_ID, HANDLER_PROP_EXTENSION,
    HANDLER_PROP_MULTI_SIGNATURE, HANDLER_PROP_NAME, HANDLER_PROP_SIGNATURE,
    HANDLER_PROP_SIGNATURE_OFFSET, HANDLER_PROP_UPDATE, S_OK,
};

pub type CreateObjectFn =
    unsafe extern "system" fn(clsid: *const Guid, iid: *const Guid, out_object: *mut *mut c_void) -> HResult;
pub type GetNumberOfFormatsFn = unsafe extern "system" fn(num_formats: *mut u32) -> HResult;
pub type GetHandlerProperty2Fn =
    unsafe extern "system" fn(index: u32, prop_id: u32, value: *mut PropVariant) -> HResult;

#[derive(Debug, Clone)]
pub struct LoadedFormat {
    pub info: ArchiveFormatInfo,
    pub clsid: Guid,
    pub signatures: Vec<Vec<u8>>,
    pub signature_offset: usize,
}

pub struct SevenZipLib {
    #[allow(dead_code)]
    library: Library,
    pub dll_path: PathBuf,
    create_object: CreateObjectFn,
    pub formats: Vec<LoadedFormat>,
}

impl SevenZipLib {
    pub fn load_default() -> EngineResult<Self> {
        let mut searched = Vec::new();
        let candidates = candidate_dll_paths();
        for path in candidates {
            searched.push(path.clone());
            if path.is_file() {
                return Self::load_from_path(&path);
            }
        }
        Err(EngineError::LibraryNotFound { searched })
    }

    pub fn load_from_path(path: &Path) -> EngineResult<Self> {
        let abs_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };

        let library = unsafe { Library::new(&abs_path) }.map_err(|e| EngineError::LibraryLoadFailed {
            path: abs_path.clone(),
            detail: e.to_string(),
        })?;

        let create_object: CreateObjectFn = unsafe {
            let sym: Symbol<CreateObjectFn> =
                library
                    .get(b"CreateObject\0")
                    .map_err(|e| EngineError::LibraryLoadFailed {
                        path: abs_path.clone(),
                        detail: format!("missing CreateObject: {e}"),
                    })?;
            *sym
        };

        let get_num_formats: GetNumberOfFormatsFn = unsafe {
            let sym: Symbol<GetNumberOfFormatsFn> = library
                .get(b"GetNumberOfFormats\0")
                .map_err(|e| EngineError::LibraryLoadFailed {
                    path: abs_path.clone(),
                    detail: format!("missing GetNumberOfFormats: {e}"),
                })?;
            *sym
        };

        let get_handler_prop2: GetHandlerProperty2Fn = unsafe {
            let sym: Symbol<GetHandlerProperty2Fn> = library
                .get(b"GetHandlerProperty2\0")
                .map_err(|e| EngineError::LibraryLoadFailed {
                    path: abs_path.clone(),
                    detail: format!("missing GetHandlerProperty2: {e}"),
                })?;
            *sym
        };

        let mut num_formats = 0u32;
        let hr = unsafe { get_num_formats(&mut num_formats) };
        if hr != S_OK {
            return Err(EngineError::ComError {
                hr: hr as u32,
                detail: "GetNumberOfFormats failed".to_string(),
            });
        }

        let mut formats = Vec::with_capacity(num_formats as usize);
        for idx in 0..num_formats {
            if let Some(fmt) = read_format(idx, get_handler_prop2) {
                formats.push(fmt);
            }
        }

        Ok(Self {
            library,
            dll_path: abs_path,
            create_object,
            formats,
        })
    }

    pub fn create_object(&self, clsid: &Guid, iid: &Guid) -> EngineResult<*mut c_void> {
        let mut out: *mut c_void = std::ptr::null_mut();
        let hr = unsafe { (self.create_object)(clsid, iid, &mut out) };
        if hr != S_OK || out.is_null() {
            return Err(EngineError::ComError {
                hr: hr as u32,
                detail: "CreateObject failed".to_string(),
            });
        }
        Ok(out)
    }

    /// Return ordered candidate formats to try when opening `path`.
    ///
    /// Order:
    /// 1. Exact signature + extension matches (preferring `Udf` over `Iso` for hybrid `.iso` images).
    /// 2. Signature-only matches (handles renamed/mislabelled archives and `Rar` vs `Rar5`).
    /// 3. Extension-only matches (handles SFX stubs, headerless TAR, or offset headers).
    pub fn match_format_candidates(&self, path: &Path, header: &[u8]) -> Vec<&LoadedFormat> {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        let matches_sig = |fmt: &LoadedFormat| -> bool {
            let offset = fmt.signature_offset;
            fmt.signatures.iter().any(|sig| {
                !sig.is_empty()
                    && header.len() >= offset + sig.len()
                    && &header[offset..offset + sig.len()] == sig.as_slice()
            })
        };
        let matches_ext = |fmt: &LoadedFormat| -> bool {
            !ext.is_empty() && fmt.info.extensions.iter().any(|e| e == &ext)
        };

        let mut tier1: Vec<&LoadedFormat> = Vec::new();
        let mut tier2: Vec<&LoadedFormat> = Vec::new();
        let mut tier3: Vec<&LoadedFormat> = Vec::new();

        for fmt in &self.formats {
            let s = matches_sig(fmt);
            let e = matches_ext(fmt);
            if s && e {
                tier1.push(fmt);
            } else if s {
                tier2.push(fmt);
            } else if e {
                tier3.push(fmt);
            }
        }

        // For hybrid ISO+UDF images, try UDF before plain ISO9660 so modern Win10/11 ISOs show real files.
        let prioritize_udf = |list: &mut Vec<&LoadedFormat>| {
            if ext == "iso" || ext == "img" || ext == "udf" {
                list.sort_by_key(|f| {
                    if f.info.name.eq_ignore_ascii_case("udf") {
                        0u8
                    } else if f.info.name.eq_ignore_ascii_case("iso") {
                        1u8
                    } else {
                        2u8
                    }
                });
            }
        };
        prioritize_udf(&mut tier1);
        prioritize_udf(&mut tier3);

        let mut out: Vec<&LoadedFormat> = Vec::new();
        for fmt in tier1.into_iter().chain(tier2).chain(tier3) {
            if !out.iter().any(|existing| existing.clsid == fmt.clsid) {
                out.push(fmt);
            }
        }
        out
    }

    /// Match the highest-priority format by file header signature first, then extension fallback.
    pub fn match_format(&self, path: &Path, header: &[u8]) -> Option<&LoadedFormat> {
        self.match_format_candidates(path, header).into_iter().next()
    }
}

fn read_format(idx: u32, get_prop: GetHandlerProperty2Fn) -> Option<LoadedFormat> {
    let mut name_pv = PropVariant::empty();
    if unsafe { get_prop(idx, HANDLER_PROP_NAME, &mut name_pv) } != S_OK {
        return None;
    }
    let name = name_pv.as_string()?;

    let mut clsid_pv = PropVariant::empty();
    if unsafe { get_prop(idx, HANDLER_PROP_CLASS_ID, &mut clsid_pv) } != S_OK {
        return None;
    }
    let clsid_bytes = clsid_pv.as_bstr_bytes()?;
    if clsid_bytes.len() != 16 {
        return None;
    }
    let clsid = Guid {
        data1: u32::from_le_bytes(clsid_bytes[0..4].try_into().ok()?),
        data2: u16::from_le_bytes(clsid_bytes[4..6].try_into().ok()?),
        data3: u16::from_le_bytes(clsid_bytes[6..8].try_into().ok()?),
        data4: clsid_bytes[8..16].try_into().ok()?,
    };

    let mut ext_pv = PropVariant::empty();
    let extensions = if unsafe { get_prop(idx, HANDLER_PROP_EXTENSION, &mut ext_pv) } == S_OK {
        ext_pv
            .as_string()
            .map(|s| {
                s.split_whitespace()
                    .map(|p| p.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut update_pv = PropVariant::empty();
    let can_update = if unsafe { get_prop(idx, HANDLER_PROP_UPDATE, &mut update_pv) } == S_OK {
        update_pv.as_bool().unwrap_or(false)
    } else {
        false
    };

    let mut offset_pv = PropVariant::empty();
    let signature_offset =
        if unsafe { get_prop(idx, HANDLER_PROP_SIGNATURE_OFFSET, &mut offset_pv) } == S_OK {
            offset_pv.as_u32().unwrap_or(0) as usize
        } else {
            0
        };

    let mut signatures = Vec::new();
    let mut sig_pv = PropVariant::empty();
    if unsafe { get_prop(idx, HANDLER_PROP_SIGNATURE, &mut sig_pv) } == S_OK {
        if let Some(bytes) = sig_pv.as_bstr_bytes() {
            if !bytes.is_empty() {
                signatures.push(bytes);
            }
        }
    }

    let mut msig_pv = PropVariant::empty();
    if unsafe { get_prop(idx, HANDLER_PROP_MULTI_SIGNATURE, &mut msig_pv) } == S_OK {
        if let Some(bytes) = msig_pv.as_bstr_bytes() {
            let mut pos = 0usize;
            while pos < bytes.len() {
                let len = bytes[pos] as usize;
                pos += 1;
                if len == 0 || pos + len > bytes.len() {
                    break;
                }
                signatures.push(bytes[pos..pos + len].to_vec());
                pos += len;
            }
        }
    }

    Some(LoadedFormat {
        info: ArchiveFormatInfo {
            name,
            extensions,
            can_update,
        },
        clsid,
        signatures,
        signature_offset,
    })
}

fn candidate_dll_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    // 1. Explicit absolute override (for development/tests/user configuration).
    if let Ok(env_path) = std::env::var("ZIPP_7Z_DLL") {
        let p = PathBuf::from(env_path);
        if p.is_absolute() {
            paths.push(p);
        }
    }
    // 2. Bundled lib/7z.dll next to executable (safe absolute path).
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join("lib").join("7z.dll"));
            paths.push(dir.join("7z.dll"));
        }
    }
    // 3. System 7-Zip installation paths.
    #[cfg(windows)]
    {
        paths.push(PathBuf::from(r"C:\Program Files\7-Zip\7z.dll"));
        paths.push(PathBuf::from(r"C:\Program Files (x86)\7-Zip\7z.dll"));
    }
    #[cfg(not(windows))]
    {
        paths.push(PathBuf::from("/usr/lib/7zip/7z.so"));
        paths.push(PathBuf::from("/usr/lib/p7zip/7z.so"));
    }
    paths
}
