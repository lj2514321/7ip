use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use zipp_core::conflict::{auto_rename_path, ConflictAction, ConflictInfo};
use zipp_core::engine::{ExtractOptions, ExtractReport, ProgressCallback, ProgressEvent};
use zipp_core::model::{ArchiveEntry, EntryId, FileTime};
use zipp_core::password::PasswordStage;
use zipp_core::safety::sanitize_archive_path;

use crate::com::{
    alloc_bstr, Bstr, Guid, HResult, IArchiveExtractCallbackVtbl, IArchiveOpenCallbackVtbl,
    IArchiveOpenSetSubArchiveNameVtbl, IArchiveOpenVolumeCallbackVtbl, ICryptoGetTextPasswordVtbl,
    IUnknownVtbl, PropVariant, ASK_MODE_EXTRACT, ASK_MODE_SKIP, ASK_MODE_TEST, E_ABORT, E_FAIL,
    E_NOINTERFACE, IID_IARCHIVE_EXTRACT_CALLBACK, IID_IARCHIVE_OPEN_CALLBACK,
    IID_IARCHIVE_OPEN_SET_SUB_ARCHIVE_NAME, IID_IARCHIVE_OPEN_VOLUME_CALLBACK,
    IID_ICRYPTO_GET_TEXT_PASSWORD, IID_IPROGRESS, IID_IUNKNOWN, KPID_ATTRIB, KPID_EXTENSION,
    KPID_IS_DIR, KPID_MTIME, KPID_NAME, KPID_PATH, KPID_SIZE, OP_RES_CRC_ERROR,
    OP_RES_DATA_AFTER_END, OP_RES_DATA_ERROR, OP_RES_HEADERS_ERROR, OP_RES_IS_NOT_ARC, OP_RES_OK,
    OP_RES_UNAVAILABLE, OP_RES_UNEXPECTED_END, OP_RES_UNSUPPORTED_METHOD, OP_RES_WRONG_PASSWORD,
    S_FALSE, S_OK,
};
use crate::stream::{BoundedOutFileStream, InFileStream, MemoryOutStream, OutFileStream};

// --- OpenCallback (IArchiveOpenCallback + ICryptoGetTextPassword + IArchiveOpenVolumeCallback + IArchiveOpenSetSubArchiveName) ---

#[repr(C)]
pub struct OpenCallback<'a> {
    pub open_vtbl: *const IArchiveOpenCallbackVtbl,
    pub crypto_vtbl: *const ICryptoGetTextPasswordVtbl,
    pub volume_vtbl: *const IArchiveOpenVolumeCallbackVtbl,
    pub sub_name_vtbl: *const IArchiveOpenSetSubArchiveNameVtbl,
    ref_count: AtomicU32,
    base_dir: PathBuf,
    archive_name: String,
    archive_ext: String,
    archive_size: u64,
    archive_mtime: Option<i64>,
    pub header_password_requested: bool,
    pub missing_volumes: Vec<String>,
    pub sub_archive_name: Option<String>,
    on_password: Option<&'a mut dyn FnMut(PasswordStage) -> Option<String>>,
}

static OPEN_CB_VTBL: IArchiveOpenCallbackVtbl = IArchiveOpenCallbackVtbl {
    base: IUnknownVtbl {
        query_interface: open_qi,
        add_ref: open_add_ref,
        release: open_release,
    },
    set_total: open_set_total,
    set_completed: open_set_completed,
};

static OPEN_CRYPTO_VTBL: ICryptoGetTextPasswordVtbl = ICryptoGetTextPasswordVtbl {
    base: IUnknownVtbl {
        query_interface: open_crypto_qi,
        add_ref: open_crypto_add_ref,
        release: open_crypto_release,
    },
    crypto_get_text_password: open_get_password,
};

static OPEN_VOLUME_VTBL: IArchiveOpenVolumeCallbackVtbl = IArchiveOpenVolumeCallbackVtbl {
    base: IUnknownVtbl {
        query_interface: open_vol_qi,
        add_ref: open_vol_add_ref,
        release: open_vol_release,
    },
    get_property: open_vol_get_property,
    get_stream: open_vol_get_stream,
};

static OPEN_SUBNAME_VTBL: IArchiveOpenSetSubArchiveNameVtbl = IArchiveOpenSetSubArchiveNameVtbl {
    base: IUnknownVtbl {
        query_interface: open_sub_qi,
        add_ref: open_sub_add_ref,
        release: open_sub_release,
    },
    set_sub_archive_name: open_set_sub_archive_name,
};

impl<'a> OpenCallback<'a> {
    pub fn new(
        archive_path: &Path,
        on_password: Option<&'a mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> *mut Self {
        let base_dir = archive_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let archive_name = archive_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let archive_ext = archive_path
            .extension()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let meta = fs::metadata(archive_path).ok();
        let archive_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let archive_mtime = meta
            .and_then(|m| m.modified().ok())
            .and_then(|st| st.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);

        Box::into_raw(Box::new(Self {
            open_vtbl: &OPEN_CB_VTBL,
            crypto_vtbl: &OPEN_CRYPTO_VTBL,
            volume_vtbl: &OPEN_VOLUME_VTBL,
            sub_name_vtbl: &OPEN_SUBNAME_VTBL,
            ref_count: AtomicU32::new(1),
            base_dir,
            archive_name,
            archive_ext,
            archive_size,
            archive_mtime,
            header_password_requested: false,
            missing_volumes: Vec::new(),
            sub_archive_name: None,
            on_password,
        }))
    }

    unsafe fn from_crypto_ptr(crypto_ptr: *mut c_void) -> *mut Self {
        let offset = std::mem::offset_of!(OpenCallback<'static>, crypto_vtbl);
        crypto_ptr.cast::<u8>().sub(offset).cast::<Self>()
    }

    unsafe fn from_volume_ptr(volume_ptr: *mut c_void) -> *mut Self {
        let offset = std::mem::offset_of!(OpenCallback<'static>, volume_vtbl);
        volume_ptr.cast::<u8>().sub(offset).cast::<Self>()
    }

    unsafe fn from_sub_name_ptr(sub_ptr: *mut c_void) -> *mut Self {
        let offset = std::mem::offset_of!(OpenCallback<'static>, sub_name_vtbl);
        sub_ptr.cast::<u8>().sub(offset).cast::<Self>()
    }

    pub unsafe fn release_raw(ptr: *mut Self) {
        open_release(ptr.cast());
    }
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

unsafe extern "system" fn open_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    let me = this.cast::<OpenCallback<'_>>();
    if iid == IID_IUNKNOWN || iid == IID_IARCHIVE_OPEN_CALLBACK {
        open_add_ref(this);
        *ppv = this;
        S_OK
    } else if iid == IID_ICRYPTO_GET_TEXT_PASSWORD {
        open_add_ref(this);
        *ppv = std::ptr::addr_of_mut!((*me).crypto_vtbl).cast();
        S_OK
    } else if iid == IID_IARCHIVE_OPEN_VOLUME_CALLBACK {
        open_add_ref(this);
        *ppv = std::ptr::addr_of_mut!((*me).volume_vtbl).cast();
        S_OK
    } else if iid == IID_IARCHIVE_OPEN_SET_SUB_ARCHIVE_NAME {
        open_add_ref(this);
        *ppv = std::ptr::addr_of_mut!((*me).sub_name_vtbl).cast();
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn open_vol_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    let base = OpenCallback::from_volume_ptr(this);
    open_qi(base.cast(), riid, ppv)
}

unsafe extern "system" fn open_vol_add_ref(this: *mut c_void) -> u32 {
    let base = OpenCallback::from_volume_ptr(this);
    open_add_ref(base.cast())
}

unsafe extern "system" fn open_vol_release(this: *mut c_void) -> u32 {
    let base = OpenCallback::from_volume_ptr(this);
    open_release(base.cast())
}

unsafe extern "system" fn open_vol_get_property(
    this: *mut c_void,
    prop_id: u32,
    value: *mut PropVariant,
) -> HResult {
    if value.is_null() {
        return E_FAIL;
    }
    let me = &*OpenCallback::from_volume_ptr(this);
    let pv = match prop_id {
        KPID_NAME => PropVariant::from_bstr(&me.archive_name),
        KPID_PATH => PropVariant::from_bstr(&me.base_dir.join(&me.archive_name).to_string_lossy()),
        KPID_EXTENSION => PropVariant::from_bstr(&me.archive_ext),
        KPID_IS_DIR => PropVariant::from_bool(false),
        KPID_SIZE => PropVariant::from_u64(me.archive_size),
        KPID_ATTRIB => PropVariant::from_u32(0x20),
        KPID_MTIME => match me.archive_mtime {
            Some(ts) => PropVariant::from_unix_seconds(ts),
            None => PropVariant::empty(),
        },
        _ => PropVariant::empty(),
    };
    *value = pv;
    S_OK
}

unsafe extern "system" fn open_vol_get_stream(
    this: *mut c_void,
    name: *const u16,
    in_stream: *mut *mut c_void,
) -> HResult {
    if in_stream.is_null() {
        return E_FAIL;
    }
    *in_stream = std::ptr::null_mut();
    let me = &mut *OpenCallback::from_volume_ptr(this);
    let vol_name = wide_ptr_to_string(name);
    if vol_name.is_empty() {
        return S_FALSE;
    }
    let vol_path = {
        let p = PathBuf::from(&vol_name);
        if p.is_absolute() {
            p
        } else {
            me.base_dir.join(&vol_name)
        }
    };
    match File::open(&vol_path) {
        Ok(file) => {
            *in_stream = InFileStream::new(file).cast();
            S_OK
        }
        Err(_) => {
            if !me.missing_volumes.contains(&vol_name) {
                me.missing_volumes.push(vol_name);
            }
            S_FALSE
        }
    }
}

unsafe extern "system" fn open_sub_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    let base = OpenCallback::from_sub_name_ptr(this);
    open_qi(base.cast(), riid, ppv)
}

unsafe extern "system" fn open_sub_add_ref(this: *mut c_void) -> u32 {
    let base = OpenCallback::from_sub_name_ptr(this);
    open_add_ref(base.cast())
}

unsafe extern "system" fn open_sub_release(this: *mut c_void) -> u32 {
    let base = OpenCallback::from_sub_name_ptr(this);
    open_release(base.cast())
}

unsafe extern "system" fn open_set_sub_archive_name(
    this: *mut c_void,
    name: *const u16,
) -> HResult {
    let me = &mut *OpenCallback::from_sub_name_ptr(this);
    let sub = wide_ptr_to_string(name);
    if !sub.is_empty() {
        me.sub_archive_name = Some(sub);
    }
    S_OK
}

unsafe extern "system" fn open_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<OpenCallback<'_>>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn open_release(this: *mut c_void) -> u32 {
    let me = this.cast::<OpenCallback<'_>>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn open_set_total(
    _this: *mut c_void,
    _files: *const u64,
    _bytes: *const u64,
) -> HResult {
    S_OK
}

unsafe extern "system" fn open_set_completed(
    _this: *mut c_void,
    _files: *const u64,
    _bytes: *const u64,
) -> HResult {
    S_OK
}

unsafe extern "system" fn open_crypto_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    let base = OpenCallback::from_crypto_ptr(this);
    open_qi(base.cast(), riid, ppv)
}

unsafe extern "system" fn open_crypto_add_ref(this: *mut c_void) -> u32 {
    let base = OpenCallback::from_crypto_ptr(this);
    open_add_ref(base.cast())
}

unsafe extern "system" fn open_crypto_release(this: *mut c_void) -> u32 {
    let base = OpenCallback::from_crypto_ptr(this);
    open_release(base.cast())
}

unsafe extern "system" fn open_get_password(this: *mut c_void, password: *mut Bstr) -> HResult {
    if password.is_null() {
        return E_FAIL;
    }
    *password = std::ptr::null_mut();
    let me = &mut *OpenCallback::from_crypto_ptr(this);
    me.header_password_requested = true;
    if let Some(cb) = me.on_password.as_deref_mut() {
        if let Some(pw) = cb(PasswordStage::OpenHeader) {
            *password = alloc_bstr(&pw);
            return S_OK;
        }
    }
    E_ABORT
}

// --- ExtractCallback (IArchiveExtractCallback + ICryptoGetTextPassword) ---

#[repr(C)]
pub struct ExtractCallback<'opts, 'p, 'c, 'pw> {
    pub extract_vtbl: *const IArchiveExtractCallbackVtbl,
    pub crypto_vtbl: *const ICryptoGetTextPasswordVtbl,
    ref_count: AtomicU32,
    entries_by_id: HashMap<EntryId, ArchiveEntry>,
    options: &'opts ExtractOptions,
    on_progress: Option<ProgressCallback<'p>>,
    on_conflict: Option<&'c mut dyn FnMut(&ConflictInfo) -> ConflictAction>,
    on_password: Option<&'pw mut dyn FnMut(PasswordStage) -> Option<String>>,
    total_bytes: u64,
    last_progress_emit: Instant,
    current_entry_name: Option<String>,
    current_is_dir: bool,
    current_skipped: bool,
    bytes_written: Rc<Cell<u64>>,
    pub report: ExtractReport,
    pub cancelled: bool,
    pub unsafe_path_error: Option<String>,
    pub password_requested: bool,
    pub last_op_error: Option<(i32, String)>,
}

static EXTRACT_CB_VTBL: IArchiveExtractCallbackVtbl = IArchiveExtractCallbackVtbl {
    base: IUnknownVtbl {
        query_interface: ext_qi,
        add_ref: ext_add_ref,
        release: ext_release,
    },
    set_total: ext_set_total,
    set_completed: ext_set_completed,
    get_stream: ext_get_stream,
    prepare_operation: ext_prepare_operation,
    set_operation_result: ext_set_operation_result,
};

static EXTRACT_CRYPTO_VTBL: ICryptoGetTextPasswordVtbl = ICryptoGetTextPasswordVtbl {
    base: IUnknownVtbl {
        query_interface: ext_crypto_qi,
        add_ref: ext_crypto_add_ref,
        release: ext_crypto_release,
    },
    crypto_get_text_password: ext_get_password,
};

impl<'opts, 'p, 'c, 'pw> ExtractCallback<'opts, 'p, 'c, 'pw> {
    pub fn new(
        entries: &[ArchiveEntry],
        options: &'opts ExtractOptions,
        on_progress: Option<ProgressCallback<'p>>,
        on_conflict: Option<&'c mut dyn FnMut(&ConflictInfo) -> ConflictAction>,
        on_password: Option<&'pw mut dyn FnMut(PasswordStage) -> Option<String>>,
    ) -> *mut Self {
        let mut entries_by_id = HashMap::with_capacity(entries.len());
        for e in entries {
            entries_by_id.insert(e.id, e.clone());
        }
        Box::into_raw(Box::new(Self {
            extract_vtbl: &EXTRACT_CB_VTBL,
            crypto_vtbl: &EXTRACT_CRYPTO_VTBL,
            ref_count: AtomicU32::new(1),
            entries_by_id,
            options,
            on_progress,
            on_conflict,
            on_password,
            total_bytes: 0,
            last_progress_emit: Instant::now() - Duration::from_secs(1),
            current_entry_name: None,
            current_is_dir: false,
            current_skipped: false,
            bytes_written: Rc::new(Cell::new(0)),
            report: ExtractReport::default(),
            cancelled: false,
            unsafe_path_error: None,
            password_requested: false,
            last_op_error: None,
        }))
    }

    unsafe fn from_crypto_ptr(crypto_ptr: *mut c_void) -> *mut Self {
        let offset = std::mem::offset_of!(ExtractCallback<'static, 'static, 'static, 'static>, crypto_vtbl);
        crypto_ptr.cast::<u8>().sub(offset).cast::<Self>()
    }

    pub fn finalize(mut self_ptr: *mut Self) -> (ExtractReport, bool, Option<String>, bool, Option<(i32, String)>) {
        unsafe {
            let bytes = (*self_ptr).bytes_written.get();
            (*self_ptr).report.bytes_written = bytes;
            let report = std::mem::take(&mut (*self_ptr).report);
            let cancelled = (*self_ptr).cancelled;
            let unsafe_err = (*self_ptr).unsafe_path_error.take();
            let pw_req = (*self_ptr).password_requested;
            let op_err = (*self_ptr).last_op_error.take();
            ext_release(self_ptr.cast());
            self_ptr = std::ptr::null_mut();
            let _ = self_ptr;
            (report, cancelled, unsafe_err, pw_req, op_err)
        }
    }
}

unsafe extern "system" fn ext_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    let me = this.cast::<ExtractCallback<'_, '_, '_, '_>>();
    if iid == IID_IUNKNOWN || iid == IID_IPROGRESS || iid == IID_IARCHIVE_EXTRACT_CALLBACK {
        ext_add_ref(this);
        *ppv = this;
        S_OK
    } else if iid == IID_ICRYPTO_GET_TEXT_PASSWORD {
        ext_add_ref(this);
        *ppv = std::ptr::addr_of_mut!((*me).crypto_vtbl).cast();
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ext_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<ExtractCallback<'_, '_, '_, '_>>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn ext_release(this: *mut c_void) -> u32 {
    let me = this.cast::<ExtractCallback<'_, '_, '_, '_>>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn ext_set_total(this: *mut c_void, total: u64) -> HResult {
    let me = &mut *(this.cast::<ExtractCallback<'_, '_, '_, '_>>());
    me.total_bytes = total;
    if let Some(cb) = me.on_progress.as_deref_mut() {
        if !cb(ProgressEvent::Total { total_bytes: total }) {
            me.cancelled = true;
            return E_ABORT;
        }
    }
    S_OK
}

unsafe extern "system" fn ext_set_completed(
    this: *mut c_void,
    complete_value: *const u64,
) -> HResult {
    let me = &mut *(this.cast::<ExtractCallback<'_, '_, '_, '_>>());
    if me.cancelled {
        return E_ABORT;
    }
    let completed = if complete_value.is_null() {
        0
    } else {
        *complete_value
    };
    let should_emit = me.last_progress_emit.elapsed() >= Duration::from_millis(60)
        || (me.total_bytes > 0 && completed >= me.total_bytes);
    if should_emit {
        me.last_progress_emit = Instant::now();
        if let Some(cb) = me.on_progress.as_deref_mut() {
            let keep_going = cb(ProgressEvent::Update {
                completed_bytes: completed,
                total_bytes: me.total_bytes,
                current_entry: me.current_entry_name.clone(),
            });
            if !keep_going {
                me.cancelled = true;
                return E_ABORT;
            }
        }
    }
    S_OK
}

unsafe extern "system" fn ext_get_stream(
    this: *mut c_void,
    index: u32,
    out_stream: *mut *mut c_void,
    ask_extract_mode: i32,
) -> HResult {
    if out_stream.is_null() {
        return E_FAIL;
    }
    *out_stream = std::ptr::null_mut();
    let me = &mut *(this.cast::<ExtractCallback<'_, '_, '_, '_>>());
    if me.cancelled {
        return E_ABORT;
    }

    me.current_skipped = false;
    me.current_is_dir = false;

    let Some(entry) = me.entries_by_id.get(&index).cloned() else {
        return S_OK;
    };

    let logical_path = me
        .options
        .path_overrides
        .get(&index)
        .cloned()
        .unwrap_or_else(|| entry.path.clone());
    me.current_entry_name = Some(logical_path.clone());
    me.current_is_dir = entry.is_dir;

    if ask_extract_mode == ASK_MODE_SKIP || ask_extract_mode == ASK_MODE_TEST || me.options.test_only
    {
        return S_OK;
    }
    if ask_extract_mode != ASK_MODE_EXTRACT {
        return S_OK;
    }

    let safe_rel = match sanitize_archive_path(&logical_path) {
        Ok(p) => p,
        Err(err) => {
            me.unsafe_path_error = Some(err.to_string());
            return E_ABORT;
        }
    };

    let mut target_path = me.options.destination.join(safe_rel);

    if entry.is_dir {
        if !target_path.exists() {
            if let Err(err) = fs::create_dir_all(&target_path) {
                me.report.errors.push(format!(
                    "failed to create directory {}: {err}",
                    target_path.display()
                ));
                return E_FAIL;
            }
            me.report.created_dirs += 1;
            me.report.created_paths.push(target_path);
        }
        return S_OK;
    }

    if let Some(parent) = target_path.parent() {
        if !parent.exists() {
            if let Err(err) = fs::create_dir_all(parent) {
                me.report.errors.push(format!(
                    "failed to create parent directory {}: {err}",
                    parent.display()
                ));
                return E_FAIL;
            }
            me.report.created_paths.push(parent.to_path_buf());
        }
    }

    if target_path.exists() {
        let meta = fs::metadata(&target_path).ok();
        let existing_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let existing_mtime = meta.and_then(|m| m.modified().ok()).and_then(|st| {
            st.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| FileTime {
                    unix_seconds: d.as_secs() as i64,
                })
        });

        let info = ConflictInfo {
            destination_path: target_path.clone(),
            existing_size,
            existing_mtime,
            incoming_size: entry.size,
            incoming_mtime: entry.mtime,
        };

        let action = if let Some(resolver) = me.on_conflict.as_deref_mut() {
            resolver(&info)
        } else {
            me.options.default_conflict_action
        };

        match action {
            ConflictAction::Skip => {
                me.current_skipped = true;
                me.report.skipped_files += 1;
                return S_OK;
            }
            ConflictAction::OverwriteIfOlder => {
                let incoming_newer = match (entry.mtime, existing_mtime) {
                    (Some(inc), Some(ext)) => inc.unix_seconds > ext.unix_seconds,
                    _ => false,
                };
                if !incoming_newer {
                    me.current_skipped = true;
                    me.report.skipped_files += 1;
                    return S_OK;
                }
            }
            ConflictAction::AutoRename => {
                let renamed = auto_rename_path(&target_path);
                if renamed != target_path {
                    me.report.renamed_files += 1;
                    target_path = renamed;
                }
            }
            ConflictAction::Overwrite | ConflictAction::Prompt => {}
        }
    }

    match File::create(&target_path) {
        Ok(file) => {
            me.report.created_paths.push(target_path);
            let stream = OutFileStream::new(file, Rc::clone(&me.bytes_written));
            *out_stream = stream.cast();
            S_OK
        }
        Err(err) => {
            me.report.errors.push(format!(
                "failed to create output file {}: {err}",
                target_path.display()
            ));
            E_FAIL
        }
    }
}

unsafe extern "system" fn ext_prepare_operation(
    _this: *mut c_void,
    _ask_extract_mode: i32,
) -> HResult {
    S_OK
}

unsafe extern "system" fn ext_set_operation_result(this: *mut c_void, op_res: i32) -> HResult {
    let me = &mut *(this.cast::<ExtractCallback<'_, '_, '_, '_>>());
    if op_res == OP_RES_OK {
        if !me.current_is_dir && !me.current_skipped && !me.options.test_only {
            me.report.extracted_files += 1;
        }
        return S_OK;
    }

    let detail = match op_res {
        OP_RES_UNSUPPORTED_METHOD => "unsupported compression method",
        OP_RES_DATA_ERROR => "data error",
        OP_RES_CRC_ERROR => "CRC check failed",
        OP_RES_UNAVAILABLE => "data unavailable",
        OP_RES_UNEXPECTED_END => "unexpected end of data",
        OP_RES_DATA_AFTER_END => "data after end of payload",
        OP_RES_IS_NOT_ARC => "file is not an archive",
        OP_RES_HEADERS_ERROR => "headers error",
        OP_RES_WRONG_PASSWORD => "wrong password",
        _ => "unknown extraction error",
    };

    let msg = format!(
        "{}: {detail}",
        me.current_entry_name.as_deref().unwrap_or("<unknown>")
    );
    me.report.errors.push(msg.clone());
    me.last_op_error = Some((op_res, msg));
    S_OK
}

unsafe extern "system" fn ext_crypto_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    let base = ExtractCallback::from_crypto_ptr(this);
    ext_qi(base.cast(), riid, ppv)
}

unsafe extern "system" fn ext_crypto_add_ref(this: *mut c_void) -> u32 {
    let base = ExtractCallback::from_crypto_ptr(this);
    ext_add_ref(base.cast())
}

unsafe extern "system" fn ext_crypto_release(this: *mut c_void) -> u32 {
    let base = ExtractCallback::from_crypto_ptr(this);
    ext_release(base.cast())
}

unsafe extern "system" fn ext_get_password(this: *mut c_void, password: *mut Bstr) -> HResult {
    if password.is_null() {
        return E_FAIL;
    }
    *password = std::ptr::null_mut();
    let me = &mut *ExtractCallback::from_crypto_ptr(this);
    me.password_requested = true;
    if let Some(pw) = &me.options.password {
        *password = alloc_bstr(pw);
        return S_OK;
    }
    if let Some(cb) = me.on_password.as_deref_mut() {
        if let Some(pw) = cb(PasswordStage::ExtractContent) {
            *password = alloc_bstr(&pw);
            return S_OK;
        }
    }
    E_ABORT
}

// --- MemoryExtractCallback (single entry -> Vec<u8>) ---

#[repr(C)]
pub struct MemoryExtractCallback {
    pub extract_vtbl: *const IArchiveExtractCallbackVtbl,
    pub crypto_vtbl: *const ICryptoGetTextPasswordVtbl,
    ref_count: AtomicU32,
    target_id: EntryId,
    max_bytes: u64,
    buffer: Rc<RefCell<Vec<u8>>>,
    password: Option<String>,
    pub op_error: Option<(i32, String)>,
}

static MEM_EXTRACT_VTBL: IArchiveExtractCallbackVtbl = IArchiveExtractCallbackVtbl {
    base: IUnknownVtbl {
        query_interface: mem_ext_qi,
        add_ref: mem_ext_add_ref,
        release: mem_ext_release,
    },
    set_total: mem_ext_set_total,
    set_completed: mem_ext_set_completed,
    get_stream: mem_ext_get_stream,
    prepare_operation: mem_ext_prepare,
    set_operation_result: mem_ext_result,
};

static MEM_CRYPTO_VTBL: ICryptoGetTextPasswordVtbl = ICryptoGetTextPasswordVtbl {
    base: IUnknownVtbl {
        query_interface: mem_crypto_qi,
        add_ref: mem_crypto_add_ref,
        release: mem_crypto_release,
    },
    crypto_get_text_password: mem_get_password,
};

impl MemoryExtractCallback {
    pub fn new(target_id: EntryId, max_bytes: u64, password: Option<String>) -> *mut Self {
        Box::into_raw(Box::new(Self {
            extract_vtbl: &MEM_EXTRACT_VTBL,
            crypto_vtbl: &MEM_CRYPTO_VTBL,
            ref_count: AtomicU32::new(1),
            target_id,
            max_bytes,
            buffer: Rc::new(RefCell::new(Vec::new())),
            password,
            op_error: None,
        }))
    }

    unsafe fn from_crypto_ptr(crypto_ptr: *mut c_void) -> *mut Self {
        let offset = std::mem::offset_of!(MemoryExtractCallback, crypto_vtbl);
        crypto_ptr.cast::<u8>().sub(offset).cast::<Self>()
    }

    pub fn finalize(ptr: *mut Self) -> (Vec<u8>, Option<(i32, String)>) {
        unsafe {
            let data = (*ptr).buffer.borrow().clone();
            let err = (*ptr).op_error.take();
            mem_ext_release(ptr.cast());
            (data, err)
        }
    }
}

unsafe extern "system" fn mem_ext_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    let me = this.cast::<MemoryExtractCallback>();
    if iid == IID_IUNKNOWN || iid == IID_IPROGRESS || iid == IID_IARCHIVE_EXTRACT_CALLBACK {
        mem_ext_add_ref(this);
        *ppv = this;
        S_OK
    } else if iid == IID_ICRYPTO_GET_TEXT_PASSWORD {
        mem_ext_add_ref(this);
        *ppv = std::ptr::addr_of_mut!((*me).crypto_vtbl).cast();
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn mem_ext_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<MemoryExtractCallback>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn mem_ext_release(this: *mut c_void) -> u32 {
    let me = this.cast::<MemoryExtractCallback>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn mem_ext_set_total(_this: *mut c_void, _total: u64) -> HResult {
    S_OK
}

unsafe extern "system" fn mem_ext_set_completed(_this: *mut c_void, _val: *const u64) -> HResult {
    S_OK
}

unsafe extern "system" fn mem_ext_get_stream(
    this: *mut c_void,
    index: u32,
    out_stream: *mut *mut c_void,
    ask_extract_mode: i32,
) -> HResult {
    if out_stream.is_null() {
        return E_FAIL;
    }
    *out_stream = std::ptr::null_mut();
    let me = &*(this.cast::<MemoryExtractCallback>());
    if index != me.target_id || ask_extract_mode != ASK_MODE_EXTRACT {
        return S_OK;
    }
    let stream = MemoryOutStream::new(Rc::clone(&me.buffer), me.max_bytes);
    *out_stream = stream.cast();
    S_OK
}

unsafe extern "system" fn mem_ext_prepare(_this: *mut c_void, _mode: i32) -> HResult {
    S_OK
}

unsafe extern "system" fn mem_ext_result(this: *mut c_void, op_res: i32) -> HResult {
    if op_res != OP_RES_OK {
        let me = &mut *(this.cast::<MemoryExtractCallback>());
        me.op_error = Some((op_res, format!("memory extract failed with op_res={op_res}")));
    }
    S_OK
}

unsafe extern "system" fn mem_crypto_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    let base = MemoryExtractCallback::from_crypto_ptr(this);
    mem_ext_qi(base.cast(), riid, ppv)
}

unsafe extern "system" fn mem_crypto_add_ref(this: *mut c_void) -> u32 {
    let base = MemoryExtractCallback::from_crypto_ptr(this);
    mem_ext_add_ref(base.cast())
}

unsafe extern "system" fn mem_crypto_release(this: *mut c_void) -> u32 {
    let base = MemoryExtractCallback::from_crypto_ptr(this);
    mem_ext_release(base.cast())
}

unsafe extern "system" fn mem_get_password(this: *mut c_void, password: *mut Bstr) -> HResult {
    if password.is_null() {
        return E_FAIL;
    }
    *password = std::ptr::null_mut();
    let me = &*(MemoryExtractCallback::from_crypto_ptr(this));
    if let Some(pw) = &me.password {
        *password = alloc_bstr(pw);
        S_OK
    } else {
        E_ABORT
    }
}

// --- SingleFileExtractCallback (bounded single-entry extraction to a temp file for compound TAR unwrap) ---

#[repr(C)]
pub struct SingleFileExtractCallback {
    pub extract_vtbl: *const IArchiveExtractCallbackVtbl,
    ref_count: AtomicU32,
    target_id: EntryId,
    out_path: PathBuf,
    max_bytes: u64,
    exceeded: Rc<Cell<bool>>,
    pub op_error: Option<(i32, String)>,
}

static SINGLE_FILE_EXTRACT_VTBL: IArchiveExtractCallbackVtbl = IArchiveExtractCallbackVtbl {
    base: IUnknownVtbl {
        query_interface: sf_ext_qi,
        add_ref: sf_ext_add_ref,
        release: sf_ext_release,
    },
    set_total: sf_ext_set_total,
    set_completed: sf_ext_set_completed,
    get_stream: sf_ext_get_stream,
    prepare_operation: sf_ext_prepare,
    set_operation_result: sf_ext_result,
};

impl SingleFileExtractCallback {
    pub fn new(target_id: EntryId, out_path: PathBuf, max_bytes: u64) -> *mut Self {
        Box::into_raw(Box::new(Self {
            extract_vtbl: &SINGLE_FILE_EXTRACT_VTBL,
            ref_count: AtomicU32::new(1),
            target_id,
            out_path,
            max_bytes,
            exceeded: Rc::new(Cell::new(false)),
            op_error: None,
        }))
    }

    pub fn finalize(ptr: *mut Self) -> (bool, Option<(i32, String)>) {
        unsafe {
            let exceeded = (*ptr).exceeded.get();
            let err = (*ptr).op_error.take();
            sf_ext_release(ptr.cast());
            (exceeded, err)
        }
    }
}

unsafe extern "system" fn sf_ext_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_IPROGRESS || iid == IID_IARCHIVE_EXTRACT_CALLBACK {
        sf_ext_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn sf_ext_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<SingleFileExtractCallback>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn sf_ext_release(this: *mut c_void) -> u32 {
    let me = this.cast::<SingleFileExtractCallback>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn sf_ext_set_total(_this: *mut c_void, _total: u64) -> HResult {
    S_OK
}

unsafe extern "system" fn sf_ext_set_completed(_this: *mut c_void, _val: *const u64) -> HResult {
    S_OK
}

unsafe extern "system" fn sf_ext_get_stream(
    this: *mut c_void,
    index: u32,
    out_stream: *mut *mut c_void,
    ask_extract_mode: i32,
) -> HResult {
    if out_stream.is_null() {
        return E_FAIL;
    }
    *out_stream = std::ptr::null_mut();
    let me = &*(this.cast::<SingleFileExtractCallback>());
    if index != me.target_id || ask_extract_mode != ASK_MODE_EXTRACT {
        return S_OK;
    }
    match File::create(&me.out_path) {
        Ok(file) => {
            let stream = BoundedOutFileStream::new(file, me.max_bytes, Rc::clone(&me.exceeded));
            *out_stream = stream.cast();
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn sf_ext_prepare(_this: *mut c_void, _mode: i32) -> HResult {
    S_OK
}

unsafe extern "system" fn sf_ext_result(this: *mut c_void, op_res: i32) -> HResult {
    if op_res != OP_RES_OK {
        let me = &mut *(this.cast::<SingleFileExtractCallback>());
        me.op_error = Some((op_res, format!("compound unwrap failed with op_res={op_res}")));
    }
    S_OK
}

pub fn op_res_is_wrong_password(code: i32, password_requested: bool) -> bool {
    code == OP_RES_WRONG_PASSWORD
        || (password_requested && (code == OP_RES_DATA_ERROR || code == OP_RES_CRC_ERROR))
}

pub fn ensure_clean_path_exists(path: &Path) -> std::io::Result<PathBuf> {
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    Ok(path.to_path_buf())
}
