use std::cell::RefCell;
use std::ffi::c_void;
use std::fs::{self, File};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use zipp_core::compress::{collect_compress_items, CompressFormat, CompressOptions, CompressReport, SourceItem};
use zipp_core::engine::{EngineError, EngineResult, ProgressCallback, ProgressEvent};

use crate::com::{
    alloc_bstr, Bstr, Guid, HResult, IArchiveUpdateCallbackVtbl, ICryptoGetTextPassword2Vtbl,
    ISetPropertiesVtbl, IUnknownVtbl, OutArchivePtr, PropVariant, E_ABORT, E_FAIL, E_NOINTERFACE,
    IID_IARCHIVE_UPDATE_CALLBACK, IID_ICRYPTO_GET_TEXT_PASSWORD2, IID_IOUT_ARCHIVE,
    IID_IPROGRESS, IID_ISET_PROPERTIES, IID_IUNKNOWN, KPID_ATIME, KPID_ATTRIB, KPID_CTIME,
    KPID_IS_ANTI, KPID_IS_DIR, KPID_MTIME, KPID_PATH, KPID_SIZE, OP_RES_OK, S_OK,
};
use crate::engine::SevenZipEngine;
use crate::stream::{InFileStream, MultiVolOutStream, RandomOutFileStream};

#[repr(C)]
struct UpdateCallback<'i, 'pw, 'p> {
    update_vtbl: *const IArchiveUpdateCallbackVtbl,
    crypto2_vtbl: *const ICryptoGetTextPassword2Vtbl,
    ref_count: AtomicU32,
    items: &'i [SourceItem],
    password: Option<&'pw str>,
    on_progress: Option<ProgressCallback<'p>>,
    total_bytes: u64,
    last_emit: Instant,
    cancelled: bool,
    op_error: Option<(i32, String)>,
}

static UPDATE_CB_VTBL: IArchiveUpdateCallbackVtbl = IArchiveUpdateCallbackVtbl {
    base: IUnknownVtbl {
        query_interface: upd_qi,
        add_ref: upd_add_ref,
        release: upd_release,
    },
    set_total: upd_set_total,
    set_completed: upd_set_completed,
    get_update_item_info: upd_get_item_info,
    get_property: upd_get_property,
    get_stream: upd_get_stream,
    set_operation_result: upd_set_op_result,
};

static UPDATE_CRYPTO2_VTBL: ICryptoGetTextPassword2Vtbl = ICryptoGetTextPassword2Vtbl {
    base: IUnknownVtbl {
        query_interface: upd_c2_qi,
        add_ref: upd_c2_add_ref,
        release: upd_c2_release,
    },
    crypto_get_text_password2: upd_get_password2,
};

impl<'i, 'pw, 'p> UpdateCallback<'i, 'pw, 'p> {
    fn new(
        items: &'i [SourceItem],
        password: Option<&'pw str>,
        on_progress: Option<ProgressCallback<'p>>,
    ) -> *mut Self {
        Box::into_raw(Box::new(Self {
            update_vtbl: &UPDATE_CB_VTBL,
            crypto2_vtbl: &UPDATE_CRYPTO2_VTBL,
            ref_count: AtomicU32::new(1),
            items,
            password,
            on_progress,
            total_bytes: 0,
            last_emit: Instant::now() - Duration::from_secs(1),
            cancelled: false,
            op_error: None,
        }))
    }

    unsafe fn from_crypto2_ptr(ptr: *mut c_void) -> *mut Self {
        let offset = std::mem::offset_of!(UpdateCallback<'static, 'static, 'static>, crypto2_vtbl);
        ptr.cast::<u8>().sub(offset).cast::<Self>()
    }

    fn finalize(ptr: *mut Self) -> (bool, Option<(i32, String)>) {
        unsafe {
            let cancelled = (*ptr).cancelled;
            let op_err = (*ptr).op_error.take();
            upd_release(ptr.cast());
            (cancelled, op_err)
        }
    }
}

unsafe extern "system" fn upd_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    let me = this.cast::<UpdateCallback<'_, '_, '_>>();
    if iid == IID_IUNKNOWN || iid == IID_IPROGRESS || iid == IID_IARCHIVE_UPDATE_CALLBACK {
        upd_add_ref(this);
        *ppv = this;
        S_OK
    } else if iid == IID_ICRYPTO_GET_TEXT_PASSWORD2 {
        upd_add_ref(this);
        *ppv = std::ptr::addr_of_mut!((*me).crypto2_vtbl).cast();
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn upd_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<UpdateCallback<'_, '_, '_>>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn upd_release(this: *mut c_void) -> u32 {
    let me = this.cast::<UpdateCallback<'_, '_, '_>>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn upd_set_total(this: *mut c_void, total: u64) -> HResult {
    let me = &mut *(this.cast::<UpdateCallback<'_, '_, '_>>());
    me.total_bytes = total;
    if let Some(cb) = me.on_progress.as_deref_mut() {
        if !cb(ProgressEvent::Total { total_bytes: total }) {
            me.cancelled = true;
            return E_ABORT;
        }
    }
    S_OK
}

unsafe extern "system" fn upd_set_completed(
    this: *mut c_void,
    complete_value: *const u64,
) -> HResult {
    let me = &mut *(this.cast::<UpdateCallback<'_, '_, '_>>());
    if me.cancelled {
        return E_ABORT;
    }
    let completed = if complete_value.is_null() {
        0
    } else {
        *complete_value
    };
    let should_emit = me.last_emit.elapsed() >= Duration::from_millis(60)
        || (me.total_bytes > 0 && completed >= me.total_bytes);
    if should_emit {
        me.last_emit = Instant::now();
        if let Some(cb) = me.on_progress.as_deref_mut() {
            if !cb(ProgressEvent::Update {
                completed_bytes: completed,
                total_bytes: me.total_bytes,
                current_entry: None,
            }) {
                me.cancelled = true;
                return E_ABORT;
            }
        }
    }
    S_OK
}

unsafe extern "system" fn upd_get_item_info(
    _this: *mut c_void,
    _index: u32,
    new_data: *mut i32,
    new_properties: *mut i32,
    index_in_archive: *mut u32,
) -> HResult {
    if !new_data.is_null() {
        *new_data = 1;
    }
    if !new_properties.is_null() {
        *new_properties = 1;
    }
    if !index_in_archive.is_null() {
        *index_in_archive = u32::MAX;
    }
    S_OK
}

unsafe extern "system" fn upd_get_property(
    this: *mut c_void,
    index: u32,
    prop_id: u32,
    value: *mut PropVariant,
) -> HResult {
    if value.is_null() {
        return E_FAIL;
    }
    let me = &*(this.cast::<UpdateCallback<'_, '_, '_>>());
    let Some(item) = me.items.get(index as usize) else {
        *value = PropVariant::empty();
        return S_OK;
    };

    let pv = match prop_id {
        KPID_PATH => PropVariant::from_bstr(&item.archive_path.replace('/', "\\")),
        KPID_IS_DIR => PropVariant::from_bool(item.is_dir),
        KPID_IS_ANTI => PropVariant::from_bool(false),
        KPID_SIZE => PropVariant::from_u64(item.size),
        KPID_ATTRIB => PropVariant::from_u32(item.attrib),
        KPID_MTIME | KPID_CTIME | KPID_ATIME => match item.mtime {
            Some(ft) => PropVariant::from_unix_seconds(ft.unix_seconds),
            None => PropVariant::empty(),
        },
        _ => PropVariant::empty(),
    };
    *value = pv;
    S_OK
}

unsafe extern "system" fn upd_get_stream(
    this: *mut c_void,
    index: u32,
    in_stream: *mut *mut c_void,
) -> HResult {
    if in_stream.is_null() {
        return E_FAIL;
    }
    *in_stream = std::ptr::null_mut();
    let me = &mut *(this.cast::<UpdateCallback<'_, '_, '_>>());
    if me.cancelled {
        return E_ABORT;
    }
    let Some(item) = me.items.get(index as usize) else {
        return S_OK;
    };
    if item.is_dir {
        return S_OK;
    }
    match File::open(&item.disk_path) {
        Ok(file) => {
            let stream = InFileStream::new(file);
            *in_stream = stream.cast();
            S_OK
        }
        Err(err) => {
            me.op_error = Some((-1, format!("cannot read {}: {err}", item.disk_path.display())));
            E_FAIL
        }
    }
}

unsafe extern "system" fn upd_set_op_result(
    this: *mut c_void,
    operation_result: i32,
) -> HResult {
    if operation_result != OP_RES_OK {
        let me = &mut *(this.cast::<UpdateCallback<'_, '_, '_>>());
        me.op_error = Some((
            operation_result,
            format!("update operation failed with code {operation_result}"),
        ));
    }
    S_OK
}

unsafe extern "system" fn upd_c2_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    let base = UpdateCallback::from_crypto2_ptr(this);
    upd_qi(base.cast(), riid, ppv)
}

unsafe extern "system" fn upd_c2_add_ref(this: *mut c_void) -> u32 {
    let base = UpdateCallback::from_crypto2_ptr(this);
    upd_add_ref(base.cast())
}

unsafe extern "system" fn upd_c2_release(this: *mut c_void) -> u32 {
    let base = UpdateCallback::from_crypto2_ptr(this);
    upd_release(base.cast())
}

unsafe extern "system" fn upd_get_password2(
    this: *mut c_void,
    password_is_defined: *mut i32,
    password: *mut Bstr,
) -> HResult {
    if password_is_defined.is_null() || password.is_null() {
        return E_FAIL;
    }
    let me = &*(UpdateCallback::from_crypto2_ptr(this));
    if let Some(pw) = me.password.filter(|s| !s.is_empty()) {
        *password_is_defined = 1;
        *password = alloc_bstr(pw);
    } else {
        *password_is_defined = 0;
        *password = std::ptr::null_mut();
    }
    S_OK
}

impl SevenZipEngine {
    /// Create a new archive (`zip`, `7z`, `tar`, `tar.gz`, `tar.xz`, `tar.bz2`, or `wim`)
    /// using `IOutArchive::UpdateItems`.
    ///
    /// # Contracts
    /// - ZIP output always sets `cu=true` (UTF-8 filenames); 7z sets `he` only when a non-empty password is supplied.
    /// - Compound formats (`tar.gz`, `tar.xz`, `tar.bz2`) run a two-stage `tar` -> outer stream pipeline and
    ///   automatically delete the temporary `.tar` staging file on success, error, or cancellation.
    /// - Returning `false` from `on_progress` aborts with `E_ABORT`, removes any created output files/volumes,
    ///   and returns `EngineError::Cancelled`.
    /// - Returns `EngineError::CompressFailed` if no input items remain after applying `options.filters`.
    pub fn compress(
        &self,
        options: &CompressOptions,
        mut on_progress: Option<ProgressCallback<'_>>,
    ) -> EngineResult<CompressReport> {
        let plan = collect_compress_items(&options.sources, &options.filters);
        if plan.items.is_empty() {
            return Err(EngineError::CompressFailed {
                detail: "no input files remained after applying filter rules".to_string(),
            });
        }

        if let Some(parent) = options.output_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        // Two-stage compound archive creation: tar -> gzip / xz / bzip2.
        if let Some(outer_handler) = options.format.outer_stream_handler() {
            let stage_dir = options
                .output_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let tar_inner_name = format!(
                "{}.tar",
                zipp_core::smart_extract::archive_stem(&options.output_path)
            );
            let stage_tar = stage_dir.join(format!(
                ".7ip-stage-{}-{}.tar",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));

            // Stage 1: pack into uncompressed TAR.
            let stage1 = {
                let has_prog = on_progress.is_some();
                let mut prog_fwd = |ev: ProgressEvent| -> bool {
                    on_progress.as_deref_mut().map_or(true, |cb| cb(ev))
                };
                let prog_opt: Option<ProgressCallback<'_>> = if has_prog {
                    Some(&mut prog_fwd)
                } else {
                    None
                };
                self.run_single_update(
                    "tar",
                    &stage_tar,
                    &plan.items,
                    None,
                    None,
                    CompressFormat::Tar,
                    0,
                    false,
                    options.zip_encryption,
                    prog_opt,
                )
            };
            if let Err(err) = stage1 {
                let _ = fs::remove_file(&stage_tar);
                return Err(err);
            }

            let tar_meta = match fs::metadata(&stage_tar) {
                Ok(m) => m,
                Err(e) => {
                    let _ = fs::remove_file(&stage_tar);
                    return Err(EngineError::Io(e));
                }
            };
            let tar_item = SourceItem {
                disk_path: stage_tar.clone(),
                archive_path: tar_inner_name,
                is_dir: false,
                size: tar_meta.len(),
                mtime: tar_meta.modified().ok().and_then(|st| {
                    st.duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|d| zipp_core::FileTime {
                            unix_seconds: d.as_secs() as i64,
                        })
                }),
                attrib: 0x20,
            };

            // Stage 2: compress the staged TAR with gzip / xz / bzip2.
            let stage2 = self.run_single_update(
                outer_handler,
                &options.output_path,
                &[tar_item],
                None,
                options.volume_bytes,
                options.format,
                options.level,
                false,
                options.zip_encryption,
                on_progress,
            );
            let _ = fs::remove_file(&stage_tar);
            let output_files = stage2?;

            let output_bytes: u64 = output_files
                .iter()
                .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
                .sum();

            return Ok(CompressReport {
                output_files,
                files_added: plan.included_files,
                dirs_added: plan.included_dirs,
                excluded_count: plan.excluded_count,
                input_bytes: plan.total_bytes,
                output_bytes,
            });
        }

        let password = if options.format.supports_encryption() {
            options.password.as_deref()
        } else {
            None
        };
        let output_files = self.run_single_update(
            options.format.format_name(),
            &options.output_path,
            &plan.items,
            password,
            options.volume_bytes,
            options.format,
            options.level,
            options.encrypt_headers,
            options.zip_encryption,
            on_progress,
        )?;

        let output_bytes: u64 = output_files
            .iter()
            .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
            .sum();

        Ok(CompressReport {
            output_files,
            files_added: plan.included_files,
            dirs_added: plan.included_dirs,
            excluded_count: plan.excluded_count,
            input_bytes: plan.total_bytes,
            output_bytes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_single_update(
        &self,
        handler_name: &str,
        output_path: &std::path::Path,
        items: &[SourceItem],
        password: Option<&str>,
        volume_bytes: Option<u64>,
        format: CompressFormat,
        level: u32,
        encrypt_headers: bool,
        zip_encryption: zipp_core::ZipEncryption,
        on_progress: Option<ProgressCallback<'_>>,
    ) -> EngineResult<Vec<std::path::PathBuf>> {
        let loaded_fmt = self
            .lib()
            .formats
            .iter()
            .find(|f| f.info.can_update && f.info.name.eq_ignore_ascii_case(handler_name))
            .ok_or_else(|| EngineError::UnsupportedFormat {
                path: output_path.to_path_buf(),
            })?;

        let raw_out = self
            .lib()
            .create_object(&loaded_fmt.clsid, &IID_IOUT_ARCHIVE)?;
        let out_archive = unsafe { OutArchivePtr::from_raw(raw_out.cast()) };

        apply_out_properties(
            &out_archive,
            format,
            level,
            password,
            encrypt_headers,
            zip_encryption,
        )?;

        let cb = UpdateCallback::new(items, password, on_progress);

        let mut output_files = Vec::new();
        let hr = if let Some(vol_size) = volume_bytes.filter(|v| *v > 0) {
            let created = Rc::new(RefCell::new(Vec::new()));
            let stream =
                MultiVolOutStream::new(output_path.to_path_buf(), vol_size, Rc::clone(&created));
            let hr = unsafe {
                (out_archive.vtbl().update_items)(
                    out_archive.as_ptr(),
                    stream.cast(),
                    items.len() as u32,
                    cb.cast(),
                )
            };
            unsafe {
                MultiVolOutStream::release_raw(stream);
            }
            output_files.extend(created.borrow().iter().cloned());
            hr
        } else {
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(output_path)?;
            let stream = RandomOutFileStream::new(file, output_path.to_path_buf());
            let hr = unsafe {
                (out_archive.vtbl().update_items)(
                    out_archive.as_ptr(),
                    stream.cast(),
                    items.len() as u32,
                    cb.cast(),
                )
            };
            unsafe {
                RandomOutFileStream::release_raw(stream);
            }
            output_files.push(output_path.to_path_buf());
            hr
        };

        let (cancelled, op_err) = UpdateCallback::finalize(cb);

        if cancelled || hr == E_ABORT {
            for f in &output_files {
                let _ = fs::remove_file(f);
            }
            return Err(EngineError::Cancelled);
        }
        if let Some((_code, detail)) = op_err {
            return Err(EngineError::CompressFailed { detail });
        }
        if hr != S_OK {
            return Err(EngineError::ComError {
                hr: hr as u32,
                detail: format!("IOutArchive::UpdateItems({handler_name}) failed"),
            });
        }

        Ok(output_files)
    }
}

fn apply_out_properties(
    out_archive: &OutArchivePtr,
    format: CompressFormat,
    level: u32,
    password: Option<&str>,
    encrypt_headers: bool,
    zip_encryption: zipp_core::ZipEncryption,
) -> EngineResult<()> {
    let mut set_props_ptr: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        (out_archive.vtbl().base.query_interface)(
            out_archive.as_ptr(),
            &IID_ISET_PROPERTIES,
            &mut set_props_ptr,
        )
    };
    if hr != S_OK || set_props_ptr.is_null() {
        return Ok(());
    }

    let mut pairs: Vec<(String, PropVariant)> = Vec::new();
    let has_pw = password.is_some_and(|p| !p.is_empty());

    match format {
        CompressFormat::SevenZip => {
            pairs.push(("x".to_string(), PropVariant::from_u32(level.min(9))));
            pairs.push(("mt".to_string(), PropVariant::from_bool(true)));
            if has_pw {
                pairs.push(("he".to_string(), PropVariant::from_bool(encrypt_headers)));
            }
        }
        CompressFormat::Zip => {
            pairs.push(("x".to_string(), PropVariant::from_u32(level.min(9))));
            pairs.push(("cu".to_string(), PropVariant::from_bool(true))); // Always store UTF-8 filenames
            pairs.push(("mt".to_string(), PropVariant::from_bool(true)));
            if has_pw {
                pairs.push((
                    "em".to_string(),
                    PropVariant::from_bstr(zip_encryption.sevenz_method()),
                ));
            }
        }
        CompressFormat::TarGz | CompressFormat::TarXz | CompressFormat::TarBz2 => {
            // Single-stream handlers (gzip/xz/bzip2) accept level `x` (1..=9; clamp 0 -> 1).
            pairs.push(("x".to_string(), PropVariant::from_u32(level.clamp(1, 9))));
        }
        CompressFormat::Tar | CompressFormat::Wim => {}
    }

    if !pairs.is_empty() {
        let wide_names: Vec<Vec<u16>> = pairs
            .iter()
            .map(|(k, _)| k.encode_utf16().chain(std::iter::once(0)).collect())
            .collect();
        let name_ptrs: Vec<*const u16> = wide_names.iter().map(|w| w.as_ptr()).collect();
        let values_ptr = {
            let mut vals = Vec::with_capacity(pairs.len());
            for (_, v) in &mut pairs {
                vals.push(std::mem::replace(v, PropVariant::empty()));
            }
            vals
        };

        #[repr(C)]
        struct SetPropsObj {
            vtbl: *const ISetPropertiesVtbl,
        }
        let sp = set_props_ptr.cast::<SetPropsObj>();
        let set_hr = unsafe {
            ((*(*sp).vtbl).set_properties)(
                set_props_ptr,
                name_ptrs.as_ptr(),
                values_ptr.as_ptr(),
                values_ptr.len() as u32,
            )
        };
        unsafe {
            ((*(*sp).vtbl).base.release)(set_props_ptr);
        }
        if set_hr != S_OK {
            return Err(EngineError::ComError {
                hr: set_hr as u32,
                detail: "ISetProperties::SetProperties failed".to_string(),
            });
        }
    } else {
        #[repr(C)]
        struct UnknownObj {
            vtbl: *const IUnknownVtbl,
        }
        unsafe {
            let u = set_props_ptr.cast::<UnknownObj>();
            ((*(*u).vtbl).release)(set_props_ptr);
        }
    }

    Ok(())
}
