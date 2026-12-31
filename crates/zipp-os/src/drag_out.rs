//! Windows OLE Drag-Out (`DoDragDrop` + lazy `CF_HDROP` `IDataObject`).
//!
//! Decompression is strictly deferred until the drop target calls `IDataObject::GetData(CF_HDROP)`,
//! so dragging inside the window or cancelling with Esc causes zero disk I/O.

use std::path::PathBuf;

use crate::OsError;

/// Clean up expired `%TEMP%\zipp-drag\*` folders from previous drag-out operations.
pub fn cleanup_stale_drag_temp(max_age_secs: u64) {
    let root = std::env::temp_dir().join("zipp-drag");
    let Ok(read_dir) = std::fs::read_dir(&root) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if let Ok(age) = now.duration_since(modified) {
            if age.as_secs() >= max_age_secs {
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

#[cfg(windows)]
pub mod imp {
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};

    use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
    };
    use windows_sys::Win32::System::Ole::{DoDragDrop, OleInitialize, OleUninitialize, CF_HDROP};

    use crate::OsError;

    type HResult = i32;

    const S_OK: HResult = 0;
    const S_FALSE: HResult = 1;
    const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
    const E_POINTER: HResult = 0x8000_4003u32 as i32;
    const E_FAIL: HResult = 0x8000_4005u32 as i32;
    const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;
    const E_OUTOFMEMORY: HResult = 0x8007_000Eu32 as i32;
    const DV_E_FORMATETC: HResult = 0x8004_0064u32 as i32;
    const OLE_E_ADVISENOTSUPPORTED: HResult = 0x8004_0003u32 as i32;
    const DRAGDROP_S_DROP: HResult = 0x0004_0100;
    const DRAGDROP_S_CANCEL: HResult = 0x0004_0101;
    const DRAGDROP_S_USEDEFAULTCURSORS: HResult = 0x0004_0102;
    const DROPEFFECT_COPY: u32 = 1;
    const DVASPECT_CONTENT: u32 = 1;
    const TYMED_HGLOBAL: u32 = 1;
    const MK_LBUTTON: u32 = 0x0001;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    pub const IID_IUNKNOWN: Guid = Guid {
        data1: 0x0000_0000,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    pub const IID_IDATAOBJECT: Guid = Guid {
        data1: 0x0000_010E,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    pub const IID_IDROPSOURCE: Guid = Guid {
        data1: 0x0000_0121,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    pub const IID_IENUMFORMATETC: Guid = Guid {
        data1: 0x0000_0103,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct FormatEtc {
        pub cf_format: u16,
        pub ptd: *mut c_void,
        pub dw_aspect: u32,
        pub lindex: i32,
        pub tymed: u32,
    }

    #[repr(C)]
    pub struct StgMedium {
        pub tymed: u32,
        pub hglobal: HGLOBAL,
        pub unk_for_release: *mut c_void,
    }

    #[repr(C)]
    struct DropFilesHeader {
        p_files: u32,
        pt_x: i32,
        pt_y: i32,
        f_nc: i32,
        f_wide: i32,
    }

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IEnumFormatEtcVtbl {
        base: IUnknownVtbl,
        next: unsafe extern "system" fn(*mut c_void, u32, *mut FormatEtc, *mut u32) -> HResult,
        skip: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
        reset: unsafe extern "system" fn(*mut c_void) -> HResult,
        clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
    }

    #[repr(C)]
    pub struct IDataObjectVtbl {
        base: IUnknownVtbl,
        pub get_data:
            unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut StgMedium) -> HResult,
        get_data_here:
            unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut StgMedium) -> HResult,
        pub query_get_data: unsafe extern "system" fn(*mut c_void, *const FormatEtc) -> HResult,
        get_canonical_format_etc:
            unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut FormatEtc) -> HResult,
        set_data: unsafe extern "system" fn(
            *mut c_void,
            *const FormatEtc,
            *const StgMedium,
            i32,
        ) -> HResult,
        pub enum_format_etc:
            unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult,
        d_advise: unsafe extern "system" fn(
            *mut c_void,
            *const FormatEtc,
            u32,
            *mut c_void,
            *mut u32,
        ) -> HResult,
        d_unadvise: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
        enum_d_advise: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
    }

    #[repr(C)]
    struct IDropSourceVtbl {
        base: IUnknownVtbl,
        query_continue_drag: unsafe extern "system" fn(*mut c_void, i32, u32) -> HResult,
        give_feedback: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
    }

    pub fn hdrop_format_etc() -> FormatEtc {
        FormatEtc {
            cf_format: CF_HDROP,
            ptd: ptr::null_mut(),
            dw_aspect: DVASPECT_CONTENT,
            lindex: -1,
            tymed: TYMED_HGLOBAL,
        }
    }

    fn matches_hdrop(fmt: &FormatEtc) -> bool {
        fmt.cf_format == CF_HDROP
            && fmt.dw_aspect == DVASPECT_CONTENT
            && (fmt.tymed & TYMED_HGLOBAL) != 0
    }

    /// Build a Windows `CF_HDROP` `HGLOBAL` from file/folder paths.
    pub fn build_hdrop(paths: &[PathBuf]) -> Result<HGLOBAL, OsError> {
        let mut wide: Vec<u16> = Vec::new();
        for p in paths {
            wide.extend(p.to_string_lossy().encode_utf16());
            wide.push(0);
        }
        wide.push(0); // Double-null terminator.

        let header_size = std::mem::size_of::<DropFilesHeader>();
        let payload_bytes = wide.len() * std::mem::size_of::<u16>();
        let total_bytes = header_size + payload_bytes;

        unsafe {
            let hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes);
            if hmem.is_null() {
                return Err(OsError::Failed("GlobalAlloc failed for CF_HDROP".to_string()));
            }
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                GlobalFree(hmem);
                return Err(OsError::Failed("GlobalLock failed for CF_HDROP".to_string()));
            }
            let header = ptr.cast::<DropFilesHeader>();
            (*header) = DropFilesHeader {
                p_files: header_size as u32,
                pt_x: 0,
                pt_y: 0,
                f_nc: 0,
                f_wide: 1,
            };
            let dest = ptr.cast::<u8>().add(header_size).cast::<u16>();
            ptr::copy_nonoverlapping(wide.as_ptr(), dest, wide.len());
            GlobalUnlock(hmem);
            Ok(hmem)
        }
    }

    // --- IEnumFORMATETC ---

    #[repr(C)]
    struct EnumFormatEtcObj {
        vtbl: *const IEnumFormatEtcVtbl,
        ref_count: AtomicU32,
        index: usize,
    }

    static ENUM_FMT_VTBL: IEnumFormatEtcVtbl = IEnumFormatEtcVtbl {
        base: IUnknownVtbl {
            query_interface: enum_qi,
            add_ref: enum_add_ref,
            release: enum_release,
        },
        next: enum_next,
        skip: enum_skip,
        reset: enum_reset,
        clone: enum_clone,
    };

    impl EnumFormatEtcObj {
        fn new(index: usize) -> *mut Self {
            Box::into_raw(Box::new(Self {
                vtbl: &ENUM_FMT_VTBL,
                ref_count: AtomicU32::new(1),
                index,
            }))
        }
    }

    unsafe extern "system" fn enum_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> HResult {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        let iid = *riid;
        if iid == IID_IUNKNOWN || iid == IID_IENUMFORMATETC {
            enum_add_ref(this);
            *ppv = this;
            S_OK
        } else {
            *ppv = ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn enum_add_ref(this: *mut c_void) -> u32 {
        (*(this.cast::<EnumFormatEtcObj>()))
            .ref_count
            .fetch_add(1, Ordering::Relaxed)
            + 1
    }

    unsafe extern "system" fn enum_release(this: *mut c_void) -> u32 {
        let me = this.cast::<EnumFormatEtcObj>();
        let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(me));
        }
        prev.saturating_sub(1)
    }

    unsafe extern "system" fn enum_next(
        this: *mut c_void,
        celt: u32,
        rgelt: *mut FormatEtc,
        pcelt_fetched: *mut u32,
    ) -> HResult {
        if rgelt.is_null() {
            return E_POINTER;
        }
        let me = &mut *(this.cast::<EnumFormatEtcObj>());
        let mut fetched = 0u32;
        if celt > 0 && me.index == 0 {
            *rgelt = hdrop_format_etc();
            me.index = 1;
            fetched = 1;
        }
        if !pcelt_fetched.is_null() {
            *pcelt_fetched = fetched;
        }
        if fetched == celt {
            S_OK
        } else {
            S_FALSE
        }
    }

    unsafe extern "system" fn enum_skip(this: *mut c_void, celt: u32) -> HResult {
        let me = &mut *(this.cast::<EnumFormatEtcObj>());
        me.index = (me.index + celt as usize).min(1);
        if celt == 0 || me.index == 0 {
            S_OK
        } else {
            S_FALSE
        }
    }

    unsafe extern "system" fn enum_reset(this: *mut c_void) -> HResult {
        let me = &mut *(this.cast::<EnumFormatEtcObj>());
        me.index = 0;
        S_OK
    }

    unsafe extern "system" fn enum_clone(this: *mut c_void, ppenum: *mut *mut c_void) -> HResult {
        if ppenum.is_null() {
            return E_POINTER;
        }
        let me = &*(this.cast::<EnumFormatEtcObj>());
        *ppenum = EnumFormatEtcObj::new(me.index).cast();
        S_OK
    }

    // --- Lazy IDataObject ---

    type MaterializerFn = Box<dyn FnOnce() -> Result<Vec<PathBuf>, String>>;

    #[repr(C)]
    pub struct LazyHdropDataObject {
        pub vtbl: *const IDataObjectVtbl,
        ref_count: AtomicU32,
        materializer: RefCell<Option<MaterializerFn>>,
        cached_paths: RefCell<Option<Vec<PathBuf>>>,
        pub last_error: RefCell<Option<String>>,
    }

    static DATA_OBJ_VTBL: IDataObjectVtbl = IDataObjectVtbl {
        base: IUnknownVtbl {
            query_interface: do_qi,
            add_ref: do_add_ref,
            release: do_release,
        },
        get_data: do_get_data,
        get_data_here: do_get_data_here,
        query_get_data: do_query_get_data,
        get_canonical_format_etc: do_get_canonical,
        set_data: do_set_data,
        enum_format_etc: do_enum_format_etc,
        d_advise: do_d_advise,
        d_unadvise: do_d_unadvise,
        enum_d_advise: do_enum_d_advise,
    };

    impl LazyHdropDataObject {
        pub fn new(materializer: MaterializerFn) -> *mut Self {
            Box::into_raw(Box::new(Self {
                vtbl: &DATA_OBJ_VTBL,
                ref_count: AtomicU32::new(1),
                materializer: RefCell::new(Some(materializer)),
                cached_paths: RefCell::new(None),
                last_error: RefCell::new(None),
            }))
        }

        pub unsafe fn release_raw(ptr: *mut Self) {
            do_release(ptr.cast());
        }
    }

    unsafe extern "system" fn do_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> HResult {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        let iid = *riid;
        if iid == IID_IUNKNOWN || iid == IID_IDATAOBJECT {
            do_add_ref(this);
            *ppv = this;
            S_OK
        } else {
            *ppv = ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn do_add_ref(this: *mut c_void) -> u32 {
        (*(this.cast::<LazyHdropDataObject>()))
            .ref_count
            .fetch_add(1, Ordering::Relaxed)
            + 1
    }

    unsafe extern "system" fn do_release(this: *mut c_void) -> u32 {
        let me = this.cast::<LazyHdropDataObject>();
        let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(me));
        }
        prev.saturating_sub(1)
    }

    unsafe extern "system" fn do_query_get_data(
        _this: *mut c_void,
        pformatetc: *const FormatEtc,
    ) -> HResult {
        if pformatetc.is_null() {
            return E_POINTER;
        }
        if matches_hdrop(&*pformatetc) {
            S_OK
        } else {
            DV_E_FORMATETC
        }
    }

    unsafe extern "system" fn do_get_data(
        this: *mut c_void,
        pformatetc: *const FormatEtc,
        pmedium: *mut StgMedium,
    ) -> HResult {
        if pformatetc.is_null() || pmedium.is_null() {
            return E_POINTER;
        }
        if !matches_hdrop(&*pformatetc) {
            return DV_E_FORMATETC;
        }
        let me = &*(this.cast::<LazyHdropDataObject>());

        if me.cached_paths.borrow().is_none() {
            let func = me.materializer.borrow_mut().take();
            if let Some(f) = func {
                match f() {
                    Ok(paths) if !paths.is_empty() => {
                        *me.cached_paths.borrow_mut() = Some(paths);
                    }
                    Ok(_) => {
                        *me.last_error.borrow_mut() =
                            Some("drag-out produced no extracted files".to_string());
                        return E_FAIL;
                    }
                    Err(err) => {
                        *me.last_error.borrow_mut() = Some(err);
                        return E_FAIL;
                    }
                }
            } else {
                return E_FAIL;
            }
        }

        let paths_ref = me.cached_paths.borrow();
        let Some(paths) = paths_ref.as_ref() else {
            return E_FAIL;
        };
        match build_hdrop(paths) {
            Ok(hglobal) => {
                *pmedium = StgMedium {
                    tymed: TYMED_HGLOBAL,
                    hglobal,
                    unk_for_release: ptr::null_mut(),
                };
                S_OK
            }
            Err(err) => {
                *me.last_error.borrow_mut() = Some(err.to_string());
                E_OUTOFMEMORY
            }
        }
    }

    unsafe extern "system" fn do_get_data_here(
        _this: *mut c_void,
        _fmt: *const FormatEtc,
        _med: *mut StgMedium,
    ) -> HResult {
        E_NOTIMPL
    }

    unsafe extern "system" fn do_get_canonical(
        _this: *mut c_void,
        fmt_in: *const FormatEtc,
        fmt_out: *mut FormatEtc,
    ) -> HResult {
        if fmt_in.is_null() || fmt_out.is_null() {
            return E_POINTER;
        }
        *fmt_out = *fmt_in;
        (*fmt_out).ptd = ptr::null_mut();
        S_OK
    }

    unsafe extern "system" fn do_set_data(
        _this: *mut c_void,
        _fmt: *const FormatEtc,
        _med: *const StgMedium,
        _release: i32,
    ) -> HResult {
        E_NOTIMPL
    }

    unsafe extern "system" fn do_enum_format_etc(
        _this: *mut c_void,
        direction: u32,
        ppenum: *mut *mut c_void,
    ) -> HResult {
        if ppenum.is_null() {
            return E_POINTER;
        }
        // DATADIR_GET = 1
        if direction == 1 {
            *ppenum = EnumFormatEtcObj::new(0).cast();
            S_OK
        } else {
            *ppenum = ptr::null_mut();
            E_NOTIMPL
        }
    }

    unsafe extern "system" fn do_d_advise(
        _this: *mut c_void,
        _fmt: *const FormatEtc,
        _advf: u32,
        _sink: *mut c_void,
        _conn: *mut u32,
    ) -> HResult {
        OLE_E_ADVISENOTSUPPORTED
    }

    unsafe extern "system" fn do_d_unadvise(_this: *mut c_void, _conn: u32) -> HResult {
        OLE_E_ADVISENOTSUPPORTED
    }

    unsafe extern "system" fn do_enum_d_advise(
        _this: *mut c_void,
        ppenum: *mut *mut c_void,
    ) -> HResult {
        if !ppenum.is_null() {
            *ppenum = ptr::null_mut();
        }
        OLE_E_ADVISENOTSUPPORTED
    }

    // --- IDropSource ---

    #[repr(C)]
    struct ZippDropSource {
        vtbl: *const IDropSourceVtbl,
        ref_count: AtomicU32,
    }

    static DROP_SRC_VTBL: IDropSourceVtbl = IDropSourceVtbl {
        base: IUnknownVtbl {
            query_interface: ds_qi,
            add_ref: ds_add_ref,
            release: ds_release,
        },
        query_continue_drag: ds_query_continue,
        give_feedback: ds_give_feedback,
    };

    impl ZippDropSource {
        fn new() -> *mut Self {
            Box::into_raw(Box::new(Self {
                vtbl: &DROP_SRC_VTBL,
                ref_count: AtomicU32::new(1),
            }))
        }
    }

    unsafe extern "system" fn ds_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> HResult {
        if ppv.is_null() || riid.is_null() {
            return E_POINTER;
        }
        let iid = *riid;
        if iid == IID_IUNKNOWN || iid == IID_IDROPSOURCE {
            ds_add_ref(this);
            *ppv = this;
            S_OK
        } else {
            *ppv = ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn ds_add_ref(this: *mut c_void) -> u32 {
        (*(this.cast::<ZippDropSource>()))
            .ref_count
            .fetch_add(1, Ordering::Relaxed)
            + 1
    }

    unsafe extern "system" fn ds_release(this: *mut c_void) -> u32 {
        let me = this.cast::<ZippDropSource>();
        let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(me));
        }
        prev.saturating_sub(1)
    }

    unsafe extern "system" fn ds_query_continue(
        _this: *mut c_void,
        f_escape_pressed: i32,
        grf_key_state: u32,
    ) -> HResult {
        if f_escape_pressed != 0 {
            return DRAGDROP_S_CANCEL;
        }
        if (grf_key_state & MK_LBUTTON) == 0 {
            return DRAGDROP_S_DROP;
        }
        S_OK
    }

    unsafe extern "system" fn ds_give_feedback(_this: *mut c_void, _dw_effect: u32) -> HResult {
        DRAGDROP_S_USEDEFAULTCURSORS
    }

    /// Initiate a synchronous OLE `DoDragDrop` operation with lazy `CF_HDROP` extraction.
    ///
    /// # Contracts
    /// - `materializer` is invoked at most once, strictly when the drop target calls `IDataObject::GetData(CF_HDROP)`.
    /// - Dragging within the source window or cancelling with Esc produces zero disk writes.
    /// - Returns `Ok(true)` if the user dropped onto a target that accepted the copy (`DRAGDROP_S_DROP` with non-zero effect).
    pub fn start_drag_out<F>(materializer: F) -> Result<bool, OsError>
    where
        F: FnOnce() -> Result<Vec<PathBuf>, String> + 'static,
    {
        unsafe {
            let init_hr = OleInitialize(ptr::null());
            let should_uninit = init_hr == S_OK || init_hr == S_FALSE;

            let data_obj = LazyHdropDataObject::new(Box::new(materializer));
            let drop_src = ZippDropSource::new();
            let mut effect: u32 = 0;

            let hr = DoDragDrop(data_obj.cast(), drop_src.cast(), DROPEFFECT_COPY, &mut effect);
            let last_err = (*data_obj).last_error.borrow().clone();

            LazyHdropDataObject::release_raw(data_obj);
            ds_release(drop_src.cast());

            if should_uninit {
                OleUninitialize();
            }

            if let Some(err) = last_err {
                return Err(OsError::Failed(err));
            }
            Ok(hr == DRAGDROP_S_DROP && effect != 0)
        }
    }
}

#[cfg(windows)]
pub fn start_drag_out<F>(materializer: F) -> Result<bool, OsError>
where
    F: FnOnce() -> Result<Vec<PathBuf>, String> + 'static,
{
    imp::start_drag_out(materializer)
}

#[cfg(not(windows))]
pub fn start_drag_out<F>(_materializer: F) -> Result<bool, OsError>
where
    F: FnOnce() -> Result<Vec<PathBuf>, String> + 'static,
{
    Err(OsError::Unsupported)
}
