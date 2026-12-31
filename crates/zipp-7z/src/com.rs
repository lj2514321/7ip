//! Minimal `#[repr(C)]` COM definitions for 7-Zip (`7z.dll` / `7z.so` ABI boundary).
//! All `unsafe` COM memory management lives strictly inside `zipp-7z`.

use std::ffi::c_void;
use std::mem::ManuallyDrop;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const fn sevenz_iid(group: u8, id: u8) -> Guid {
    Guid {
        data1: 0x2317_0F69,
        data2: 0x40C1,
        data3: 0x278A,
        data4: [0x00, 0x00, 0x00, group, 0x00, id, 0x00, 0x00],
    }
}

pub const IID_IUNKNOWN: Guid = Guid {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

pub const IID_IPROGRESS: Guid = sevenz_iid(0x00, 0x05);
pub const IID_ISEQUENTIAL_IN_STREAM: Guid = sevenz_iid(0x03, 0x01);
pub const IID_ISEQUENTIAL_OUT_STREAM: Guid = sevenz_iid(0x03, 0x02);
pub const IID_IIN_STREAM: Guid = sevenz_iid(0x03, 0x03);
pub const IID_IOUT_STREAM: Guid = sevenz_iid(0x03, 0x04);
pub const IID_ICRYPTO_GET_TEXT_PASSWORD: Guid = sevenz_iid(0x05, 0x10);
pub const IID_ICRYPTO_GET_TEXT_PASSWORD2: Guid = sevenz_iid(0x05, 0x11);
pub const IID_ISET_PROPERTIES: Guid = sevenz_iid(0x06, 0x03);
pub const IID_IARCHIVE_OPEN_CALLBACK: Guid = sevenz_iid(0x06, 0x10);
pub const IID_IARCHIVE_EXTRACT_CALLBACK: Guid = sevenz_iid(0x06, 0x20);
pub const IID_IARCHIVE_OPEN_VOLUME_CALLBACK: Guid = sevenz_iid(0x06, 0x30);
pub const IID_IARCHIVE_OPEN_SET_SUB_ARCHIVE_NAME: Guid = sevenz_iid(0x06, 0x50);
pub const IID_IIN_ARCHIVE: Guid = sevenz_iid(0x06, 0x60);
pub const IID_IARCHIVE_UPDATE_CALLBACK: Guid = sevenz_iid(0x06, 0x80);
pub const IID_IOUT_ARCHIVE: Guid = sevenz_iid(0x06, 0xA0);

pub type HResult = i32;
pub type Bstr = *mut u16;

pub const S_OK: HResult = 0;
pub const S_FALSE: HResult = 1;
pub const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
pub const E_ABORT: HResult = 0x8000_4004u32 as i32;
pub const E_FAIL: HResult = 0x8000_4005u32 as i32;
pub const E_OUTOFMEMORY: HResult = 0x8007_000Eu32 as i32;

// 7-Zip handler property IDs (NHandlerPropID from IArchive.h)
pub const HANDLER_PROP_NAME: u32 = 0;
pub const HANDLER_PROP_CLASS_ID: u32 = 1;
pub const HANDLER_PROP_EXTENSION: u32 = 2;
pub const HANDLER_PROP_UPDATE: u32 = 4;
pub const HANDLER_PROP_SIGNATURE: u32 = 6;
pub const HANDLER_PROP_MULTI_SIGNATURE: u32 = 7;
pub const HANDLER_PROP_SIGNATURE_OFFSET: u32 = 8;

// 7-Zip archive item property IDs (kpid*)
pub const KPID_PATH: u32 = 3;
pub const KPID_NAME: u32 = 4;
pub const KPID_EXTENSION: u32 = 5;
pub const KPID_IS_DIR: u32 = 6;
pub const KPID_SIZE: u32 = 7;
pub const KPID_PACK_SIZE: u32 = 8;
pub const KPID_ATTRIB: u32 = 9;
pub const KPID_CTIME: u32 = 10;
pub const KPID_ATIME: u32 = 11;
pub const KPID_MTIME: u32 = 12;
pub const KPID_CRC: u32 = 19;
pub const KPID_ENCRYPTED: u32 = 15;
pub const KPID_IS_ANTI: u32 = 21;
pub const KPID_METHOD: u32 = 22;

// Extract ask modes (NAskMode)
pub const ASK_MODE_EXTRACT: i32 = 0;
pub const ASK_MODE_TEST: i32 = 1;
pub const ASK_MODE_SKIP: i32 = 2;

// Operation results (NOperationResult)
pub const OP_RES_OK: i32 = 0;
pub const OP_RES_UNSUPPORTED_METHOD: i32 = 1;
pub const OP_RES_DATA_ERROR: i32 = 2;
pub const OP_RES_CRC_ERROR: i32 = 3;
pub const OP_RES_UNAVAILABLE: i32 = 4;
pub const OP_RES_UNEXPECTED_END: i32 = 5;
pub const OP_RES_DATA_AFTER_END: i32 = 6;
pub const OP_RES_IS_NOT_ARC: i32 = 7;
pub const OP_RES_HEADERS_ERROR: i32 = 8;
pub const OP_RES_WRONG_PASSWORD: i32 = 9;

// VARTYPE constants
pub const VT_EMPTY: u16 = 0;
pub const VT_I4: u16 = 3;
pub const VT_BSTR: u16 = 8;
pub const VT_BOOL: u16 = 11;
pub const VT_UI1: u16 = 17;
pub const VT_UI2: u16 = 18;
pub const VT_UI4: u16 = 19;
pub const VT_UI8: u16 = 21;
pub const VT_FILETIME: u16 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileTimeRaw {
    pub low: u32,
    pub high: u32,
}

#[repr(C)]
pub union PropVariantData {
    pub bool_val: i16,
    pub i4_val: i32,
    pub u1_val: u8,
    pub u2_val: u16,
    pub u4_val: u32,
    pub u8_val: u64,
    pub bstr_val: Bstr,
    pub filetime: FileTimeRaw,
    pub raw: [u8; 16],
}

/// Windows `PROPVARIANT` layout (24 bytes on x64, 16 bytes on x86).
#[repr(C)]
pub struct PropVariant {
    pub vt: u16,
    pub reserved1: u16,
    pub reserved2: u16,
    pub reserved3: u16,
    pub data: PropVariantData,
}

impl Default for PropVariant {
    fn default() -> Self {
        Self::empty()
    }
}

impl PropVariant {
    pub fn empty() -> Self {
        Self {
            vt: VT_EMPTY,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: PropVariantData { raw: [0; 16] },
        }
    }

    pub fn from_bool(val: bool) -> Self {
        Self {
            vt: VT_BOOL,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: PropVariantData {
                bool_val: if val { -1 } else { 0 },
            },
        }
    }

    pub fn from_u32(val: u32) -> Self {
        Self {
            vt: VT_UI4,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: PropVariantData { u4_val: val },
        }
    }

    pub fn from_u64(val: u64) -> Self {
        Self {
            vt: VT_UI8,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: PropVariantData { u8_val: val },
        }
    }

    pub fn from_bstr(s: &str) -> Self {
        Self {
            vt: VT_BSTR,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: PropVariantData {
                bstr_val: unsafe { alloc_bstr(s) },
            },
        }
    }

    pub fn from_unix_seconds(unix_seconds: i64) -> Self {
        const EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;
        let ft = (unix_seconds as i128 * 10_000_000 + EPOCH_DIFF_100NS).max(0) as u64;
        Self {
            vt: VT_FILETIME,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: PropVariantData {
                filetime: FileTimeRaw {
                    low: (ft & 0xFFFF_FFFF) as u32,
                    high: (ft >> 32) as u32,
                },
            },
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        if self.vt == VT_BOOL {
            unsafe { Some(self.data.bool_val != 0) }
        } else {
            None
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        unsafe {
            match self.vt {
                VT_UI8 => Some(self.data.u8_val),
                VT_UI4 => Some(self.data.u4_val as u64),
                VT_UI2 => Some(self.data.u2_val as u64),
                VT_UI1 => Some(self.data.u1_val as u64),
                VT_I4 if self.data.i4_val >= 0 => Some(self.data.i4_val as u64),
                _ => None,
            }
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    pub fn as_filetime_u64(&self) -> Option<u64> {
        if self.vt == VT_FILETIME {
            unsafe {
                let ft = self.data.filetime;
                Some(((ft.high as u64) << 32) | (ft.low as u64))
            }
        } else {
            None
        }
    }

    pub fn as_string(&self) -> Option<String> {
        if self.vt != VT_BSTR {
            return None;
        }
        unsafe { bstr_to_string(self.data.bstr_val) }
    }

    pub fn as_bstr_bytes(&self) -> Option<Vec<u8>> {
        if self.vt != VT_BSTR {
            return None;
        }
        unsafe {
            let ptr = self.data.bstr_val;
            if ptr.is_null() {
                return Some(Vec::new());
            }
            let byte_len = *(ptr.cast::<u8>().sub(4) as *const u32) as usize;
            let slice = std::slice::from_raw_parts(ptr.cast::<u8>(), byte_len);
            Some(slice.to_vec())
        }
    }

    pub fn clear(&mut self) {
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::System::Com::StructuredStorage::PropVariantClear(
                self as *mut PropVariant as *mut _,
            );
        }
        #[cfg(not(windows))]
        {
            if self.vt == VT_BSTR {
                unsafe {
                    if !self.data.bstr_val.is_null() {
                        free_bstr(self.data.bstr_val);
                    }
                }
            }
            *self = Self::empty();
        }
    }
}

impl Drop for PropVariant {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(windows)]
pub unsafe fn alloc_bstr(s: &str) -> Bstr {
    let utf16: Vec<u16> = s.encode_utf16().collect();
    windows_sys::Win32::Foundation::SysAllocStringLen(utf16.as_ptr(), utf16.len() as u32).cast_mut()
}

#[cfg(windows)]
pub unsafe fn free_bstr(ptr: Bstr) {
    if !ptr.is_null() {
        windows_sys::Win32::Foundation::SysFreeString(ptr);
    }
}

#[cfg(not(windows))]
pub unsafe fn alloc_bstr(_s: &str) -> Bstr {
    std::ptr::null_mut()
}

#[cfg(not(windows))]
pub unsafe fn free_bstr(_ptr: Bstr) {}

pub unsafe fn bstr_to_string(ptr: Bstr) -> Option<String> {
    if ptr.is_null() {
        return Some(String::new());
    }
    let byte_len = *(ptr.cast::<u8>().sub(4) as *const u32) as usize;
    let utf16_len = byte_len / 2;
    let slice = std::slice::from_raw_parts(ptr, utf16_len);
    Some(String::from_utf16_lossy(slice))
}

#[repr(C)]
pub struct IUnknownVtbl {
    pub query_interface:
        unsafe extern "system" fn(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HResult,
    pub add_ref: unsafe extern "system" fn(this: *mut c_void) -> u32,
    pub release: unsafe extern "system" fn(this: *mut c_void) -> u32,
}

#[repr(C)]
pub struct ISequentialInStreamVtbl {
    pub base: IUnknownVtbl,
    pub read: unsafe extern "system" fn(
        this: *mut c_void,
        data: *mut c_void,
        size: u32,
        processed_size: *mut u32,
    ) -> HResult,
}

#[repr(C)]
pub struct IInStreamVtbl {
    pub base: ISequentialInStreamVtbl,
    pub seek: unsafe extern "system" fn(
        this: *mut c_void,
        offset: i64,
        seek_origin: u32,
        new_position: *mut u64,
    ) -> HResult,
}

#[repr(C)]
pub struct ISequentialOutStreamVtbl {
    pub base: IUnknownVtbl,
    pub write: unsafe extern "system" fn(
        this: *mut c_void,
        data: *const c_void,
        size: u32,
        processed_size: *mut u32,
    ) -> HResult,
}

#[repr(C)]
pub struct IOutStreamVtbl {
    pub base: ISequentialOutStreamVtbl,
    pub seek: unsafe extern "system" fn(
        this: *mut c_void,
        offset: i64,
        seek_origin: u32,
        new_position: *mut u64,
    ) -> HResult,
    pub set_size: unsafe extern "system" fn(this: *mut c_void, new_size: u64) -> HResult,
}

#[repr(C)]
pub struct ISetPropertiesVtbl {
    pub base: IUnknownVtbl,
    pub set_properties: unsafe extern "system" fn(
        this: *mut c_void,
        names: *const *const u16,
        values: *const PropVariant,
        num_props: u32,
    ) -> HResult,
}

#[repr(C)]
pub struct ICryptoGetTextPassword2Vtbl {
    pub base: IUnknownVtbl,
    pub crypto_get_text_password2: unsafe extern "system" fn(
        this: *mut c_void,
        password_is_defined: *mut i32,
        password: *mut Bstr,
    ) -> HResult,
}

#[repr(C)]
pub struct IArchiveUpdateCallbackVtbl {
    pub base: IUnknownVtbl,
    // IProgress
    pub set_total: unsafe extern "system" fn(this: *mut c_void, total: u64) -> HResult,
    pub set_completed:
        unsafe extern "system" fn(this: *mut c_void, complete_value: *const u64) -> HResult,
    // IArchiveUpdateCallback
    pub get_update_item_info: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        new_data: *mut i32,
        new_properties: *mut i32,
        index_in_archive: *mut u32,
    ) -> HResult,
    pub get_property: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        prop_id: u32,
        value: *mut PropVariant,
    ) -> HResult,
    pub get_stream: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        in_stream: *mut *mut c_void,
    ) -> HResult,
    pub set_operation_result:
        unsafe extern "system" fn(this: *mut c_void, operation_result: i32) -> HResult,
}

#[repr(C)]
pub struct IOutArchiveVtbl {
    pub base: IUnknownVtbl,
    pub update_items: unsafe extern "system" fn(
        this: *mut c_void,
        out_stream: *mut c_void,
        num_items: u32,
        update_callback: *mut c_void,
    ) -> HResult,
    pub get_file_time_type:
        unsafe extern "system" fn(this: *mut c_void, time_type: *mut u32) -> HResult,
}

#[repr(C)]
pub struct IOutArchiveObj {
    pub vtbl: *const IOutArchiveVtbl,
}

pub struct OutArchivePtr {
    raw: *mut IOutArchiveObj,
}

impl OutArchivePtr {
    pub unsafe fn from_raw(raw: *mut IOutArchiveObj) -> Self {
        Self { raw }
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.raw.cast()
    }

    pub fn vtbl(&self) -> &IOutArchiveVtbl {
        unsafe { &*(*self.raw).vtbl }
    }
}

impl Drop for OutArchivePtr {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = (self.vtbl().base.release)(self.as_ptr());
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

#[repr(C)]
pub struct IArchiveOpenCallbackVtbl {
    pub base: IUnknownVtbl,
    pub set_total: unsafe extern "system" fn(
        this: *mut c_void,
        files: *const u64,
        bytes: *const u64,
    ) -> HResult,
    pub set_completed: unsafe extern "system" fn(
        this: *mut c_void,
        files: *const u64,
        bytes: *const u64,
    ) -> HResult,
}

#[repr(C)]
pub struct IArchiveOpenVolumeCallbackVtbl {
    pub base: IUnknownVtbl,
    pub get_property: unsafe extern "system" fn(
        this: *mut c_void,
        prop_id: u32,
        value: *mut PropVariant,
    ) -> HResult,
    pub get_stream: unsafe extern "system" fn(
        this: *mut c_void,
        name: *const u16,
        in_stream: *mut *mut c_void,
    ) -> HResult,
}

#[repr(C)]
pub struct IArchiveOpenSetSubArchiveNameVtbl {
    pub base: IUnknownVtbl,
    pub set_sub_archive_name:
        unsafe extern "system" fn(this: *mut c_void, name: *const u16) -> HResult,
}

#[repr(C)]
pub struct IArchiveExtractCallbackVtbl {
    pub base: IUnknownVtbl,
    // IProgress
    pub set_total: unsafe extern "system" fn(this: *mut c_void, total: u64) -> HResult,
    pub set_completed:
        unsafe extern "system" fn(this: *mut c_void, complete_value: *const u64) -> HResult,
    // IArchiveExtractCallback
    pub get_stream: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        out_stream: *mut *mut c_void,
        ask_extract_mode: i32,
    ) -> HResult,
    pub prepare_operation:
        unsafe extern "system" fn(this: *mut c_void, ask_extract_mode: i32) -> HResult,
    pub set_operation_result: unsafe extern "system" fn(this: *mut c_void, op_res: i32) -> HResult,
}

#[repr(C)]
pub struct ICryptoGetTextPasswordVtbl {
    pub base: IUnknownVtbl,
    pub crypto_get_text_password:
        unsafe extern "system" fn(this: *mut c_void, password: *mut Bstr) -> HResult,
}

#[repr(C)]
pub struct IInArchiveVtbl {
    pub base: IUnknownVtbl,
    pub open: unsafe extern "system" fn(
        this: *mut c_void,
        stream: *mut c_void,
        max_check_start_position: *const u64,
        open_callback: *mut c_void,
    ) -> HResult,
    pub close: unsafe extern "system" fn(this: *mut c_void) -> HResult,
    pub get_number_of_items:
        unsafe extern "system" fn(this: *mut c_void, num_items: *mut u32) -> HResult,
    pub get_property: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        prop_id: u32,
        value: *mut PropVariant,
    ) -> HResult,
    pub extract: unsafe extern "system" fn(
        this: *mut c_void,
        indices: *const u32,
        num_items: u32,
        test_mode: i32,
        extract_callback: *mut c_void,
    ) -> HResult,
    pub get_archive_property: unsafe extern "system" fn(
        this: *mut c_void,
        prop_id: u32,
        value: *mut PropVariant,
    ) -> HResult,
    pub get_number_of_properties:
        unsafe extern "system" fn(this: *mut c_void, num_props: *mut u32) -> HResult,
    pub get_property_info: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        name: *mut Bstr,
        prop_id: *mut u32,
        var_type: *mut u16,
    ) -> HResult,
    pub get_number_of_archive_properties:
        unsafe extern "system" fn(this: *mut c_void, num_props: *mut u32) -> HResult,
    pub get_archive_property_info: unsafe extern "system" fn(
        this: *mut c_void,
        index: u32,
        name: *mut Bstr,
        prop_id: *mut u32,
        var_type: *mut u16,
    ) -> HResult,
}

#[repr(C)]
pub struct IInArchiveObj {
    pub vtbl: *const IInArchiveVtbl,
}

/// Safe RAII wrapper holding a reference-counted `IInArchive*`.
pub struct InArchivePtr {
    raw: *mut IInArchiveObj,
}

impl InArchivePtr {
    pub unsafe fn from_raw(raw: *mut IInArchiveObj) -> Self {
        Self { raw }
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.raw.cast()
    }

    pub fn vtbl(&self) -> &IInArchiveVtbl {
        unsafe { &*(*self.raw).vtbl }
    }

    pub fn close(&self) {
        unsafe {
            let _ = (self.vtbl().close)(self.as_ptr());
        }
    }
}

impl Drop for InArchivePtr {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = (self.vtbl().close)(self.as_ptr());
                let _ = (self.vtbl().base.release)(self.as_ptr());
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

/// Helper to consume an owned `Box<T>` into a COM refcounted pointer and return `ManuallyDrop` guard.
pub fn into_raw_com<T>(val: T) -> *mut T {
    Box::into_raw(Box::new(val))
}

pub unsafe fn add_ref_helper(ptr: *mut c_void, count: &std::sync::atomic::AtomicU32) -> u32 {
    let _ = ptr;
    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

pub unsafe fn release_helper<T>(this: *mut T, count: &std::sync::atomic::AtomicU32) -> u32 {
    let prev = count.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    if prev == 1 {
        let _ = ManuallyDrop::into_inner(ManuallyDrop::new(Box::from_raw(this)));
    }
    prev.saturating_sub(1)
}
