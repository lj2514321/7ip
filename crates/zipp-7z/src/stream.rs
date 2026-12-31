use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::com::{
    Guid, HResult, IInStreamVtbl, IOutStreamVtbl, ISequentialInStreamVtbl,
    ISequentialOutStreamVtbl, IUnknownVtbl, E_FAIL, E_NOINTERFACE, IID_IIN_STREAM, IID_IOUT_STREAM,
    IID_ISEQUENTIAL_IN_STREAM, IID_ISEQUENTIAL_OUT_STREAM, IID_IUNKNOWN, S_OK,
};

const STREAM_SEEK_SET: u32 = 0;
const STREAM_SEEK_CUR: u32 = 1;
const STREAM_SEEK_END: u32 = 2;

#[repr(C)]
pub struct InFileStream {
    pub vtbl: *const IInStreamVtbl,
    ref_count: AtomicU32,
    file: File,
}

static IN_FILE_STREAM_VTBL: IInStreamVtbl = IInStreamVtbl {
    base: ISequentialInStreamVtbl {
        base: IUnknownVtbl {
            query_interface: in_query_interface,
            add_ref: in_add_ref,
            release: in_release,
        },
        read: in_read,
    },
    seek: in_seek,
};

impl InFileStream {
    pub fn new(file: File) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &IN_FILE_STREAM_VTBL,
            ref_count: AtomicU32::new(1),
            file,
        }))
    }
}

unsafe extern "system" fn in_query_interface(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_IN_STREAM || iid == IID_IIN_STREAM {
        in_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn in_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const InFileStream);
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn in_release(this: *mut c_void) -> u32 {
    let me = this as *mut InFileStream;
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn in_read(
    this: *mut c_void,
    data: *mut c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this as *mut InFileStream);
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    let buf = std::slice::from_raw_parts_mut(data.cast::<u8>(), size as usize);
    match me.file.read(buf) {
        Ok(n) => {
            if !processed_size.is_null() {
                *processed_size = n as u32;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn in_seek(
    this: *mut c_void,
    offset: i64,
    seek_origin: u32,
    new_position: *mut u64,
) -> HResult {
    let me = &mut *(this as *mut InFileStream);
    let pos = match seek_origin {
        STREAM_SEEK_SET => {
            if offset < 0 {
                return E_FAIL;
            }
            SeekFrom::Start(offset as u64)
        }
        STREAM_SEEK_CUR => SeekFrom::Current(offset),
        STREAM_SEEK_END => SeekFrom::End(offset),
        _ => return E_FAIL,
    };
    match me.file.seek(pos) {
        Ok(p) => {
            if !new_position.is_null() {
                *new_position = p;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

// --- MultiVolInStream (virtual concatenated IInStream for `.001`, `.002`, ... split volumes) ---

struct InVolumePart {
    file: File,
    start: u64,
    len: u64,
}

#[repr(C)]
pub struct MultiVolInStream {
    pub vtbl: *const IInStreamVtbl,
    ref_count: AtomicU32,
    parts: Vec<InVolumePart>,
    total_len: u64,
    cursor: u64,
}

static MULTIVOL_IN_VTBL: IInStreamVtbl = IInStreamVtbl {
    base: ISequentialInStreamVtbl {
        base: IUnknownVtbl {
            query_interface: mvin_qi,
            add_ref: mvin_add_ref,
            release: mvin_release,
        },
        read: mvin_read,
    },
    seek: mvin_seek,
};

impl MultiVolInStream {
    pub fn open_volumes(paths: &[std::path::PathBuf]) -> std::io::Result<*mut Self> {
        let mut parts = Vec::with_capacity(paths.len());
        let mut offset = 0u64;
        for p in paths {
            let file = File::open(p)?;
            let len = file.metadata()?.len();
            parts.push(InVolumePart {
                file,
                start: offset,
                len,
            });
            offset = offset.saturating_add(len);
        }
        Ok(Box::into_raw(Box::new(Self {
            vtbl: &MULTIVOL_IN_VTBL,
            ref_count: AtomicU32::new(1),
            parts,
            total_len: offset,
            cursor: 0,
        })))
    }
}

unsafe extern "system" fn mvin_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_IN_STREAM || iid == IID_IIN_STREAM {
        mvin_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn mvin_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<MultiVolInStream>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn mvin_release(this: *mut c_void) -> u32 {
    let me = this.cast::<MultiVolInStream>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn mvin_read(
    this: *mut c_void,
    data: *mut c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this.cast::<MultiVolInStream>());
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 || me.cursor >= me.total_len {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    let out = std::slice::from_raw_parts_mut(data.cast::<u8>(), size as usize);
    let mut total_read = 0usize;

    while total_read < out.len() && me.cursor < me.total_len {
        let Some(part) = me
            .parts
            .iter_mut()
            .find(|p| me.cursor >= p.start && me.cursor < p.start + p.len)
        else {
            break;
        };
        let local_off = me.cursor - part.start;
        let remain_in_part = (part.len - local_off) as usize;
        let want = (out.len() - total_read).min(remain_in_part);
        if part.file.seek(SeekFrom::Start(local_off)).is_err() {
            return E_FAIL;
        }
        match part.file.read(&mut out[total_read..total_read + want]) {
            Ok(0) => break,
            Ok(n) => {
                total_read += n;
                me.cursor += n as u64;
            }
            Err(_) => return E_FAIL,
        }
    }

    if !processed_size.is_null() {
        *processed_size = total_read as u32;
    }
    S_OK
}

unsafe extern "system" fn mvin_seek(
    this: *mut c_void,
    offset: i64,
    seek_origin: u32,
    new_position: *mut u64,
) -> HResult {
    let me = &mut *(this.cast::<MultiVolInStream>());
    let base: i128 = match seek_origin {
        STREAM_SEEK_SET => 0,
        STREAM_SEEK_CUR => me.cursor as i128,
        STREAM_SEEK_END => me.total_len as i128,
        _ => return E_FAIL,
    };
    let next = base + offset as i128;
    if next < 0 {
        return E_FAIL;
    }
    me.cursor = next as u64;
    if !new_position.is_null() {
        *new_position = me.cursor;
    }
    S_OK
}

// --- BoundedOutFileStream (sequential out stream with hard byte cap for compound TAR unwrap) ---

#[repr(C)]
pub struct BoundedOutFileStream {
    pub vtbl: *const ISequentialOutStreamVtbl,
    ref_count: AtomicU32,
    file: File,
    max_bytes: u64,
    written: u64,
    pub exceeded: std::rc::Rc<std::cell::Cell<bool>>,
}

static BOUNDED_OUT_VTBL: ISequentialOutStreamVtbl = ISequentialOutStreamVtbl {
    base: IUnknownVtbl {
        query_interface: bout_qi,
        add_ref: bout_add_ref,
        release: bout_release,
    },
    write: bout_write,
};

impl BoundedOutFileStream {
    pub fn new(
        file: File,
        max_bytes: u64,
        exceeded: std::rc::Rc<std::cell::Cell<bool>>,
    ) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &BOUNDED_OUT_VTBL,
            ref_count: AtomicU32::new(1),
            file,
            max_bytes,
            written: 0,
            exceeded,
        }))
    }
}

unsafe extern "system" fn bout_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_OUT_STREAM {
        bout_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn bout_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<BoundedOutFileStream>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn bout_release(this: *mut c_void) -> u32 {
    let me = this.cast::<BoundedOutFileStream>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        let _ = (*me).file.flush();
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn bout_write(
    this: *mut c_void,
    data: *const c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this.cast::<BoundedOutFileStream>());
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    if me.written.saturating_add(size as u64) > me.max_bytes {
        me.exceeded.set(true);
        return crate::com::E_ABORT;
    }
    let slice = std::slice::from_raw_parts(data.cast::<u8>(), size as usize);
    match me.file.write_all(slice) {
        Ok(()) => {
            me.written += size as u64;
            if !processed_size.is_null() {
                *processed_size = size;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

#[repr(C)]
pub struct OutFileStream {
    pub vtbl: *const ISequentialOutStreamVtbl,
    ref_count: AtomicU32,
    file: File,
    bytes_written: std::rc::Rc<std::cell::Cell<u64>>,
}

static OUT_FILE_STREAM_VTBL: ISequentialOutStreamVtbl = ISequentialOutStreamVtbl {
    base: IUnknownVtbl {
        query_interface: out_file_query_interface,
        add_ref: out_file_add_ref,
        release: out_file_release,
    },
    write: out_file_write,
};

impl OutFileStream {
    pub fn new(file: File, bytes_written: std::rc::Rc<std::cell::Cell<u64>>) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &OUT_FILE_STREAM_VTBL,
            ref_count: AtomicU32::new(1),
            file,
            bytes_written,
        }))
    }
}

unsafe extern "system" fn out_file_query_interface(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_OUT_STREAM {
        out_file_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn out_file_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const OutFileStream);
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn out_file_release(this: *mut c_void) -> u32 {
    let me = this as *mut OutFileStream;
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        let _ = (*me).file.flush();
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn out_file_write(
    this: *mut c_void,
    data: *const c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this as *mut OutFileStream);
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    let slice = std::slice::from_raw_parts(data.cast::<u8>(), size as usize);
    match me.file.write(slice) {
        Ok(n) => {
            if !processed_size.is_null() {
                *processed_size = n as u32;
            }
            me.bytes_written.set(me.bytes_written.get() + n as u64);
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

#[repr(C)]
pub struct MemoryOutStream {
    pub vtbl: *const ISequentialOutStreamVtbl,
    ref_count: AtomicU32,
    buffer: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    max_bytes: u64,
}

static MEMORY_OUT_STREAM_VTBL: ISequentialOutStreamVtbl = ISequentialOutStreamVtbl {
    base: IUnknownVtbl {
        query_interface: mem_out_query_interface,
        add_ref: mem_out_add_ref,
        release: mem_out_release,
    },
    write: mem_out_write,
};

impl MemoryOutStream {
    pub fn new(buffer: std::rc::Rc<std::cell::RefCell<Vec<u8>>>, max_bytes: u64) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &MEMORY_OUT_STREAM_VTBL,
            ref_count: AtomicU32::new(1),
            buffer,
            max_bytes,
        }))
    }
}

unsafe extern "system" fn mem_out_query_interface(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_OUT_STREAM {
        mem_out_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn mem_out_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const MemoryOutStream);
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn mem_out_release(this: *mut c_void) -> u32 {
    let me = this as *mut MemoryOutStream;
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn mem_out_write(
    this: *mut c_void,
    data: *const c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this as *mut MemoryOutStream);
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    let mut buf = me.buffer.borrow_mut();
    if (buf.len() as u64).saturating_add(size as u64) > me.max_bytes {
        return crate::com::E_ABORT;
    }
    let slice = std::slice::from_raw_parts(data.cast::<u8>(), size as usize);
    buf.extend_from_slice(slice);
    if !processed_size.is_null() {
        *processed_size = size;
    }
    S_OK
}

// --- RandomOutFileStream (single-file IOutStream for archive creation) ---

#[repr(C)]
pub struct RandomOutFileStream {
    pub vtbl: *const IOutStreamVtbl,
    ref_count: AtomicU32,
    file: File,
    pub path: std::path::PathBuf,
}

static RANDOM_OUT_VTBL: IOutStreamVtbl = IOutStreamVtbl {
    base: ISequentialOutStreamVtbl {
        base: IUnknownVtbl {
            query_interface: rout_qi,
            add_ref: rout_add_ref,
            release: rout_release,
        },
        write: rout_write,
    },
    seek: rout_seek,
    set_size: rout_set_size,
};

impl RandomOutFileStream {
    pub fn new(file: File, path: std::path::PathBuf) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &RANDOM_OUT_VTBL,
            ref_count: AtomicU32::new(1),
            file,
            path,
        }))
    }

    pub unsafe fn release_raw(ptr: *mut Self) {
        rout_release(ptr.cast());
    }
}

unsafe extern "system" fn rout_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_OUT_STREAM || iid == IID_IOUT_STREAM {
        rout_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn rout_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<RandomOutFileStream>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn rout_release(this: *mut c_void) -> u32 {
    let me = this.cast::<RandomOutFileStream>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        let _ = (*me).file.flush();
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn rout_write(
    this: *mut c_void,
    data: *const c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this.cast::<RandomOutFileStream>());
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    let slice = std::slice::from_raw_parts(data.cast::<u8>(), size as usize);
    match me.file.write(slice) {
        Ok(n) => {
            if !processed_size.is_null() {
                *processed_size = n as u32;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn rout_seek(
    this: *mut c_void,
    offset: i64,
    seek_origin: u32,
    new_position: *mut u64,
) -> HResult {
    let me = &mut *(this.cast::<RandomOutFileStream>());
    let pos = match seek_origin {
        STREAM_SEEK_SET => {
            if offset < 0 {
                return E_FAIL;
            }
            SeekFrom::Start(offset as u64)
        }
        STREAM_SEEK_CUR => SeekFrom::Current(offset),
        STREAM_SEEK_END => SeekFrom::End(offset),
        _ => return E_FAIL,
    };
    match me.file.seek(pos) {
        Ok(p) => {
            if !new_position.is_null() {
                *new_position = p;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn rout_set_size(this: *mut c_void, new_size: u64) -> HResult {
    let me = &mut *(this.cast::<RandomOutFileStream>());
    match me.file.set_len(new_size) {
        Ok(_) => S_OK,
        Err(_) => E_FAIL,
    }
}

// --- MultiVolOutStream (split volume IOutStream: `<base>.001`, `<base>.002`, ...) ---

#[repr(C)]
pub struct MultiVolOutStream {
    pub vtbl: *const IOutStreamVtbl,
    ref_count: AtomicU32,
    base_path: std::path::PathBuf,
    volume_size: u64,
    cursor: u64,
    total_len: u64,
    volumes: Vec<File>,
    created_paths: std::rc::Rc<std::cell::RefCell<Vec<std::path::PathBuf>>>,
}

static MULTIVOL_OUT_VTBL: IOutStreamVtbl = IOutStreamVtbl {
    base: ISequentialOutStreamVtbl {
        base: IUnknownVtbl {
            query_interface: mvol_qi,
            add_ref: mvol_add_ref,
            release: mvol_release,
        },
        write: mvol_write,
    },
    seek: mvol_seek,
    set_size: mvol_set_size,
};

impl MultiVolOutStream {
    pub fn new(
        base_path: std::path::PathBuf,
        volume_size: u64,
        created_paths: std::rc::Rc<std::cell::RefCell<Vec<std::path::PathBuf>>>,
    ) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &MULTIVOL_OUT_VTBL,
            ref_count: AtomicU32::new(1),
            base_path,
            volume_size: volume_size.max(1024),
            cursor: 0,
            total_len: 0,
            volumes: Vec::new(),
            created_paths,
        }))
    }

    fn volume_path(&self, index: usize) -> std::path::PathBuf {
        let name = self
            .base_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_string());
        let parent = self
            .base_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        parent.join(format!("{name}.{:03}", index + 1))
    }

    fn ensure_volume(&mut self, index: usize) -> std::io::Result<()> {
        while self.volumes.len() <= index {
            let next_idx = self.volumes.len();
            let path = self.volume_path(next_idx);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)?;
            self.created_paths.borrow_mut().push(path);
            self.volumes.push(file);
        }
        Ok(())
    }

    pub unsafe fn release_raw(ptr: *mut Self) {
        mvol_release(ptr.cast());
    }
}

unsafe extern "system" fn mvol_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_FAIL;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ISEQUENTIAL_OUT_STREAM || iid == IID_IOUT_STREAM {
        mvol_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn mvol_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this.cast::<MultiVolOutStream>());
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn mvol_release(this: *mut c_void) -> u32 {
    let me = this.cast::<MultiVolOutStream>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        for f in &mut (*me).volumes {
            let _ = f.flush();
        }
        drop(Box::from_raw(me));
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn mvol_write(
    this: *mut c_void,
    data: *const c_void,
    size: u32,
    processed_size: *mut u32,
) -> HResult {
    let me = &mut *(this.cast::<MultiVolOutStream>());
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_FAIL;
    }
    let slice = std::slice::from_raw_parts(data.cast::<u8>(), size as usize);
    let mut written = 0usize;
    while written < slice.len() {
        let vol_idx = (me.cursor / me.volume_size) as usize;
        let vol_off = me.cursor % me.volume_size;
        let space = (me.volume_size - vol_off) as usize;
        let chunk = (slice.len() - written).min(space);
        if me.ensure_volume(vol_idx).is_err() {
            return E_FAIL;
        }
        let file = &mut me.volumes[vol_idx];
        if file.seek(SeekFrom::Start(vol_off)).is_err() {
            return E_FAIL;
        }
        if file.write_all(&slice[written..written + chunk]).is_err() {
            return E_FAIL;
        }
        written += chunk;
        me.cursor += chunk as u64;
        if me.cursor > me.total_len {
            me.total_len = me.cursor;
        }
    }
    if !processed_size.is_null() {
        *processed_size = written as u32;
    }
    S_OK
}

unsafe extern "system" fn mvol_seek(
    this: *mut c_void,
    offset: i64,
    seek_origin: u32,
    new_position: *mut u64,
) -> HResult {
    let me = &mut *(this.cast::<MultiVolOutStream>());
    let base: i128 = match seek_origin {
        STREAM_SEEK_SET => 0,
        STREAM_SEEK_CUR => me.cursor as i128,
        STREAM_SEEK_END => me.total_len as i128,
        _ => return E_FAIL,
    };
    let next = base + offset as i128;
    if next < 0 {
        return E_FAIL;
    }
    me.cursor = next as u64;
    if !new_position.is_null() {
        *new_position = me.cursor;
    }
    S_OK
}

unsafe extern "system" fn mvol_set_size(this: *mut c_void, new_size: u64) -> HResult {
    let me = &mut *(this.cast::<MultiVolOutStream>());
    if new_size == 0 {
        me.total_len = 0;
        return S_OK;
    }
    let last_idx = ((new_size - 1) / me.volume_size) as usize;
    if me.ensure_volume(last_idx).is_err() {
        return E_FAIL;
    }
    let last_len = new_size - (last_idx as u64 * me.volume_size);
    if me.volumes[last_idx].set_len(last_len).is_err() {
        return E_FAIL;
    }
    me.total_len = new_size;
    S_OK
}
