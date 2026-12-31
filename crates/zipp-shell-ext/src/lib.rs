//! Windows 11 native top-level Explorer Context Menu (`IExplorerCommand` COM DLL).
//!
//! Exports `DllGetClassObject` and `DllCanUnloadNow` for use inside a Win11 Sparse Package
//! (`desktop4:FileExplorerContextMenus`). All COM vtables are minimal `#[repr(C)]` definitions
//! with zero external crate dependencies.

#![cfg(windows)]

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

type HResult = i32;
type PWStr = *mut u16;

const S_OK: HResult = 0;
const S_FALSE: HResult = 1;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_POINTER: HResult = 0x8000_4003u32 as i32;
const E_FAIL: HResult = 0x8000_4005u32 as i32;
const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;
const E_OUTOFMEMORY: HResult = 0x8007_000Eu32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: HResult = 0x8004_0111u32 as i32;
const CLASS_E_NOAGGREGATION: HResult = 0x8004_0110u32 as i32;

const ECS_ENABLED: u32 = 0;
const ECS_HIDDEN: u32 = 2;
const ECF_DEFAULT: u32 = 0;
const ECF_HASSUBCOMMANDS: u32 = 0x1;
const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

/// Curated archive & disk-image extensions (kept strictly aligned with `zipp_core::SUPPORTED_ARCHIVE_EXTS`).
const ARCHIVE_EXTS: &[&str] = &[
    "zip", "7z", "rar", "r00", "001", "tar", "gz", "tgz", "xz", "txz", "bz2", "tbz2", "zst",
    "tzst", "iso", "udf", "img", "wim", "esd", "cab", "dmg", "vhd", "vhdx", "lzma", "lzh", "arj",
];

static OBJECT_COUNT: AtomicU32 = AtomicU32::new(0);
static LOCK_COUNT: AtomicU32 = AtomicU32::new(0);
static DLL_INSTANCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// Exclusive CLSID for `7ip` Win11 Explorer Command handler.
pub const CLSID_ZIPP_EXPLORER_COMMAND: Guid = Guid {
    data1: 0x8E5B_2D41,
    data2: 0x7C3A,
    data3: 0x4F92,
    data4: [0x9A, 0x6E, 0x1B, 0x0D, 0x5C, 0x8A, 0x2E, 0x47],
};

const IID_IUNKNOWN: Guid = Guid {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ICLASS_FACTORY: Guid = Guid {
    data1: 0x0000_0001,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IEXPLORER_COMMAND: Guid = Guid {
    data1: 0xA08C_E4D0,
    data2: 0xFA25,
    data3: 0x44AB,
    data4: [0xB5, 0x7C, 0xC7, 0xB1, 0xC3, 0x23, 0xE0, 0xB9],
};
const IID_IENUM_EXPLORER_COMMAND: Guid = Guid {
    data1: 0xA888_26F8,
    data2: 0x186F,
    data3: 0x4987,
    data4: [0xAA, 0xDE, 0xEA, 0x0C, 0xEF, 0x8F, 0xBF, 0xE8],
};

const CMD_ID_ROOT: Guid = Guid {
    data1: 0x8E5B_2D42,
    data2: 0x7C3A,
    data3: 0x4F92,
    data4: [0x9A, 0x6E, 0x1B, 0x0D, 0x5C, 0x8A, 0x2E, 0x47],
};
const CMD_ID_OPEN: Guid = Guid {
    data1: 0x8E5B_2D43,
    data2: 0x7C3A,
    data3: 0x4F92,
    data4: [0x9A, 0x6E, 0x1B, 0x0D, 0x5C, 0x8A, 0x2E, 0x47],
};
const CMD_ID_SMART_EXTRACT: Guid = Guid {
    data1: 0x8E5B_2D44,
    data2: 0x7C3A,
    data3: 0x4F92,
    data4: [0x9A, 0x6E, 0x1B, 0x0D, 0x5C, 0x8A, 0x2E, 0x47],
};
const CMD_ID_COMPRESS: Guid = Guid {
    data1: 0x8E5B_2D45,
    data2: 0x7C3A,
    data3: 0x4F92,
    data4: [0x9A, 0x6E, 0x1B, 0x0D, 0x5C, 0x8A, 0x2E, 0x47],
};

#[link(name = "ole32")]
extern "system" {
    fn CoTaskMemAlloc(cb: usize) -> *mut c_void;
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleFileNameW(hmodule: *mut c_void, lpfilename: *mut u16, nsize: u32) -> u32;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const c_void,
        lp_thread_attributes: *const c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn CloseHandle(hobject: *mut c_void) -> i32;
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    std_input: *mut c_void,
    std_output: *mut c_void,
    std_error: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: *mut c_void,
    thread: *mut c_void,
    process_id: u32,
    thread_id: u32,
}

unsafe fn alloc_cotask_utf16(s: &str) -> PWStr {
    let utf16: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = utf16.len() * 2;
    let mem = CoTaskMemAlloc(bytes).cast::<u16>();
    if !mem.is_null() {
        ptr::copy_nonoverlapping(utf16.as_ptr(), mem, utf16.len());
    }
    mem
}

fn find_zipp_exe() -> PathBuf {
    let hmod = DLL_INSTANCE.load(Ordering::Relaxed) as *mut c_void;
    if !hmod.is_null() {
        let mut buf = vec![0u16; 1024];
        let len = unsafe { GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            let dll_path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            if let Some(dir) = dll_path.parent() {
                let candidate = dir.join("7ip-app.exe");
                if candidate.is_file() {
                    return candidate;
                }
                if let Some(parent) = dir.parent() {
                    let candidate2 = parent.join("7ip-app.exe");
                    if candidate2.is_file() {
                        return candidate2;
                    }
                }
            }
        }
    }
    PathBuf::from("7ip-app.exe")
}

fn spawn_zipp(args: &[String]) {
    let exe = find_zipp_exe();
    let mut cmdline = format!("\"{}\"", exe.display());
    for arg in args {
        cmdline.push(' ');
        cmdline.push('"');
        cmdline.push_str(&arg.replace('"', "\\\""));
        cmdline.push('"');
    }
    let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let si = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as u32,
        reserved: ptr::null_mut(),
        desktop: ptr::null_mut(),
        title: ptr::null_mut(),
        x: 0,
        y: 0,
        x_size: 0,
        y_size: 0,
        x_count_chars: 0,
        y_count_chars: 0,
        fill_attribute: 0,
        flags: 0,
        show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: ptr::null_mut(),
        std_input: ptr::null_mut(),
        std_output: ptr::null_mut(),
        std_error: ptr::null_mut(),
    };
    let mut pi = ProcessInformation {
        process: ptr::null_mut(),
        thread: ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };
    unsafe {
        if CreateProcessW(
            ptr::null(),
            cmd_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            0,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        ) != 0
        {
            let _ = CloseHandle(pi.process);
            let _ = CloseHandle(pi.thread);
        }
    }
}

#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IClassFactoryVtbl {
    base: IUnknownVtbl,
    create_instance: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult,
    lock_server: unsafe extern "system" fn(*mut c_void, i32) -> HResult,
}

#[repr(C)]
struct IExplorerCommandVtbl {
    base: IUnknownVtbl,
    get_title: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWStr) -> HResult,
    get_icon: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWStr) -> HResult,
    get_tool_tip: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWStr) -> HResult,
    get_canonical_name: unsafe extern "system" fn(*mut c_void, *mut Guid) -> HResult,
    get_state: unsafe extern "system" fn(*mut c_void, *mut c_void, i32, *mut u32) -> HResult,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HResult,
    get_flags: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
    enum_sub_commands: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

#[repr(C)]
struct IEnumExplorerCommandVtbl {
    base: IUnknownVtbl,
    next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HResult,
    skip: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
    reset: unsafe extern "system" fn(*mut c_void) -> HResult,
    clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

#[repr(C)]
struct IShellItemArrayVtbl {
    base: IUnknownVtbl,
    _bind_to_handler: usize,
    _get_property_store: usize,
    _get_property_desc_list: usize,
    _get_attributes: usize,
    get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
    get_item_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult,
}

#[repr(C)]
struct IShellItemVtbl {
    base: IUnknownVtbl,
    _bind_to_handler: usize,
    _get_parent: usize,
    get_display_name: unsafe extern "system" fn(*mut c_void, u32, *mut PWStr) -> HResult,
}

unsafe fn extract_paths(item_array: *mut c_void) -> Vec<String> {
    if item_array.is_null() {
        return Vec::new();
    }
    #[repr(C)]
    struct ArrayObj {
        vtbl: *const IShellItemArrayVtbl,
    }
    #[repr(C)]
    struct ItemObj {
        vtbl: *const IShellItemVtbl,
    }

    let arr = item_array.cast::<ArrayObj>();
    let mut count = 0u32;
    if ((*(*arr).vtbl).get_count)(item_array, &mut count) != S_OK {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let mut item_ptr: *mut c_void = ptr::null_mut();
        if ((*(*arr).vtbl).get_item_at)(item_array, i, &mut item_ptr) != S_OK || item_ptr.is_null()
        {
            continue;
        }
        let item = item_ptr.cast::<ItemObj>();
        let mut name_ptr: PWStr = ptr::null_mut();
        if ((*(*item).vtbl).get_display_name)(item_ptr, SIGDN_FILESYSPATH, &mut name_ptr) == S_OK
            && !name_ptr.is_null()
        {
            let mut len = 0usize;
            while *name_ptr.add(len) != 0 {
                len += 1;
            }
            out.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                name_ptr, len,
            )));
            CoTaskMemFree(name_ptr.cast());
        }
        ((*(*item).vtbl).base.release)(item_ptr);
    }
    out
}

fn is_archive_path(path: &str) -> bool {
    let ext = PathBuf::from(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    ARCHIVE_EXTS.contains(&ext.as_str())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandKind {
    Root,
    Open,
    SmartExtract,
    Compress,
}

#[repr(C)]
struct ExplorerCommandObj {
    vtbl: *const IExplorerCommandVtbl,
    ref_count: AtomicU32,
    kind: CommandKind,
}

static CMD_VTBL: IExplorerCommandVtbl = IExplorerCommandVtbl {
    base: IUnknownVtbl {
        query_interface: cmd_qi,
        add_ref: cmd_add_ref,
        release: cmd_release,
    },
    get_title: cmd_get_title,
    get_icon: cmd_get_icon,
    get_tool_tip: cmd_get_tool_tip,
    get_canonical_name: cmd_get_canonical_name,
    get_state: cmd_get_state,
    invoke: cmd_invoke,
    get_flags: cmd_get_flags,
    enum_sub_commands: cmd_enum_sub_commands,
};

impl ExplorerCommandObj {
    fn new(kind: CommandKind) -> *mut Self {
        OBJECT_COUNT.fetch_add(1, Ordering::Relaxed);
        Box::into_raw(Box::new(Self {
            vtbl: &CMD_VTBL,
            ref_count: AtomicU32::new(1),
            kind,
        }))
    }
}

unsafe extern "system" fn cmd_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_IEXPLORER_COMMAND {
        cmd_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cmd_add_ref(this: *mut c_void) -> u32 {
    (*(this.cast::<ExplorerCommandObj>()))
        .ref_count
        .fetch_add(1, Ordering::Relaxed)
        + 1
}

unsafe extern "system" fn cmd_release(this: *mut c_void) -> u32 {
    let me = this.cast::<ExplorerCommandObj>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
        OBJECT_COUNT.fetch_sub(1, Ordering::Relaxed);
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn cmd_get_title(
    this: *mut c_void,
    _items: *mut c_void,
    ppsz_name: *mut PWStr,
) -> HResult {
    if ppsz_name.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<ExplorerCommandObj>());
    let title = match me.kind {
        CommandKind::Root => "7ip",
        CommandKind::Open => "用 7ip 打开",
        CommandKind::SmartExtract => "智能解压到此处",
        CommandKind::Compress => "用 7ip 压缩…",
    };
    let ptr = alloc_cotask_utf16(title);
    if ptr.is_null() {
        return E_OUTOFMEMORY;
    }
    *ppsz_name = ptr;
    S_OK
}

unsafe extern "system" fn cmd_get_icon(
    _this: *mut c_void,
    _items: *mut c_void,
    ppsz_icon: *mut PWStr,
) -> HResult {
    if ppsz_icon.is_null() {
        return E_POINTER;
    }
    let exe = find_zipp_exe();
    let icon = format!("{},0", exe.display());
    let ptr = alloc_cotask_utf16(&icon);
    if ptr.is_null() {
        return E_OUTOFMEMORY;
    }
    *ppsz_icon = ptr;
    S_OK
}

unsafe extern "system" fn cmd_get_tool_tip(
    this: *mut c_void,
    _items: *mut c_void,
    ppsz_infotip: *mut PWStr,
) -> HResult {
    if ppsz_infotip.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<ExplorerCommandObj>());
    let tip = match me.kind {
        CommandKind::Root => "使用 7ip 解压或压缩",
        CommandKind::Open => "在 7ip 中浏览压缩包",
        CommandKind::SmartExtract => "自动防套娃并解压到当前目录",
        CommandKind::Compress => "使用预设创建压缩包",
    };
    let ptr = alloc_cotask_utf16(tip);
    if ptr.is_null() {
        return E_OUTOFMEMORY;
    }
    *ppsz_infotip = ptr;
    S_OK
}

unsafe extern "system" fn cmd_get_canonical_name(this: *mut c_void, pguid: *mut Guid) -> HResult {
    if pguid.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<ExplorerCommandObj>());
    *pguid = match me.kind {
        CommandKind::Root => CMD_ID_ROOT,
        CommandKind::Open => CMD_ID_OPEN,
        CommandKind::SmartExtract => CMD_ID_SMART_EXTRACT,
        CommandKind::Compress => CMD_ID_COMPRESS,
    };
    S_OK
}

unsafe extern "system" fn cmd_get_state(
    this: *mut c_void,
    items: *mut c_void,
    _ok_to_be_slow: i32,
    pcmd_state: *mut u32,
) -> HResult {
    if pcmd_state.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<ExplorerCommandObj>());
    let state = match me.kind {
        CommandKind::Root | CommandKind::Compress => ECS_ENABLED,
        CommandKind::Open | CommandKind::SmartExtract => {
            let paths = extract_paths(items);
            if paths.len() == 1 && is_archive_path(&paths[0]) {
                ECS_ENABLED
            } else {
                ECS_HIDDEN
            }
        }
    };
    *pcmd_state = state;
    S_OK
}

unsafe extern "system" fn cmd_invoke(
    this: *mut c_void,
    items: *mut c_void,
    _pbc: *mut c_void,
) -> HResult {
    let me = &*(this.cast::<ExplorerCommandObj>());
    let paths = extract_paths(items);
    if paths.is_empty() {
        return E_FAIL;
    }
    match me.kind {
        CommandKind::Root => {}
        CommandKind::Open => {
            spawn_zipp(&[paths[0].clone()]);
        }
        CommandKind::SmartExtract => {
            spawn_zipp(&["smart-extract".to_string(), paths[0].clone()]);
        }
        CommandKind::Compress => {
            let mut args = vec!["--compress".to_string()];
            args.extend(paths);
            spawn_zipp(&args);
        }
    }
    S_OK
}

unsafe extern "system" fn cmd_get_flags(this: *mut c_void, pflags: *mut u32) -> HResult {
    if pflags.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<ExplorerCommandObj>());
    *pflags = if me.kind == CommandKind::Root {
        ECF_HASSUBCOMMANDS
    } else {
        ECF_DEFAULT
    };
    S_OK
}

unsafe extern "system" fn cmd_enum_sub_commands(
    this: *mut c_void,
    ppenum: *mut *mut c_void,
) -> HResult {
    if ppenum.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<ExplorerCommandObj>());
    if me.kind != CommandKind::Root {
        *ppenum = ptr::null_mut();
        return E_NOTIMPL;
    }
    *ppenum = EnumExplorerCommandObj::new(0).cast();
    S_OK
}

// --- IEnumExplorerCommand ---

#[repr(C)]
struct EnumExplorerCommandObj {
    vtbl: *const IEnumExplorerCommandVtbl,
    ref_count: AtomicU32,
    index: usize,
}

static SUB_COMMANDS: [CommandKind; 3] = [
    CommandKind::Open,
    CommandKind::SmartExtract,
    CommandKind::Compress,
];

static ENUM_CMD_VTBL: IEnumExplorerCommandVtbl = IEnumExplorerCommandVtbl {
    base: IUnknownVtbl {
        query_interface: ecmd_qi,
        add_ref: ecmd_add_ref,
        release: ecmd_release,
    },
    next: ecmd_next,
    skip: ecmd_skip,
    reset: ecmd_reset,
    clone: ecmd_clone,
};

impl EnumExplorerCommandObj {
    fn new(index: usize) -> *mut Self {
        OBJECT_COUNT.fetch_add(1, Ordering::Relaxed);
        Box::into_raw(Box::new(Self {
            vtbl: &ENUM_CMD_VTBL,
            ref_count: AtomicU32::new(1),
            index,
        }))
    }
}

unsafe extern "system" fn ecmd_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_IENUM_EXPLORER_COMMAND {
        ecmd_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ecmd_add_ref(this: *mut c_void) -> u32 {
    (*(this.cast::<EnumExplorerCommandObj>()))
        .ref_count
        .fetch_add(1, Ordering::Relaxed)
        + 1
}

unsafe extern "system" fn ecmd_release(this: *mut c_void) -> u32 {
    let me = this.cast::<EnumExplorerCommandObj>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
        OBJECT_COUNT.fetch_sub(1, Ordering::Relaxed);
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn ecmd_next(
    this: *mut c_void,
    celt: u32,
    pui_command: *mut *mut c_void,
    pcelt_fetched: *mut u32,
) -> HResult {
    if pui_command.is_null() {
        return E_POINTER;
    }
    let me = &mut *(this.cast::<EnumExplorerCommandObj>());
    let mut fetched = 0u32;
    while fetched < celt && me.index < SUB_COMMANDS.len() {
        let cmd = ExplorerCommandObj::new(SUB_COMMANDS[me.index]);
        *pui_command.add(fetched as usize) = cmd.cast();
        me.index += 1;
        fetched += 1;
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

unsafe extern "system" fn ecmd_skip(this: *mut c_void, celt: u32) -> HResult {
    let me = &mut *(this.cast::<EnumExplorerCommandObj>());
    me.index = (me.index + celt as usize).min(SUB_COMMANDS.len());
    if me.index < SUB_COMMANDS.len() {
        S_OK
    } else {
        S_FALSE
    }
}

unsafe extern "system" fn ecmd_reset(this: *mut c_void) -> HResult {
    let me = &mut *(this.cast::<EnumExplorerCommandObj>());
    me.index = 0;
    S_OK
}

unsafe extern "system" fn ecmd_clone(this: *mut c_void, ppenum: *mut *mut c_void) -> HResult {
    if ppenum.is_null() {
        return E_POINTER;
    }
    let me = &*(this.cast::<EnumExplorerCommandObj>());
    *ppenum = EnumExplorerCommandObj::new(me.index).cast();
    S_OK
}

// --- IClassFactory ---

#[repr(C)]
struct ClassFactoryObj {
    vtbl: *const IClassFactoryVtbl,
    ref_count: AtomicU32,
}

static FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    base: IUnknownVtbl {
        query_interface: cf_qi,
        add_ref: cf_add_ref,
        release: cf_release,
    },
    create_instance: cf_create_instance,
    lock_server: cf_lock_server,
};

impl ClassFactoryObj {
    fn new() -> *mut Self {
        OBJECT_COUNT.fetch_add(1, Ordering::Relaxed);
        Box::into_raw(Box::new(Self {
            vtbl: &FACTORY_VTBL,
            ref_count: AtomicU32::new(1),
        }))
    }
}

unsafe extern "system" fn cf_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = *riid;
    if iid == IID_IUNKNOWN || iid == IID_ICLASS_FACTORY {
        cf_add_ref(this);
        *ppv = this;
        S_OK
    } else {
        *ppv = ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cf_add_ref(this: *mut c_void) -> u32 {
    (*(this.cast::<ClassFactoryObj>()))
        .ref_count
        .fetch_add(1, Ordering::Relaxed)
        + 1
}

unsafe extern "system" fn cf_release(this: *mut c_void) -> u32 {
    let me = this.cast::<ClassFactoryObj>();
    let prev = (*me).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(me));
        OBJECT_COUNT.fetch_sub(1, Ordering::Relaxed);
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn cf_create_instance(
    _this: *mut c_void,
    p_unk_outer: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if !p_unk_outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    let cmd = ExplorerCommandObj::new(CommandKind::Root);
    let hr = cmd_qi(cmd.cast(), riid, ppv);
    cmd_release(cmd.cast());
    hr
}

unsafe extern "system" fn cf_lock_server(_this: *mut c_void, f_lock: i32) -> HResult {
    if f_lock != 0 {
        LOCK_COUNT.fetch_add(1, Ordering::Relaxed);
    } else {
        LOCK_COUNT.fetch_sub(1, Ordering::Relaxed);
    }
    S_OK
}

// --- Standard COM DLL exports ---

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        DLL_INSTANCE.store(hinst as usize, Ordering::Relaxed);
    }
    1
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const Guid,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if *rclsid != CLSID_ZIPP_EXPLORER_COMMAND {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    let factory = ClassFactoryObj::new();
    let hr = cf_qi(factory.cast(), riid, ppv);
    cf_release(factory.cast());
    hr
}

#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> HResult {
    if OBJECT_COUNT.load(Ordering::Relaxed) == 0 && LOCK_COUNT.load(Ordering::Relaxed) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}
