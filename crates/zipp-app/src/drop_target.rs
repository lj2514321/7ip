use std::path::PathBuf;
use std::sync::mpsc::Sender;

use raw_window_handle::{HasWindowHandle, RawWindowHandle};

#[cfg(windows)]
pub fn attach_drop_target(window: &slint::Window, tx: Sender<Vec<PathBuf>>) {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::UI::Shell::{
        DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, RemoveWindowSubclass,
        SetWindowSubclass, HDROP,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{WM_DROPFILES, WM_NCDESTROY};

    const SUBCLASS_ID: usize = 0x5A49_5050; // "ZIPP"

    struct DropCtx {
        tx: Sender<Vec<PathBuf>>,
    }

    unsafe extern "system" fn subclass_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        uid: usize,
        ref_data: usize,
    ) -> LRESULT {
        match msg {
            WM_DROPFILES => {
                let hdrop = wparam as HDROP;
                let count = DragQueryFileW(hdrop, u32::MAX, std::ptr::null_mut(), 0);
                let mut paths = Vec::with_capacity(count as usize);
                for i in 0..count {
                    let needed = DragQueryFileW(hdrop, i, std::ptr::null_mut(), 0);
                    if needed == 0 {
                        continue;
                    }
                    let mut buf = vec![0u16; needed as usize + 1];
                    let copied = DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as u32);
                    if copied > 0 {
                        paths.push(PathBuf::from(String::from_utf16_lossy(&buf[..copied as usize])));
                    }
                }
                DragFinish(hdrop);
                if !paths.is_empty() && ref_data != 0 {
                    let ctx = &*(ref_data as *const DropCtx);
                    let _ = ctx.tx.send(paths);
                }
                0
            }
            WM_NCDESTROY => {
                let _ = RemoveWindowSubclass(hwnd, Some(subclass_proc), uid);
                if ref_data != 0 {
                    drop(Box::from_raw(ref_data as *mut DropCtx));
                }
                DefSubclassProc(hwnd, msg, wparam, lparam)
            }
            _ => DefSubclassProc(hwnd, msg, wparam, lparam),
        }
    }

    let handle = window.window_handle();
    if let Ok(raw) = handle.window_handle() {
        if let RawWindowHandle::Win32(win32) = raw.as_raw() {
            let hwnd = win32.hwnd.get() as HWND;
            let ctx = Box::into_raw(Box::new(DropCtx { tx }));
            unsafe {
                DragAcceptFiles(hwnd, 1);
                let ok = SetWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID, ctx as usize);
                if ok == 0 {
                    drop(Box::from_raw(ctx));
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub fn attach_drop_target(_window: &slint::Window, _tx: Sender<Vec<PathBuf>>) {}
