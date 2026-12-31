//! Windows 11 DWM integration for seamless frameless windows:
//! - Native rounded corners & drop shadow (`DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`)
//! - Native smooth drag (`ReleaseCapture` + `SendMessageW(WM_NCLBUTTONDOWN, HTCAPTION, 0)`)
//! - Native minimize / maximize / restore helpers

#[cfg(windows)]
pub fn sync_window_frame(window: &slint::Window, dark: bool) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::ffi::c_void;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    let wh = window.window_handle();
    let Ok(handle) = wh.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut c_void;

    let dark_flag: i32 = if dark { 1 } else { 0 };
    let corner_round: u32 = DWMWCP_ROUND;

    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_flag as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner_round as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

#[cfg(windows)]
pub fn begin_native_drag(window: &slint::Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::ffi::c_void;

    const WM_NCLBUTTONDOWN: u32 = 0x00A1;
    const HTCAPTION: usize = 2;

    #[link(name = "user32")]
    extern "system" {
        fn ReleaseCapture() -> i32;
        fn PostMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> i32;
    }

    let wh = window.window_handle();
    let Ok(handle) = wh.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut c_void;
    unsafe {
        let _ = ReleaseCapture();
        let _ = PostMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
    }
}

#[cfg(windows)]
pub fn minimize_window(window: &slint::Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::ffi::c_void;
    const SW_MINIMIZE: i32 = 6;
    #[link(name = "user32")]
    extern "system" {
        fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32;
    }
    let wh = window.window_handle();
    if let Ok(handle) = wh.window_handle() {
        if let RawWindowHandle::Win32(win32) = handle.as_raw() {
            unsafe {
                let _ = ShowWindow(win32.hwnd.get() as *mut c_void, SW_MINIMIZE);
            }
        }
    }
}

#[cfg(windows)]
pub fn toggle_maximize_window(window: &slint::Window) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::ffi::c_void;
    const SW_MAXIMIZE: i32 = 3;
    const SW_RESTORE: i32 = 9;
    #[link(name = "user32")]
    extern "system" {
        fn IsZoomed(hwnd: *mut c_void) -> i32;
        fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32;
    }
    let wh = window.window_handle();
    if let Ok(handle) = wh.window_handle() {
        if let RawWindowHandle::Win32(win32) = handle.as_raw() {
            let hwnd = win32.hwnd.get() as *mut c_void;
            unsafe {
                let zoomed = IsZoomed(hwnd) != 0;
                let _ = ShowWindow(hwnd, if zoomed { SW_RESTORE } else { SW_MAXIMIZE });
                return !zoomed;
            }
        }
    }
    false
}

#[cfg(not(windows))]
pub fn minimize_window(window: &slint::Window) {
    window.set_minimized(true);
}

#[cfg(not(windows))]
pub fn toggle_maximize_window(window: &slint::Window) -> bool {
    let next = !window.is_maximized();
    window.set_maximized(next);
    next
}

#[cfg(not(windows))]
pub fn sync_window_frame(_window: &slint::Window, _dark: bool) {}

#[cfg(not(windows))]
pub fn begin_native_drag(_window: &slint::Window) {}
