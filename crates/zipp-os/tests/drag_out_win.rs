#[cfg(windows)]
#[test]
fn lazy_hdrop_data_object_defers_materialization_and_serves_unicode_paths() {
    use std::cell::Cell;
    use std::fs;
    use std::rc::Rc;

    use windows_sys::Win32::System::Ole::CF_HDROP;
    use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};
    use zipp_os::drag_out::imp::{hdrop_format_etc, FormatEtc, LazyHdropDataObject, StgMedium};

    let tmp_dir = std::env::temp_dir().join(format!("zipp-drag-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let sample_file = tmp_dir.join("拖出验证文档.txt");
    fs::write(&sample_file, "hello drag out").unwrap();

    let calls = Rc::new(Cell::new(0u32));
    let calls_cb = Rc::clone(&calls);
    let sample_cb = sample_file.clone();

    let data_obj = LazyHdropDataObject::new(Box::new(move || {
        calls_cb.set(calls_cb.get() + 1);
        Ok(vec![sample_cb])
    }));

    unsafe {
        let vtbl = &*(*data_obj).vtbl;

        // 1. QueryGetData(CF_HDROP) must succeed WITHOUT triggering decompression.
        let fmt = hdrop_format_etc();
        let q_hr = (vtbl.query_get_data)(data_obj.cast(), &fmt);
        assert_eq!(q_hr, 0, "QueryGetData(CF_HDROP) should return S_OK");
        assert_eq!(calls.get(), 0, "materializer must not run on QueryGetData");

        // 2. QueryGetData(wrong format) must reject with DV_E_FORMATETC.
        let wrong_fmt = FormatEtc {
            cf_format: 1, // CF_TEXT
            ..fmt
        };
        assert_ne!((vtbl.query_get_data)(data_obj.cast(), &wrong_fmt), 0);

        // 3. EnumFormatEtc must yield CF_HDROP.
        let mut enum_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        assert_eq!((vtbl.enum_format_etc)(data_obj.cast(), 1, &mut enum_ptr), 0);
        assert!(!enum_ptr.is_null());

        #[repr(C)]
        struct EnumObj {
            vtbl: *const EnumVtbl,
        }
        #[repr(C)]
        struct EnumVtbl {
            _qi: usize,
            _add: usize,
            release: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
            next: unsafe extern "system" fn(
                *mut std::ffi::c_void,
                u32,
                *mut FormatEtc,
                *mut u32,
            ) -> i32,
        }
        let eo = enum_ptr.cast::<EnumObj>();
        let mut got_fmt = FormatEtc {
            cf_format: 0,
            ptd: std::ptr::null_mut(),
            dw_aspect: 0,
            lindex: 0,
            tymed: 0,
        };
        let mut fetched = 0u32;
        assert_eq!(((*(*eo).vtbl).next)(enum_ptr, 1, &mut got_fmt, &mut fetched), 0);
        assert_eq!(fetched, 1);
        assert_eq!(got_fmt.cf_format, CF_HDROP);
        ((*(*eo).vtbl).release)(enum_ptr);

        // 4. First GetData(CF_HDROP) triggers materialization exactly once and serves valid UTF-16 path.
        let mut med = StgMedium {
            tymed: 0,
            hglobal: std::ptr::null_mut(),
            unk_for_release: std::ptr::null_mut(),
        };
        assert_eq!((vtbl.get_data)(data_obj.cast(), &fmt, &mut med), 0);
        assert_eq!(calls.get(), 1, "materializer must run once on first GetData");

        let hdrop = med.hglobal as HDROP;
        let count = DragQueryFileW(hdrop, u32::MAX, std::ptr::null_mut(), 0);
        assert_eq!(count, 1);
        let len = DragQueryFileW(hdrop, 0, std::ptr::null_mut(), 0);
        let mut buf = vec![0u16; len as usize + 1];
        DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32);
        let decoded = String::from_utf16_lossy(&buf[..len as usize]);
        assert_eq!(decoded, sample_file.to_string_lossy());
        windows_sys::Win32::Foundation::GlobalFree(med.hglobal);

        // 5. Second GetData(CF_HDROP) reuses cached paths without re-extracting.
        let mut med2 = StgMedium {
            tymed: 0,
            hglobal: std::ptr::null_mut(),
            unk_for_release: std::ptr::null_mut(),
        };
        assert_eq!((vtbl.get_data)(data_obj.cast(), &fmt, &mut med2), 0);
        assert_eq!(calls.get(), 1, "second GetData must hit cache");
        windows_sys::Win32::Foundation::GlobalFree(med2.hglobal);

        LazyHdropDataObject::release_raw(data_obj);
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}
