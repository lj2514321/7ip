#[cfg(windows)]
#[test]
fn shell_ext_com_factory_and_subcommands_work() {
    use std::ffi::c_void;
    use std::ptr;

    use zipp_shell_ext::{DllCanUnloadNow, DllGetClassObject, Guid, CLSID_ZIPP_EXPLORER_COMMAND};

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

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

    #[repr(C)]
    struct UnknownVtbl {
        _qi: usize,
        _add: usize,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }
    #[repr(C)]
    struct ClassFactoryVtbl {
        base: UnknownVtbl,
        create_instance: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const Guid,
            *mut *mut c_void,
        ) -> i32,
    }
    #[repr(C)]
    struct ExplorerCmdVtbl {
        base: UnknownVtbl,
        get_title: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut u16) -> i32,
        get_icon: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut u16) -> i32,
        _get_tool_tip: usize,
        _get_canonical_name: usize,
        _get_state: usize,
        _invoke: usize,
        get_flags: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        enum_sub_commands: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    }
    #[repr(C)]
    struct EnumCmdVtbl {
        base: UnknownVtbl,
        next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> i32,
    }
    #[repr(C)]
    struct Obj<V> {
        vtbl: *const V,
    }

    unsafe fn take_pwstr(p: *mut u16) -> String {
        assert!(!p.is_null());
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        CoTaskMemFree(p.cast());
        s
    }

    unsafe {
        // 1. Unknown CLSID rejected.
        let wrong = Guid {
            data1: 0xDEAD_BEEF,
            ..CLSID_ZIPP_EXPLORER_COMMAND
        };
        let mut factory: *mut c_void = ptr::null_mut();
        assert_ne!(DllGetClassObject(&wrong, &IID_ICLASS_FACTORY, &mut factory), 0);

        // 2. Valid CLSID creates factory and root IExplorerCommand.
        assert_eq!(
            DllGetClassObject(&CLSID_ZIPP_EXPLORER_COMMAND, &IID_ICLASS_FACTORY, &mut factory),
            0
        );
        assert_eq!(DllCanUnloadNow(), 1, "S_FALSE while factory is alive");

        let f = factory.cast::<Obj<ClassFactoryVtbl>>();
        let mut root_ptr: *mut c_void = ptr::null_mut();
        assert_eq!(
            ((*(*f).vtbl).create_instance)(factory, ptr::null_mut(), &IID_IEXPLORER_COMMAND, &mut root_ptr),
            0
        );
        ((*(*f).vtbl).base.release)(factory);

        let root = root_ptr.cast::<Obj<ExplorerCmdVtbl>>();
        let mut title_p: *mut u16 = ptr::null_mut();
        assert_eq!(((*(*root).vtbl).get_title)(root_ptr, ptr::null_mut(), &mut title_p), 0);
        assert_eq!(take_pwstr(title_p), "zipp");

        let mut flags = 0u32;
        assert_eq!(((*(*root).vtbl).get_flags)(root_ptr, &mut flags), 0);
        assert_eq!(flags, 1, "ECF_HASSUBCOMMANDS expected");

        // 3. Enumerate all 3 sub-commands and verify titles.
        let mut enum_ptr: *mut c_void = ptr::null_mut();
        assert_eq!(((*(*root).vtbl).enum_sub_commands)(root_ptr, &mut enum_ptr), 0);
        let en = enum_ptr.cast::<Obj<EnumCmdVtbl>>();

        let mut titles = Vec::new();
        let mut cmds: [*mut c_void; 4] = [ptr::null_mut(); 4];
        let mut fetched = 0u32;
        let hr = ((*(*en).vtbl).next)(enum_ptr, 4, cmds.as_mut_ptr(), &mut fetched);
        assert_eq!(hr, 1, "S_FALSE since only 3 items exist when 4 requested");
        assert_eq!(fetched, 3);
        for &c in &cmds[..3] {
            let co = c.cast::<Obj<ExplorerCmdVtbl>>();
            let mut tp: *mut u16 = ptr::null_mut();
            assert_eq!(((*(*co).vtbl).get_title)(c, ptr::null_mut(), &mut tp), 0);
            titles.push(take_pwstr(tp));
            ((*(*co).vtbl).base.release)(c);
        }
        assert_eq!(titles, vec!["用 zipp 打开", "智能解压到此处", "用 zipp 压缩…"]);

        ((*(*en).vtbl).base.release)(enum_ptr);
        ((*(*root).vtbl).base.release)(root_ptr);

        // 4. All refs released -> DllCanUnloadNow returns S_OK (0).
        assert_eq!(DllCanUnloadNow(), 0, "S_OK after releasing all COM objects");
    }
}
