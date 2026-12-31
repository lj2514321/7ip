use std::path::Path;
use std::process::Command;
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{
    SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
    SHFILEOPSTRUCTW,
};

use crate::{OsError, ShellIntegration};

pub struct WindowsShellIntegration;

impl ShellIntegration for WindowsShellIntegration {
    fn reveal_in_file_manager(&self, path: &Path) -> Result<(), OsError> {
        let mut cmd = Command::new("explorer.exe");
        if path.is_file() {
            cmd.arg(format!("/select,{}", path.display()));
        } else {
            cmd.arg(path);
        }
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| OsError::Failed(format!("failed to launch explorer.exe: {e}")))
    }

    fn move_to_recycle_bin(&self, path: &Path) -> Result<(), OsError> {
        if !path.exists() {
            return Ok(());
        }
        // SHFileOperationW requires a double-null-terminated UTF-16 string.
        let mut from: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        from.push(0);
        from.push(0);

        let mut op = SHFILEOPSTRUCTW {
            hwnd: ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: from.as_ptr(),
            pTo: ptr::null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: ptr::null_mut(),
            lpszProgressTitle: ptr::null(),
        };

        let rc = unsafe { SHFileOperationW(&mut op) };
        if rc != 0 {
            return Err(OsError::Failed(format!(
                "SHFileOperationW failed with code {rc}"
            )));
        }
        if op.fAnyOperationsAborted != 0 {
            return Err(OsError::Failed("recycle operation was aborted".to_string()));
        }
        Ok(())
    }

    fn register_context_menu(&self, exe_path: &Path) -> Result<(), OsError> {
        let exe = exe_path.display().to_string();

        // Compress entry for all files and folders (HKCU — no admin required).
        for root in [
            r"Software\Classes\*\shell\7ip.compress",
            r"Software\Classes\Directory\shell\7ip.compress",
        ] {
            write_reg_default_sz(root, "用 7ip 压缩…")?;
            write_reg_named_sz(root, "Icon", &format!("\"{exe}\",0"))?;
            write_reg_default_sz(
                &format!(r"{root}\command"),
                &format!("\"{exe}\" --compress \"%1\""),
            )?;
        }

        // Open & Smart Extract entries for curated archive & disk-image extensions.
        for raw_ext in zipp_core::SUPPORTED_ARCHIVE_EXTS {
            let ext = format!(".{raw_ext}");
            let open_key = format!(r"Software\Classes\SystemFileAssociations\{ext}\shell\7ip.open");
            write_reg_default_sz(&open_key, "用 7ip 打开")?;
            write_reg_named_sz(&open_key, "Icon", &format!("\"{exe}\",0"))?;
            write_reg_default_sz(
                &format!(r"{open_key}\command"),
                &format!("\"{exe}\" \"%1\""),
            )?;

            let smart_key = format!(
                r"Software\Classes\SystemFileAssociations\{ext}\shell\7ip.smart_extract"
            );
            write_reg_default_sz(&smart_key, "7ip 智能解压到此处")?;
            write_reg_named_sz(&smart_key, "Icon", &format!("\"{exe}\",0"))?;
            write_reg_default_sz(
                &format!(r"{smart_key}\command"),
                &format!("\"{exe}\" smart-extract \"%1\""),
            )?;
        }

        Ok(())
    }

    fn unregister_context_menu(&self) -> Result<(), OsError> {
        delete_reg_tree(r"Software\Classes\*\shell\7ip.compress")?;
        delete_reg_tree(r"Software\Classes\Directory\shell\7ip.compress")?;
        for raw_ext in zipp_core::SUPPORTED_ARCHIVE_EXTS {
            let ext = format!(".{raw_ext}");
            delete_reg_tree(&format!(
                r"Software\Classes\SystemFileAssociations\{ext}\shell\7ip.open"
            ))?;
            delete_reg_tree(&format!(
                r"Software\Classes\SystemFileAssociations\{ext}\shell\7ip.smart_extract"
            ))?;
        }
        Ok(())
    }

    fn register_file_associations(&self, exe_path: &Path) -> Result<(), OsError> {
        let exe = exe_path.display().to_string();
        write_reg_default_sz(r"Software\Classes\7ip.archive", "7ip 压缩包")?;
        write_reg_default_sz(
            r"Software\Classes\7ip.archive\DefaultIcon",
            &format!("\"{exe}\",0"),
        )?;
        write_reg_default_sz(
            r"Software\Classes\7ip.archive\shell\open\command",
            &format!("\"{exe}\" \"%1\""),
        )?;
        for raw_ext in zipp_core::SUPPORTED_ARCHIVE_EXTS {
            let ext = format!(".{raw_ext}");
            // Register non-invasively under OpenWithProgids so the user stays in control of defaults.
            write_reg_named_sz(
                &format!(r"Software\Classes\{ext}\OpenWithProgids"),
                "7ip.archive",
                "",
            )?;
        }
        Ok(())
    }

    fn unregister_file_associations(&self) -> Result<(), OsError> {
        delete_reg_tree(r"Software\Classes\7ip.archive")?;
        for raw_ext in zipp_core::SUPPORTED_ARCHIVE_EXTS {
            let ext = format!(".{raw_ext}");
            delete_reg_value(&format!(r"Software\Classes\{ext}\OpenWithProgids"), "7ip.archive")?;
        }
        Ok(())
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn write_reg_default_sz(subkey: &str, value: &str) -> Result<(), OsError> {
    write_reg_value(subkey, None, value)
}

fn write_reg_named_sz(subkey: &str, name: &str, value: &str) -> Result<(), OsError> {
    write_reg_value(subkey, Some(name), value)
}

fn write_reg_value(subkey: &str, name: Option<&str>, value: &str) -> Result<(), OsError> {
    let key_w = to_wide_null(subkey);
    let val_w = to_wide_null(value);
    let name_w = name.map(to_wide_null);
    let mut hkey: HKEY = ptr::null_mut();

    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            key_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(OsError::Failed(format!(
            "RegCreateKeyExW({subkey}) failed with code {rc}"
        )));
    }

    let byte_len = (val_w.len() * 2) as u32;
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ref().map_or(ptr::null(), |w| w.as_ptr()),
            0,
            REG_SZ,
            val_w.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if set_rc != 0 {
        return Err(OsError::Failed(format!(
            "RegSetValueExW({subkey}) failed with code {set_rc}"
        )));
    }
    Ok(())
}

fn delete_reg_tree(subkey: &str) -> Result<(), OsError> {
    let key_w = to_wide_null(subkey);
    let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key_w.as_ptr()) };
    if rc != 0 && rc != ERROR_FILE_NOT_FOUND {
        return Err(OsError::Failed(format!(
            "RegDeleteTreeW({subkey}) failed with code {rc}"
        )));
    }
    Ok(())
}

fn delete_reg_value(subkey: &str, name: &str) -> Result<(), OsError> {
    use windows_sys::Win32::System::Registry::{RegDeleteValueW, RegOpenKeyExW};
    let key_w = to_wide_null(subkey);
    let name_w = to_wide_null(name);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_WRITE, &mut hkey) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if rc != 0 {
        return Err(OsError::Failed(format!(
            "RegOpenKeyExW({subkey}) failed with code {rc}"
        )));
    }
    let del_rc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
    unsafe {
        RegCloseKey(hkey);
    }
    if del_rc != 0 && del_rc != ERROR_FILE_NOT_FOUND {
        return Err(OsError::Failed(format!(
            "RegDeleteValueW({subkey}, {name}) failed with code {del_rc}"
        )));
    }
    Ok(())
}
