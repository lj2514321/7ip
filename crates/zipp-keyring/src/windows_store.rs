use std::ptr;

use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredEnumerateW, CredFree, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};

use crate::{KeyringError, PasswordStore};

pub struct WindowsCredentialStore {
    prefix: String,
}

impl WindowsCredentialStore {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }

    fn target_name(&self, label: &str) -> Vec<u16> {
        format!("{}{label}", self.prefix)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    }
}

impl PasswordStore for WindowsCredentialStore {
    fn list(&self) -> Result<Vec<String>, KeyringError> {
        let mut passwords = Vec::new();
        for (_, pw) in self.list_entries()? {
            if !passwords.contains(&pw) {
                passwords.push(pw);
            }
        }
        Ok(passwords)
    }

    fn list_entries(&self) -> Result<Vec<(String, String)>, KeyringError> {
        let filter: Vec<u16> = format!("{}*", self.prefix)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut count = 0u32;
        let mut creds_ptr: *mut *mut CREDENTIALW = ptr::null_mut();

        let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut creds_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(Vec::new());
            }
            return Err(KeyringError::Backend(format!("CredEnumerateW failed: {err}")));
        }

        let mut entries = Vec::with_capacity(count as usize);
        unsafe {
            let slice = std::slice::from_raw_parts(creds_ptr, count as usize);
            for &cred in slice {
                if cred.is_null() {
                    continue;
                }
                let target_ptr = (*cred).TargetName;
                let label = if !target_ptr.is_null() {
                    let mut len = 0usize;
                    while *target_ptr.add(len) != 0 {
                        len += 1;
                    }
                    let full = String::from_utf16_lossy(std::slice::from_raw_parts(target_ptr, len));
                    full.strip_prefix(&self.prefix).unwrap_or(&full).to_string()
                } else {
                    String::new()
                };
                let blob_ptr = (*cred).CredentialBlob;
                let blob_len = (*cred).CredentialBlobSize as usize;
                if !blob_ptr.is_null() && blob_len > 0 {
                    let bytes = std::slice::from_raw_parts(blob_ptr, blob_len);
                    if let Ok(pw) = std::str::from_utf8(bytes) {
                        if !pw.is_empty() {
                            entries.push((label, pw.to_string()));
                        }
                    }
                }
            }
            CredFree(creds_ptr.cast());
        }
        Ok(entries)
    }

    fn save(&self, label: &str, password: &str) -> Result<(), KeyringError> {
        let mut target = self.target_name(label);
        let mut user: Vec<u16> = "zipp"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut blob = password.as_bytes().to_vec();

        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: ptr::null_mut(),
            TargetAlias: ptr::null_mut(),
            UserName: user.as_mut_ptr(),
        };

        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(KeyringError::Backend(format!("CredWriteW failed: {err}")));
        }
        Ok(())
    }

    fn remove(&self, label: &str) -> Result<(), KeyringError> {
        let target = self.target_name(label);
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(());
            }
            return Err(KeyringError::Backend(format!("CredDeleteW failed: {err}")));
        }
        Ok(())
    }
}
