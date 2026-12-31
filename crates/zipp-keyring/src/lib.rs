#[cfg(windows)]
mod windows_store;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyringError {
    #[error("credential store error: {0}")]
    Backend(String),
    #[error("platform credential store not yet implemented")]
    Unsupported,
}

/// Platform-abstracted secret store backing the archive password book.
///
/// # Contracts
/// - `save` overwrites any existing entry with the same `label`.
/// - `remove` is idempotent and returns `Ok(())` when `label` does not exist.
/// - On Windows, [`default_password_store`] uses Windows Credential Manager with prefix `"zipp:pw:"`.
pub trait PasswordStore: Send + Sync {
    /// Return deduplicated passwords suitable for automatic candidate probing.
    fn list(&self) -> Result<Vec<String>, KeyringError>;
    /// Return `(label, password)` pairs for password-book management UI.
    fn list_entries(&self) -> Result<Vec<(String, String)>, KeyringError>;
    /// Store or overwrite `password` under `label`.
    fn save(&self, label: &str, password: &str) -> Result<(), KeyringError>;
    /// Delete the entry identified by `label` if present.
    fn remove(&self, label: &str) -> Result<(), KeyringError>;
}

/// In-memory session password store used for testing and non-persistent mode.
#[derive(Debug, Default)]
pub struct MemoryPasswordStore {
    entries: std::sync::Mutex<Vec<(String, String)>>,
}

impl PasswordStore for MemoryPasswordStore {
    fn list(&self) -> Result<Vec<String>, KeyringError> {
        let guard = self.entries.lock().unwrap();
        Ok(guard.iter().map(|(_, p)| p.clone()).collect())
    }

    fn list_entries(&self) -> Result<Vec<(String, String)>, KeyringError> {
        let guard = self.entries.lock().unwrap();
        Ok(guard.clone())
    }

    fn save(&self, label: &str, password: &str) -> Result<(), KeyringError> {
        let mut guard = self.entries.lock().unwrap();
        guard.retain(|(l, _)| l != label);
        guard.push((label.to_string(), password.to_string()));
        Ok(())
    }

    fn remove(&self, label: &str) -> Result<(), KeyringError> {
        let mut guard = self.entries.lock().unwrap();
        guard.retain(|(l, _)| l != label);
        Ok(())
    }
}

#[cfg(windows)]
pub use windows_store::WindowsCredentialStore;

/// Construct the platform-default encrypted password store.
pub fn default_password_store() -> Box<dyn PasswordStore> {
    #[cfg(windows)]
    {
        Box::new(WindowsCredentialStore::new("zipp:pw:"))
    }
    #[cfg(not(windows))]
    {
        Box::new(MemoryPasswordStore::default())
    }
}
