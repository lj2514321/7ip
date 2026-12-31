pub mod drag_out;
#[cfg(windows)]
mod windows_shell;

pub use drag_out::{cleanup_stale_drag_temp, start_drag_out};

use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum OsError {
    #[error("OS integration error: {0}")]
    Failed(String),
    #[error("not implemented on this platform")]
    Unsupported,
}

/// OS-specific shell integration operations (context menu, associations, file manager, recycle bin).
///
/// # Contracts
/// - On Windows, menu and association registration writes strictly to `HKEY_CURRENT_USER` (no elevation required).
/// - `move_to_recycle_bin` is idempotent when `path` does not exist.
pub trait ShellIntegration: Send + Sync {
    /// Open the system file manager highlighting `path` (if file) or browsing it (if directory).
    fn reveal_in_file_manager(&self, path: &Path) -> Result<(), OsError>;
    /// Move `path` to the OS recycle bin / trash instead of permanently deleting it.
    fn move_to_recycle_bin(&self, path: &Path) -> Result<(), OsError>;
    /// Register classic per-user context menu commands pointing at `exe_path`.
    fn register_context_menu(&self, exe_path: &Path) -> Result<(), OsError>;
    /// Remove classic per-user context menu commands installed by `register_context_menu`.
    fn unregister_context_menu(&self) -> Result<(), OsError>;
    /// Register non-invasive file associations (e.g. `OpenWithProgids`) without hijacking defaults.
    fn register_file_associations(&self, exe_path: &Path) -> Result<(), OsError>;
    /// Remove file associations installed by `register_file_associations`.
    fn unregister_file_associations(&self) -> Result<(), OsError>;
}

#[cfg(windows)]
pub use windows_shell::WindowsShellIntegration;

pub fn default_shell_integration() -> Box<dyn ShellIntegration> {
    #[cfg(windows)]
    {
        Box::new(WindowsShellIntegration)
    }
    #[cfg(not(windows))]
    {
        Box::new(FallbackShellIntegration)
    }
}

#[cfg(not(windows))]
struct FallbackShellIntegration;

#[cfg(not(windows))]
impl ShellIntegration for FallbackShellIntegration {
    fn reveal_in_file_manager(&self, path: &Path) -> Result<(), OsError> {
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| OsError::Failed(e.to_string()))
    }

    fn move_to_recycle_bin(&self, _path: &Path) -> Result<(), OsError> {
        Err(OsError::Unsupported)
    }

    fn register_context_menu(&self, _exe_path: &Path) -> Result<(), OsError> {
        Err(OsError::Unsupported)
    }

    fn unregister_context_menu(&self, ) -> Result<(), OsError> {
        Err(OsError::Unsupported)
    }

    fn register_file_associations(&self, _exe_path: &Path) -> Result<(), OsError> {
        Err(OsError::Unsupported)
    }

    fn unregister_file_associations(&self) -> Result<(), OsError> {
        Err(OsError::Unsupported)
    }
}
