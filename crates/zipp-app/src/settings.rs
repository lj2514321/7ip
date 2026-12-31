use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::System => "system",
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "light" => ThemeMode::Light,
            "dark" => ThemeMode::Dark,
            _ => ThemeMode::System,
        }
    }

    pub fn resolve_dark(self) -> bool {
        match self {
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
            ThemeMode::System => detect_system_dark_mode(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppSettings {
    pub theme_mode: ThemeMode,
    pub show_preview: bool,
    pub preview_width: f32,
    pub window_width: f32,
    pub window_height: f32,
    pub open_folder_after: bool,
    pub recycle_source_after: bool,
    pub last_extract_dir: Option<PathBuf>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            show_preview: true,
            preview_width: 300.0,
            window_width: 1080.0,
            window_height: 680.0,
            open_folder_after: true,
            recycle_source_after: false,
            last_extract_dir: None,
        }
    }
}

impl AppSettings {
    pub fn default_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                return PathBuf::from(appdata).join("zipp").join("settings.tsv");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("zipp").join("settings.tsv");
        }
        PathBuf::from("settings.tsv")
    }

    pub fn load(path: &Path) -> Self {
        let mut s = Self::default();
        let Ok(text) = fs::read_to_string(path) else {
            return s;
        };
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "theme_mode" => s.theme_mode = ThemeMode::from_str(v),
                "show_preview" => s.show_preview = v.trim() == "1",
                "preview_width" => {
                    if let Ok(w) = v.trim().parse::<f32>() {
                        s.preview_width = w.clamp(220.0, 520.0);
                    }
                }
                "window_width" => {
                    if let Ok(w) = v.trim().parse::<f32>() {
                        s.window_width = w.clamp(780.0, 2560.0);
                    }
                }
                "window_height" => {
                    if let Ok(h) = v.trim().parse::<f32>() {
                        s.window_height = h.clamp(480.0, 1600.0);
                    }
                }
                "open_folder_after" => s.open_folder_after = v.trim() == "1",
                "recycle_source_after" => s.recycle_source_after = v.trim() == "1",
                "last_extract_dir" => {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        s.last_extract_dir = Some(PathBuf::from(trimmed));
                    }
                }
                _ => {}
            }
        }
        s
    }

    pub fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let last_dir = self
            .last_extract_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let content = format!(
            "theme_mode={}\nshow_preview={}\npreview_width={:.0}\nwindow_width={:.0}\nwindow_height={:.0}\nopen_folder_after={}\nrecycle_source_after={}\nlast_extract_dir={}\n",
            self.theme_mode.as_str(),
            if self.show_preview { 1 } else { 0 },
            self.preview_width.clamp(220.0, 520.0),
            self.window_width.clamp(780.0, 2560.0),
            self.window_height.clamp(480.0, 1600.0),
            if self.open_folder_after { 1 } else { 0 },
            if self.recycle_source_after { 1 } else { 0 },
            last_dir,
        );
        let _ = fs::write(path, content);
    }
}

#[cfg(windows)]
pub fn detect_system_dark_mode() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    let subkey: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value_name: Vec<u16> = "AppsUseLightTheme"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut data: u32 = 1;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast::<u8>(),
            &mut size,
        );
        let _ = RegCloseKey(hkey);
        rc == 0 && data == 0
    }
}

#[cfg(not(windows))]
pub fn detect_system_dark_mode() -> bool {
    false
}
