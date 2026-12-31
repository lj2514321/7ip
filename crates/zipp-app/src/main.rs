#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;
mod drop_target;
mod dwm;
mod format;
mod gui;
mod settings;
mod worker;

use std::path::PathBuf;

use anyhow::{bail, Result};

fn attach_parent_console() {
    #[cfg(all(windows, not(debug_assertions)))]
    unsafe {
        use windows_sys::Win32::System::Console::{
            AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
        };
        let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
        if stdout.is_null() || stdout as isize == -1 {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        return gui::run_gui(gui::GuiLaunch::Empty, None);
    }

    // Optional `--theme light|dark|system` override before or after launch target.
    let mut theme_override = None;
    let mut filtered = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--theme" {
            if let Some(val) = args.get(i + 1) {
                theme_override = Some(settings::ThemeMode::from_str(val));
            }
            i += 2;
            continue;
        }
        filtered.push(args[i].clone());
        i += 1;
    }

    if filtered.is_empty() {
        return gui::run_gui(gui::GuiLaunch::Empty, theme_override);
    }

    match filtered[0].as_str() {
        "--gui" => {
            let mode = match filtered.get(1) {
                Some(p) => gui::GuiLaunch::OpenArchive(PathBuf::from(p)),
                None => gui::GuiLaunch::Empty,
            };
            return gui::run_gui(mode, theme_override);
        }
        "--compress" => {
            let sources: Vec<PathBuf> = filtered[1..].iter().map(PathBuf::from).collect();
            return gui::run_gui(gui::GuiLaunch::Compress(sources), theme_override);
        }
        "register-menu" | "unregister-menu" | "register-assoc" | "unregister-assoc"
        | "formats" | "list" | "extract" | "mem" | "create" | "smart-extract" => {
            attach_parent_console();
            cli::run_cli(&filtered)
        }
        other => {
            let candidate = PathBuf::from(other);
            if candidate.exists() {
                gui::run_gui(gui::GuiLaunch::OpenArchive(candidate), theme_override)
            } else {
                attach_parent_console();
                bail!("unknown command or missing archive: {other}");
            }
        }
    }
}
