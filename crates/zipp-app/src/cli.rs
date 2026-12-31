use std::path::PathBuf;

use anyhow::{bail, Result};
use zipp_7z::SevenZipEngine;
use zipp_core::{
    plan_smart_extract, ArchiveEngine, CompressFormat, CompressOptions, ConflictAction,
    ExtractOptions, FilterRules, ProgressEvent, ZipEncryption,
};
use zipp_os::default_shell_integration;

pub fn handle_os_command(cmd: &str) -> Result<bool> {
    match cmd {
        "register-menu" => {
            let exe = sibling_gui_exe();
            default_shell_integration().register_context_menu(&exe)?;
            println!("registered HKCU context menu for {}", exe.display());
            Ok(true)
        }
        "unregister-menu" => {
            default_shell_integration().unregister_context_menu()?;
            println!("unregistered HKCU context menu");
            Ok(true)
        }
        "register-assoc" => {
            let exe = sibling_gui_exe();
            default_shell_integration().register_file_associations(&exe)?;
            println!("registered HKCU OpenWithProgids for {}", exe.display());
            Ok(true)
        }
        "unregister-assoc" => {
            default_shell_integration().unregister_file_associations()?;
            println!("unregistered HKCU OpenWithProgids");
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Prefer registering sibling `zipp-app.exe` even when invoked from `zipp-cli.exe`.
fn sibling_gui_exe() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let gui = dir.join("zipp-app.exe");
            if gui.is_file() {
                return gui;
            }
        }
        return exe;
    }
    PathBuf::from("zipp-app.exe")
}

pub fn run_cli(args: &[String]) -> Result<()> {
    if args.is_empty() {
        print_usage();
        return Ok(());
    }
    if handle_os_command(&args[0])? {
        return Ok(());
    }

    let engine = SevenZipEngine::load_default()?;
    eprintln!("[zipp] loaded 7z.dll: {}", engine.dll_path().display());

    match args[0].as_str() {
        "smart-extract" => {
            if args.len() < 2 {
                bail!("missing <archive>");
            }
            let archive_path = PathBuf::from(&args[1]);
            let dest_root = archive_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."));
            let mut handle = engine.open(&archive_path, None, None)?;
            let plan = plan_smart_extract(&archive_path, &dest_root, handle.entries());
            let mut opts = ExtractOptions::new(&plan.target_dir);
            opts.default_conflict_action = ConflictAction::AutoRename;
            let report = handle.extract(&opts, None, None, None)?;
            let _ = default_shell_integration().reveal_in_file_manager(&plan.target_dir);
            println!(
                "smart_extract_done | files={} target={} hint={:?}",
                report.extracted_files,
                plan.target_dir.display(),
                plan.generic_single_folder_hint
            );
        }
        "formats" => {
            let formats = engine.supported_formats();
            println!("formats_count={}", formats.len());
            for f in formats {
                println!(
                    "  {} | update={} | ext={}",
                    f.name,
                    f.can_update,
                    f.extensions.join(",")
                );
            }
        }
        "list" => {
            if args.len() < 2 {
                bail!("missing <archive>");
            }
            let archive_path = PathBuf::from(&args[1]);
            let password = find_flag(&args[2..], "--password");
            let encoding = find_flag(&args[2..], "--encoding");
            let mut pw_used = false;
            let mut pw_cb = |_stage| {
                if !pw_used {
                    pw_used = true;
                    password.clone()
                } else {
                    None
                }
            };
            let handle = engine.open(&archive_path, encoding.as_deref(), Some(&mut pw_cb))?;
            let info = handle.info();
            println!(
                "archive={} | format={} | items={} | size={} | detected_encoding={:?} | header_encrypted={} | has_encrypted_entries={}",
                info.path.display(),
                info.format_name,
                info.entry_count,
                info.total_size,
                info.detected_encoding,
                info.header_encrypted,
                info.has_encrypted_entries
            );
            for e in handle.entries() {
                println!(
                    "  [{}] dir={} enc={} override={} size={} path={:?} (engine={:?})",
                    e.id, e.is_dir, e.encrypted, e.encoding_overridden, e.size, e.path, e.engine_path
                );
            }
        }
        "extract" => {
            if args.len() < 3 {
                bail!("missing <archive> <dest>");
            }
            let archive_path = PathBuf::from(&args[1]);
            let dest_root = PathBuf::from(&args[2]);
            let smart = args.iter().any(|a| a == "--smart");
            let password = find_flag(&args[3..], "--password");
            let encoding = find_flag(&args[3..], "--encoding");

            let mut pw_used = false;
            let mut pw_cb = |_stage| {
                if !pw_used {
                    pw_used = true;
                    password.clone()
                } else {
                    None
                }
            };
            let mut handle = engine.open(&archive_path, encoding.as_deref(), Some(&mut pw_cb))?;
            let final_dest = if smart {
                let plan = plan_smart_extract(&archive_path, &dest_root, handle.entries());
                println!(
                    "smart_plan={:?} | target_dir={} | hint={:?}",
                    plan.target,
                    plan.target_dir.display(),
                    plan.generic_single_folder_hint
                );
                plan.target_dir
            } else {
                dest_root
            };

            let mut opts = ExtractOptions::new(final_dest);
            opts.password = password;
            opts.default_conflict_action = ConflictAction::Overwrite;

            let mut progress_cb = |ev: ProgressEvent| {
                match ev {
                    ProgressEvent::Total { total_bytes } => {
                        eprintln!("[progress] total={total_bytes}");
                    }
                    ProgressEvent::Update {
                        completed_bytes,
                        total_bytes,
                        current_entry,
                    } => {
                        eprintln!(
                            "[progress] {completed_bytes}/{total_bytes} entry={current_entry:?}"
                        );
                    }
                }
                true
            };

            let report = handle.extract(&opts, Some(&mut progress_cb), None, None)?;
            println!(
                "extract_done | files={} dirs={} skipped={} renamed={} bytes={}",
                report.extracted_files,
                report.created_dirs,
                report.skipped_files,
                report.renamed_files,
                report.bytes_written
            );
        }
        "mem" => {
            if args.len() < 3 {
                bail!("missing <archive> <entry_id>");
            }
            let archive_path = PathBuf::from(&args[1]);
            let entry_id: u32 = args[2].parse()?;
            let max_bytes: u64 = find_flag(&args[3..], "--max-bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1024 * 1024);
            let password = find_flag(&args[3..], "--password");
            let mut pw_used = false;
            let mut pw_cb = |_stage| {
                if !pw_used {
                    pw_used = true;
                    password.clone()
                } else {
                    None
                }
            };
            let mut handle = engine.open(&archive_path, None, Some(&mut pw_cb))?;
            let bytes = handle.extract_entry_to_memory(entry_id, max_bytes, password.as_deref())?;
            println!("mem_bytes={}", bytes.len());
            println!("mem_text={:?}", String::from_utf8_lossy(&bytes));
        }
        "create" => {
            if args.len() < 3 {
                bail!("usage: zipp-cli create <output> <inputs...> [--level N] [--password pw] [--encrypt-headers] [--zip-enc aes256|zipcrypto] [--volume-bytes N] [--exclude-junk] [--exclude-dev] [--exclude pat]");
            }
            let output_path = PathBuf::from(&args[1]);
            let format = match output_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("7z") => CompressFormat::SevenZip,
                Some("tar") => CompressFormat::Tar,
                _ => CompressFormat::Zip,
            };
            let mut sources = Vec::new();
            let mut i = 2usize;
            while i < args.len() {
                let a = &args[i];
                if a.starts_with("--") {
                    if matches!(
                        a.as_str(),
                        "--level" | "--password" | "--zip-enc" | "--volume-bytes" | "--exclude"
                    ) {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                sources.push(PathBuf::from(a));
                i += 1;
            }
            if sources.is_empty() {
                bail!("no input files or directories given");
            }
            let level = find_flag(&args[2..], "--level")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(5);
            let password = find_flag(&args[2..], "--password");
            let encrypt_headers = args.iter().any(|a| a == "--encrypt-headers")
                || (format == CompressFormat::SevenZip && password.is_some());
            let zip_encryption = match find_flag(&args[2..], "--zip-enc").as_deref() {
                Some("zipcrypto") => ZipEncryption::ZipCrypto,
                _ => ZipEncryption::Aes256,
            };
            let volume_bytes = find_flag(&args[2..], "--volume-bytes")
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|v| *v > 0);
            let exclude_junk = args.iter().any(|a| a == "--exclude-junk");
            let exclude_dev = args.iter().any(|a| a == "--exclude-dev");
            let custom_pat = find_flag(&args[2..], "--exclude").unwrap_or_default();

            let opts = CompressOptions {
                output_path,
                sources,
                format,
                level,
                password,
                encrypt_headers,
                zip_encryption,
                volume_bytes,
                filters: FilterRules::from_custom_text(exclude_junk, exclude_dev, &custom_pat),
            };
            let report = engine.compress(&opts, None)?;
            println!(
                "compress_done | files={} dirs={} excluded={} input_bytes={} output_bytes={} outputs={:?}",
                report.files_added,
                report.dirs_added,
                report.excluded_count,
                report.input_bytes,
                report.output_bytes,
                report.output_files
            );
        }
        other => bail!("unknown command: {other}"),
    }

    Ok(())
}

pub fn print_usage() {
    println!("zipp-cli usage:");
    println!("  zipp-cli formats");
    println!("  zipp-cli list <archive> [--password <pw>] [--encoding <label>]");
    println!("  zipp-cli extract <archive> <dest> [--smart] [--password <pw>] [--encoding <label>]");
    println!("  zipp-cli smart-extract <archive>");
    println!("  zipp-cli mem <archive> <entry_id> [--max-bytes <n>] [--password <pw>]");
    println!("  zipp-cli create <output> <inputs...> [--level N] [--password pw] [--encrypt-headers] [--zip-enc aes256|zipcrypto] [--volume-bytes N] [--exclude-junk] [--exclude-dev] [--exclude pat]");
    println!("  zipp-cli register-menu | unregister-menu");
    println!("  zipp-cli register-assoc | unregister-assoc");
}

fn find_flag(args: &[String], name: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == name)?;
    args.get(pos + 1).cloned()
}
