use std::path::{Path, PathBuf};

use zipp_core::password::{PasswordAttempt, PasswordStateMachine};
use zipp_core::safety::{is_dangerous_entry, sanitize_archive_path, DangerReason, SafetyError};
use zipp_core::smart_extract::{deduplicate_volumes, plan_smart_extract, SmartExtractTarget};
use zipp_core::zip_scan::scan_zip_entries;
use zipp_core::ArchiveEntry;

fn entry(id: u32, path: &str, is_dir: bool) -> ArchiveEntry {
    ArchiveEntry {
        id,
        path: path.to_string(),
        engine_path: path.to_string(),
        is_dir,
        size: 10,
        pack_size: Some(10),
        mtime: None,
        crc: None,
        encrypted: false,
        method: None,
        encoding_overridden: false,
    }
}

#[test]
fn sanitize_blocks_zip_slip_and_drives() {
    assert_eq!(
        sanitize_archive_path("../evil.txt"),
        Err(SafetyError::ParentTraversal("../evil.txt".to_string()))
    );
    assert_eq!(
        sanitize_archive_path("a/b/../../evil.txt"),
        Err(SafetyError::ParentTraversal(
            "a/b/../../evil.txt".to_string()
        ))
    );
    assert!(matches!(
        sanitize_archive_path(r"C:\Windows\System32\x.dll"),
        Err(SafetyError::DriveOrUnc(_))
    ));
    assert!(matches!(
        sanitize_archive_path("/etc/passwd"),
        Err(SafetyError::Absolute(_))
    ));
    assert_eq!(
        sanitize_archive_path("dir/sub/ok.txt").unwrap(),
        PathBuf::from("dir").join("sub").join("ok.txt")
    );
}

#[test]
fn detects_dangerous_double_ext_and_bidi() {
    let reasons = is_dangerous_entry("docs/invoice.pdf.exe");
    assert!(reasons.contains(&DangerReason::ExecutableExtension("exe".to_string())));
    assert!(reasons.contains(&DangerReason::DoubleExtension {
        inner: "pdf".to_string(),
        outer: "exe".to_string(),
    }));
    let bidi = is_dangerous_entry("photo\u{202E}gpj.exe");
    assert!(bidi.contains(&DangerReason::BidiOverrideControl));
    assert!(is_dangerous_entry("notes/readme.md").is_empty());
}

#[test]
fn smart_extract_plans_and_hints() {
    let single = vec![entry(0, "dist/index.html", false), entry(1, "dist/app.js", false)];
    let plan = plan_smart_extract(Path::new("web.zip"), Path::new("out"), &single);
    assert_eq!(plan.target, SmartExtractTarget::Direct);
    assert_eq!(plan.generic_single_folder_hint.as_deref(), Some("dist"));

    let multi = vec![entry(0, "a.txt", false), entry(1, "b.txt", false)];
    let plan2 = plan_smart_extract(Path::new("bundle.tar.gz"), Path::new("out"), &multi);
    assert_eq!(
        plan2.target,
        SmartExtractTarget::WrapInFolder("bundle".to_string())
    );
    assert_eq!(plan2.target_dir, PathBuf::from("out").join("bundle"));
}

#[test]
fn deduplicates_multi_volumes() {
    let items = vec![
        PathBuf::from(r"C:\tmp\game.7z.002"),
        PathBuf::from(r"C:\tmp\game.7z.001"),
        PathBuf::from(r"C:\tmp\movie.part2.rar"),
        PathBuf::from(r"C:\tmp\movie.part1.rar"),
        PathBuf::from(r"C:\tmp\single.zip"),
    ];
    let deduped = deduplicate_volumes(&items);
    assert_eq!(deduped.len(), 3);
}

#[test]
fn password_state_machine_never_loops() {
    let mut sm = PasswordStateMachine::new(vec!["p1".into(), "p2".into(), "p1".into()]);
    assert_eq!(sm.next_auto(), PasswordAttempt::Candidate("p1".into()));
    assert_eq!(sm.next_auto(), PasswordAttempt::Candidate("p2".into()));
    assert_eq!(sm.next_auto(), PasswordAttempt::NeedUserPrompt);
    for _ in 0..5 {
        assert!(sm.record_manual_attempt());
    }
    assert!(!sm.record_manual_attempt());
    assert_eq!(sm.next_auto(), PasswordAttempt::Exhausted);
}

#[test]
fn scans_real_mixed_zip_sample_if_present() {
    let sample = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests-artifacts")
        .join("mixed_gbk_utf8.zip");
    if !sample.is_file() {
        return;
    }
    let res = scan_zip_entries(&sample, None);
    assert_eq!(res.entries.len(), 3);
    assert_eq!(
        res.decoded_overrides.get(&0).map(String::as_str),
        Some("中文目录/测试文档.txt")
    );
    // Entry 1 has UTF-8 flag bit 11, so no override needed.
    assert!(!res.decoded_overrides.contains_key(&1));
    // Entry 2 has Info-ZIP 0x7075 Unicode extra field.
    assert_eq!(
        res.decoded_overrides.get(&2).map(String::as_str),
        Some("扩展头目录/正确中文名.txt")
    );
}

#[test]
fn supported_archive_exts_and_write_formats_are_consistent() {
    use zipp_core::{
        builtin_presets, is_supported_archive_ext, is_supported_archive_path, CompressFormat,
        SUPPORTED_ARCHIVE_EXTS,
    };

    assert_eq!(SUPPORTED_ARCHIVE_EXTS.len(), 26);
    for expected in ["rar", "r00", "001", "iso", "udf", "img", "cab", "wim", "esd", "dmg", "vhd", "vhdx"] {
        assert!(is_supported_archive_ext(expected), "missing {expected}");
    }
    for excluded in ["exe", "msi", "docx", "xlsx", "pdf"] {
        assert!(!is_supported_archive_ext(excluded), "unexpected {excluded}");
    }
    assert!(is_supported_archive_path(Path::new("C:\\disc\\win11.ISO")));
    assert!(is_supported_archive_path(Path::new("backup.part1.RAR")));

    assert_eq!(CompressFormat::from_output_path(Path::new("a.tar.gz")), CompressFormat::TarGz);
    assert_eq!(CompressFormat::from_output_path(Path::new("a.tgz")), CompressFormat::TarGz);
    assert_eq!(CompressFormat::from_output_path(Path::new("a.tar.xz")), CompressFormat::TarXz);
    assert_eq!(CompressFormat::from_output_path(Path::new("a.tar.bz2")), CompressFormat::TarBz2);
    assert_eq!(CompressFormat::from_output_path(Path::new("a.wim")), CompressFormat::Wim);

    let presets = builtin_presets();
    assert_eq!(presets.len(), 6);
    assert!(presets.iter().any(|p| p.id == "linux-targz" && p.format == CompressFormat::TarGz));
}
