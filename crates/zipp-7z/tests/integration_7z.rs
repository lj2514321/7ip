use std::path::{Path, PathBuf};

use zipp_7z::{SevenZipArchive, SevenZipEngine};
use zipp_core::{
    plan_smart_extract, ArchiveEngine, ConflictAction, EngineError, ExtractOptions, PasswordStage,
    ProgressEvent, SmartExtractTarget,
};

const DEFAULT_DLL: &str = r"C:\Program Files\NVIDIA Corporation\NVIDIA App\7z.dll";

fn engine() -> Option<SevenZipEngine> {
    let path = std::env::var("ZIPP_7Z_DLL")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_DLL));
    if !path.is_file() {
        return None;
    }
    Some(SevenZipEngine::load_from_path(&path).expect("load 7z.dll"))
}

fn samples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests-artifacts")
}

#[test]
fn dump_7z_and_zip_real_property_ids() {
    let Some(eng) = engine() else { return };
    let sample = samples_dir().join("content_encrypted.7z");
    if !sample.is_file() {
        return;
    }
    let handle = eng.open(&sample, None, None).expect("open 7z");
    let sz_handle = unsafe { &*(handle.as_ref() as *const dyn zipp_core::ArchiveHandle as *const SevenZipArchive) };
    let props = sz_handle.dump_item_properties();
    println!("=== 7z item properties (count={}) ===", props.len());
    for (id, name, vt) in props {
        println!("  kpid={id:3} | vt={vt:2} | name={name:?}");
    }
}

#[test]
fn encrypted_7z_header_and_content_flows() {
    let Some(eng) = engine() else { return };
    let dir = samples_dir();
    if !dir.join("header_encrypted.7z").is_file() {
        return;
    }

    // 1. Header-encrypted without password -> PasswordRequired(OpenHeader)
    let err = eng.open(&dir.join("header_encrypted.7z"), None, None).err().unwrap();
    assert!(matches!(err, EngineError::PasswordRequired { stage: PasswordStage::OpenHeader }));

    // 2. Header-encrypted with wrong password -> WrongPassword(OpenHeader)
    let mut wrong_used = false;
    let mut wrong_cb = |_s| {
        if !wrong_used {
            wrong_used = true;
            Some("wrong-pw".to_string())
        } else {
            None
        }
    };
    let err2 = eng
        .open(&dir.join("header_encrypted.7z"), None, Some(&mut wrong_cb))
        .err()
        .unwrap();
    assert!(
        matches!(err2, EngineError::WrongPassword { stage: PasswordStage::OpenHeader }),
        "unexpected error for wrong header pw: {err2:?}"
    );

    // 3. Content-encrypted open succeeds without password, extract with wrong password fails
    let mut handle = eng.open(&dir.join("content_encrypted.7z"), None, None).unwrap();
    println!(
        "content_encrypted.7z info: header_encrypted={}, has_encrypted_entries={}",
        handle.info().header_encrypted,
        handle.info().has_encrypted_entries
    );
    assert!(!handle.info().header_encrypted);
    assert!(
        handle.info().has_encrypted_entries,
        "expected kpidEncrypted=true for content_encrypted.7z entries"
    );

    let tmp = dir.join("it_content_wrong");
    let _ = std::fs::remove_dir_all(&tmp);
    let mut bad_opts = ExtractOptions::new(&tmp);
    bad_opts.password = Some("bad".to_string());
    let err3 = handle.extract(&bad_opts, None, None, None).unwrap_err();
    assert!(
        matches!(err3, EngineError::WrongPassword { stage: PasswordStage::ExtractContent }),
        "unexpected error for wrong content pw: {err3:?}"
    );

    // 4. Correct password succeeds
    let tmp_ok = dir.join("it_content_ok");
    let _ = std::fs::remove_dir_all(&tmp_ok);
    let mut ok_opts = ExtractOptions::new(&tmp_ok);
    ok_opts.password = Some("zipp-content".to_string());
    let report = handle.extract(&ok_opts, None, None, None).unwrap();
    assert_eq!(report.extracted_files, 2);
    assert_eq!(
        std::fs::read_to_string(tmp_ok.join("secret_pkg/hello.txt")).unwrap(),
        "secret payload 12345"
    );
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&tmp_ok);
}

#[test]
fn cancellation_and_conflict_skip_work() {
    let Some(eng) = engine() else { return };
    let sample = samples_dir().join("mixed_gbk_utf8.zip");
    if !sample.is_file() {
        return;
    }

    let mut handle = eng.open(&sample, None, None).unwrap();
    let tmp = samples_dir().join("it_cancel");
    let _ = std::fs::remove_dir_all(&tmp);

    // Cancel immediately on first progress event
    let mut cancel_cb = |_ev: ProgressEvent| false;
    let opts = ExtractOptions::new(&tmp);
    let err = handle.extract(&opts, Some(&mut cancel_cb), None, None).unwrap_err();
    assert!(matches!(err, EngineError::Cancelled), "expected Cancelled, got {err:?}");

    // Extract normally, then extract again with Skip -> 3 skipped, 0 extracted
    let r1 = handle.extract(&opts, None, None, None).unwrap();
    assert_eq!(r1.extracted_files, 3);

    let mut skip_opts = ExtractOptions::new(&tmp);
    skip_opts.default_conflict_action = ConflictAction::Skip;
    let r2 = handle.extract(&skip_opts, None, None, None).unwrap();
    assert_eq!(r2.extracted_files, 0);
    assert_eq!(r2.skipped_files, 3);

    // Smart extract plan on pure_gbk.zip wraps into folder
    let gbk_handle = eng.open(&samples_dir().join("pure_gbk.zip"), None, None).unwrap();
    assert_eq!(gbk_handle.info().detected_encoding.as_deref(), Some("GBK"));
    let plan = plan_smart_extract(&samples_dir().join("pure_gbk.zip"), &tmp, gbk_handle.entries());
    assert_eq!(plan.target, SmartExtractTarget::WrapInFolder("pure_gbk".to_string()));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn zip_slip_is_blocked_without_writing_outside() {
    let Some(eng) = engine() else { return };
    let sample = samples_dir().join("zip_slip.zip");
    if !sample.is_file() {
        return;
    }
    let tmp = samples_dir().join("it_slip_guard").join("inner");
    let evil_target = samples_dir().join("it_slip_guard").join("evil.txt");
    let _ = std::fs::remove_dir_all(samples_dir().join("it_slip_guard"));

    let mut handle = eng.open(&sample, None, None).unwrap();
    let opts = ExtractOptions::new(&tmp);
    let err = handle.extract(&opts, None, None, None).unwrap_err();
    assert!(matches!(err, EngineError::UnsafePath { .. }), "got {err:?}");
    assert!(!evil_target.exists(), "zip slip wrote outside target dir!");
}

#[test]
fn iso9660_and_rar5_and_mislabelled_sniffing_work() {
    let Some(eng) = engine() else { return };
    let dir = samples_dir();

    // 1. Real ISO 9660 (magic at 0x8001; UDF tried first and cleanly falls back to Iso)
    let iso_sample = dir.join("sample.iso");
    if iso_sample.is_file() {
        let mut h = eng.open(&iso_sample, None, None).expect("open sample.iso");
        assert!(
            h.info().format_name.eq_ignore_ascii_case("iso"),
            "expected Iso format, got {}",
            h.info().format_name
        );
        let out_iso = dir.join("it_iso_out");
        let _ = std::fs::remove_dir_all(&out_iso);
        let rep = h
            .extract(&ExtractOptions::new(&out_iso), None, None, None)
            .expect("extract sample.iso");
        assert_eq!(rep.extracted_files, 1);
        let content = std::fs::read_to_string(out_iso.join("HELLO.TXT")).expect("read HELLO.TXT");
        assert_eq!(content, "Hello from real ISO 9660 image!\n");
        let _ = std::fs::remove_dir_all(&out_iso);
    }

    // 2. Real RAR 5.0 archive + magic sniffing under wrong extension
    let rar_sample = dir.join("sample_v5.rar");
    if rar_sample.is_file() {
        let mut h = eng.open(&rar_sample, None, None).expect("open sample_v5.rar");
        assert!(
            h.info().format_name.eq_ignore_ascii_case("rar5"),
            "expected Rar5 format, got {}",
            h.info().format_name
        );
        let out_rar = dir.join("it_rar5_out");
        let _ = std::fs::remove_dir_all(&out_rar);
        let rep = h
            .extract(&ExtractOptions::new(&out_rar), None, None, None)
            .expect("extract sample_v5.rar");
        assert_eq!(rep.extracted_files, 1);
        let content =
            std::fs::read_to_string(out_rar.join("readme_rar5.txt")).expect("read readme_rar5.txt");
        assert_eq!(content, "Hello from real RAR5 archive!\n");
        let _ = std::fs::remove_dir_all(&out_rar);

        // Mislabelled extension (`.dat`) should still open via signature sniffing.
        let disguised = dir.join("it_disguised.dat");
        std::fs::copy(&rar_sample, &disguised).unwrap();
        let dh = eng.open(&disguised, None, None).expect("open disguised rar5");
        assert!(dh.info().format_name.eq_ignore_ascii_case("rar5"));
        assert_eq!(dh.entries().len(), 1);
        let _ = std::fs::remove_file(&disguised);
    }
}
