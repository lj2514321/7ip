use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use zipp_7z::SevenZipEngine;
use zipp_core::{
    builtin_presets, collect_compress_items, ArchiveEngine, CompressFormat, CompressOptions,
    EngineError, FilterRules, PasswordStage, ZipEncryption,
};

const DEFAULT_DLL: &str = r"C:\Program Files\NVIDIA Corporation\NVIDIA App\7z.dll";
const DEFAULT_EXE: &str = r"C:\Program Files\NVIDIA Corporation\NVIDIA App\7z.exe";

fn find_7z_exe() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("ZIPP_7Z_EXE") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    for candidate in [DEFAULT_EXE, r"C:\Program Files\7-Zip\7z.exe"] {
        let pb = PathBuf::from(candidate);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

fn engine() -> Option<SevenZipEngine> {
    let path = std::env::var("ZIPP_7Z_DLL")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_DLL));
    if !path.is_file() {
        return None;
    }
    Some(SevenZipEngine::load_from_path(&path).expect("load 7z.dll"))
}

fn prepare_source_tree(root: &Path) {
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(root.join(".git/objects")).unwrap();
    fs::write(root.join("docs/说明文档.txt"), "zipp 压缩实机验证中文内容！").unwrap();
    fs::write(root.join("docs/Thumbs.db"), "junk").unwrap();
    fs::write(root.join(".DS_Store"), "mac junk").unwrap();
    fs::write(root.join("node_modules/pkg/index.js"), "console.log(1)").unwrap();
    fs::write(root.join(".git/objects/abc"), "git obj").unwrap();

    // Generate deterministic pseudo-random incompressible payload (~8 KB) for multi-volume split test.
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut data = Vec::with_capacity(8192);
    for _ in 0..8192 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        data.push((state >> 32) as u8);
    }
    fs::write(root.join("random.bin"), &data).unwrap();
}

#[test]
fn compress_zip_aes256_and_zipcrypto_and_filters() {
    let Some(eng) = engine() else { return };
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests-artifacts")
        .join("compress_test");
    let src = base.join("sample_project");
    prepare_source_tree(&src);

    let filters = FilterRules::from_custom_text(true, true, "*.log");
    let plan = collect_compress_items(&[src.clone()], &filters);
    assert_eq!(plan.included_files, 2, "expected docs/说明文档.txt + random.bin");
    assert!(plan.excluded_count >= 4, "expected junk + dev exclusions");

    // 1. ZIP AES-256
    let zip_aes = base.join("out_aes256.zip");
    let mut opts = CompressOptions::from_preset(&zip_aes, vec![src.clone()], &builtin_presets()[0]);
    opts.password = Some("aes-pw".to_string());
    opts.filters = filters.clone();
    let report = eng.compress(&opts, None).expect("compress zip aes256");
    assert_eq!(report.files_added, 2);
    assert!(zip_aes.is_file());

    // Inspect with real 7z.exe
    let sevenz_exe = find_7z_exe();
    if let Some(ref exe) = sevenz_exe {
        let out = Command::new(exe)
            .args(["l", "-slt", "-sccUTF-8", "-paes-pw", &zip_aes.to_string_lossy()])
            .output()
            .expect("run 7z.exe");
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("=== 7z.exe l -slt out_aes256.zip ===\n{stdout}");
        assert!(out.status.success());
        assert!(stdout.contains("AES-256"), "expected AES-256 method in zip");
        assert!(stdout.contains("说明文档.txt"), "expected UTF-8 chinese filename");
        assert!(!stdout.contains("Thumbs.db"), "junk should be excluded");
        assert!(!stdout.contains("node_modules"), "dev dir should be excluded");
    }

    // 2. ZIP ZipCrypto
    let zip_zc = base.join("out_zipcrypto.zip");
    opts.output_path = zip_zc.clone();
    opts.zip_encryption = ZipEncryption::ZipCrypto;
    eng.compress(&opts, None).expect("compress zip zipcrypto");
    if let Some(ref exe) = sevenz_exe {
        let out = Command::new(exe)
            .args(["l", "-slt", "-paes-pw", &zip_zc.to_string_lossy()])
            .output()
            .expect("run 7z.exe");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success());
        assert!(stdout.contains("ZipCrypto"), "expected ZipCrypto method in zip");
    }

    // 3. 7z header-encrypted ultra
    let arc_7z = base.join("out_ultra_mhe.7z");
    let mut opts7 = CompressOptions::from_preset(&arc_7z, vec![src.clone()], &builtin_presets()[2]);
    opts7.password = Some("7z-secret".to_string());
    opts7.encrypt_headers = true;
    opts7.filters = filters.clone();
    eng.compress(&opts7, None).expect("compress 7z mhe");

    let open_no_pw = eng.open(&arc_7z, None, None).err().unwrap();
    assert!(matches!(
        open_no_pw,
        EngineError::PasswordRequired { stage: PasswordStage::OpenHeader }
    ));

    let mut pw_used = false;
    let mut cb = |_| {
        if !pw_used {
            pw_used = true;
            Some("7z-secret".to_string())
        } else {
            None
        }
    };
    let handle = eng.open(&arc_7z, None, Some(&mut cb)).expect("open mhe 7z");
    assert!(handle.info().header_encrypted);
    assert!(handle.info().has_encrypted_entries);

    // 4. Multi-volume 7z split (2 KB volumes over ~8 KB random data)
    let vol_base = base.join("out_split.7z");
    let vol_opts = CompressOptions {
        output_path: vol_base.clone(),
        sources: vec![src.clone()],
        format: CompressFormat::SevenZip,
        level: 0,
        password: None,
        encrypt_headers: false,
        zip_encryption: ZipEncryption::Aes256,
        volume_bytes: Some(2048),
        filters,
    };
    let vol_report = eng.compress(&vol_opts, None).expect("compress split 7z");
    println!("split_volumes={:?}", vol_report.output_files);
    assert!(vol_report.output_files.len() >= 3, "expected >=3 volumes");
    if let Some(ref exe) = sevenz_exe {
        let first_vol = &vol_report.output_files[0];
        let out = Command::new(exe)
            .args(["t", &first_vol.to_string_lossy()])
            .output()
            .expect("run 7z.exe test on split volume");
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("=== 7z.exe t split ===\n{stdout}");
        assert!(out.status.success(), "split volume failed 7z.exe test");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn compress_compound_tar_and_wim_and_multivol_open() {
    use zipp_core::ExtractOptions;

    let Some(eng) = engine() else { return };
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests-artifacts")
        .join("multi_format_test");
    let src = base.join("sample_project");
    prepare_source_tree(&src);
    let filters = FilterRules::from_custom_text(true, true, "*.log");
    let sevenz_exe = find_7z_exe();

    // 1. Compound TAR.GZ / TAR.XZ / TAR.BZ2 write -> 7z.exe verify -> transparent unwrap open & extract
    for (filename, fmt, expected_fmt_name) in [
        ("bundle.tar.gz", CompressFormat::TarGz, "gzip+tar"),
        ("bundle.tar.xz", CompressFormat::TarXz, "xz+tar"),
        ("bundle.tar.bz2", CompressFormat::TarBz2, "bzip2+tar"),
    ] {
        let out_arc = base.join(filename);
        let opts = CompressOptions {
            output_path: out_arc.clone(),
            sources: vec![src.clone()],
            format: fmt,
            level: 3,
            password: None,
            encrypt_headers: false,
            zip_encryption: ZipEncryption::Aes256,
            volume_bytes: None,
            filters: filters.clone(),
        };
        let rep = eng.compress(&opts, None).expect(filename);
        assert_eq!(rep.files_added, 2);
        assert!(out_arc.is_file());

        if let Some(ref exe) = sevenz_exe {
            let out = Command::new(exe)
                .args(["t", &out_arc.to_string_lossy()])
                .output()
                .expect("7z.exe t compound");
            assert!(out.status.success(), "7z.exe t failed on {filename}");
        }

        let mut handle = eng.open(&out_arc, None, None).expect("open compound tar");
        assert_eq!(
            handle.info().format_name,
            expected_fmt_name,
            "expected transparent unwrap for {filename}"
        );
        assert!(
            handle
                .entries()
                .iter()
                .any(|e| e.path.ends_with("docs/说明文档.txt")),
            "expected unwrapped inner entry in {filename}, got: {:?}",
            handle.entries().iter().map(|e| &e.path).collect::<Vec<_>>()
        );

        let dest = base.join(format!("ext_{filename}"));
        let _ = fs::remove_dir_all(&dest);
        let ext_rep = handle
            .extract(&ExtractOptions::new(&dest), None, None, None)
            .expect("extract unwrapped compound");
        assert_eq!(ext_rep.extracted_files, 2);
        let txt = fs::read_to_string(dest.join("sample_project/docs/说明文档.txt")).unwrap();
        assert_eq!(txt, "zipp 压缩实机验证中文内容！");
        let _ = fs::remove_dir_all(&dest);
    }

    // 2. WIM write -> 7z.exe verify -> open & extract
    let out_wim = base.join("bundle.wim");
    let wim_opts = CompressOptions {
        output_path: out_wim.clone(),
        sources: vec![src.clone()],
        format: CompressFormat::Wim,
        level: 0,
        password: None,
        encrypt_headers: false,
        zip_encryption: ZipEncryption::Aes256,
        volume_bytes: None,
        filters: filters.clone(),
    };
    let wim_rep = eng.compress(&wim_opts, None).expect("compress wim");
    assert_eq!(wim_rep.files_added, 2);
    if let Some(ref exe) = sevenz_exe {
        let out = Command::new(exe)
            .args(["t", &out_wim.to_string_lossy()])
            .output()
            .expect("7z.exe t wim");
        assert!(out.status.success(), "7z.exe t failed on wim");
    }
    let mut wim_h = eng.open(&out_wim, None, None).expect("open wim");
    assert!(wim_h.info().format_name.eq_ignore_ascii_case("wim"));
    let wim_dest = base.join("ext_wim");
    let _ = fs::remove_dir_all(&wim_dest);
    let wim_ext = wim_h
        .extract(&ExtractOptions::new(&wim_dest), None, None, None)
        .expect("extract wim");
    assert_eq!(wim_ext.extracted_files, 2);
    assert_eq!(
        fs::read_to_string(wim_dest.join("sample_project/docs/说明文档.txt")).unwrap(),
        "zipp 压缩实机验证中文内容！"
    );

    // 3. Multi-volume `.7z.001/.002/.003` open, extract, and missing-volume detection
    let vol_base = base.join("multi_open.7z");
    let vol_opts = CompressOptions {
        output_path: vol_base,
        sources: vec![src.clone()],
        format: CompressFormat::SevenZip,
        level: 0,
        password: None,
        encrypt_headers: false,
        zip_encryption: ZipEncryption::Aes256,
        volume_bytes: Some(2048),
        filters,
    };
    let vol_rep = eng.compress(&vol_opts, None).expect("compress split 7z");
    assert!(vol_rep.output_files.len() >= 3);

    let first_vol = &vol_rep.output_files[0];
    let mut vol_h = eng.open(first_vol, None, None).expect("open .7z.001 multivol");
    assert!(vol_h.info().format_name.eq_ignore_ascii_case("7z"));
    let vol_dest = base.join("ext_multivol");
    let _ = fs::remove_dir_all(&vol_dest);
    let vol_ext = vol_h
        .extract(&ExtractOptions::new(&vol_dest), None, None, None)
        .expect("extract multivol");
    assert_eq!(vol_ext.extracted_files, 2);
    assert_eq!(
        fs::read_to_string(vol_dest.join("sample_project/docs/说明文档.txt")).unwrap(),
        "zipp 压缩实机验证中文内容！"
    );
    drop(vol_h);

    // Delete `.002` and confirm explicit missing-volume error.
    fs::remove_file(&vol_rep.output_files[1]).unwrap();
    let missing_err = eng.open(first_vol, None, None).err().expect("expected missing volume error");
    let msg = missing_err.to_string();
    assert!(
        msg.contains("002"),
        "expected missing volume 002 in error message, got: {msg}"
    );

    let _ = fs::remove_dir_all(&base);
}
