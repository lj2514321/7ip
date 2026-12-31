#[cfg(windows)]
#[test]
fn recycle_bin_removes_temp_file_safely() {
    use std::fs;
    use zipp_os::default_shell_integration;

    let tmp = std::env::temp_dir().join(format!("zipp-recycle-test-{}.txt", std::process::id()));
    fs::write(&tmp, "recycle me").expect("create temp file");
    assert!(tmp.exists());

    let shell = default_shell_integration();
    shell.move_to_recycle_bin(&tmp).expect("move to recycle bin");
    assert!(!tmp.exists(), "file should be gone after moving to recycle bin");
}
