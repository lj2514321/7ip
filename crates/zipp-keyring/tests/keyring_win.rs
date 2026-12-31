#[cfg(windows)]
#[test]
fn windows_credential_store_persists_and_cleans_up() {
    use zipp_keyring::{PasswordStore, WindowsCredentialStore};

    let label = format!("selftest-{}", std::process::id());
    let pw = "zipp-cred-验证-2026!";

    let store1 = WindowsCredentialStore::new("zipp:test:");
    let _ = store1.remove(&label);
    store1.save(&label, pw).expect("save credential");

    // Re-create a brand new store instance to prove persistence via Windows Credential Manager.
    let store2 = WindowsCredentialStore::new("zipp:test:");
    let list = store2.list().expect("list credentials");
    assert!(list.iter().any(|p| p == pw), "saved password missing: {list:?}");

    store2.remove(&label).expect("remove credential");
    let list_after = store2.list().expect("list after remove");
    assert!(!list_after.iter().any(|p| p == pw), "credential was not removed");
}
