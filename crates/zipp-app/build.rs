use std::path::Path;
use std::process::Command;

fn main() {
    slint_build::compile("../../ui/main.slint").expect("failed to compile Slint UI");

    #[cfg(windows)]
    embed_windows_icon();
}

#[cfg(windows)]
fn embed_windows_icon() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let out_dir = std::env::var("OUT_DIR").unwrap();
    let rc_path = Path::new(&manifest_dir).join("app.rc");
    let ico_path = Path::new(&manifest_dir).join("../../assets/zipp.ico");
    println!("cargo:rerun-if-changed={}", rc_path.display());
    println!("cargo:rerun-if-changed={}", ico_path.display());

    // GNU windres outputs a COFF object file that MSVC link.exe consumes directly.
    let windres = Path::new(r"C:\mingw64\bin\windres.exe");
    let out_obj = Path::new(&out_dir).join("zipp_icon.o");
    if windres.is_file() && rc_path.is_file() && ico_path.is_file() {
        let status = Command::new(windres)
            .args([
                "-i",
                &rc_path.to_string_lossy(),
                "-o",
                &out_obj.to_string_lossy(),
                "-O",
                "coff",
                "-I",
                &manifest_dir,
            ])
            .status();
        if let Ok(st) = status {
            if st.success() && out_obj.is_file() {
                println!("cargo:rustc-link-arg-bins={}", out_obj.display());
            }
        }
    }
}
