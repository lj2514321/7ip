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
    let out_obj = Path::new(&out_dir).join("zipp_icon.o");
    if let Some(windres) = find_windres() {
        if rc_path.is_file() && ico_path.is_file() {
            let status = Command::new(&windres)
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
                    return;
                }
            }
            println!("cargo:warning=windres failed at {}; PE icon not embedded", windres.display());
        }
    } else {
        println!("cargo:warning=windres.exe not found; PE icon not embedded");
    }
}

#[cfg(windows)]
fn find_windres() -> Option<std::path::PathBuf> {
    for candidate in [
        r"C:\mingw64\bin\windres.exe",
        r"C:\msys64\mingw64\bin\windres.exe",
        r"C:\Strawberry\c\bin\windres.exe",
    ] {
        let p = std::path::PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    let out = Command::new("where.exe").arg("windres.exe").output().ok()?;
    if out.status.success() {
        let first = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)?;
        if first.is_file() {
            return Some(first);
        }
    }
    None
}
