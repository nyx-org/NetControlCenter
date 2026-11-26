//! Stages `assets/wintun.dll` into the Cargo target profile directory (`target/debug` or `target/release`)
//! so `net-daemon.exe` can load it exclusively from its application directory with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`.
use std::{env, fs, path::PathBuf};

fn target_profile_dir(out_dir: &std::path::Path) -> Option<PathBuf> {
    out_dir
        .ancestors()
        .find(|p| p.file_name().is_some_and(|name| name == "build"))
        .and_then(|build_dir| build_dir.parent())
        .map(std::path::Path::to_path_buf)
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let src_dll = manifest_dir.join("../../assets/wintun.dll");

    println!("cargo:rerun-if-changed={}", src_dll.display());
    println!("cargo:rerun-if-changed=build.rs");

    if !src_dll.exists() {
        println!(
            "cargo:warning=wintun.dll not found at {}; skipping staging",
            src_dll.display()
        );
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let Some(profile_dir) = target_profile_dir(&out_dir) else {
        println!(
            "cargo:warning=could not resolve target profile dir from OUT_DIR={}",
            out_dir.display()
        );
        return;
    };

    let dst_dll = profile_dir.join("wintun.dll");
    if let Err(err) = fs::copy(&src_dll, &dst_dll) {
        println!(
            "cargo:warning=failed to copy {} to {}: {err}",
            src_dll.display(),
            dst_dll.display()
        );
    }
}
