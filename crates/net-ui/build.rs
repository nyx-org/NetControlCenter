//! Copies `assets/JetBrainsMono-Regular.ttf` into OUT_DIR (or an empty file when it
//! is missing) so the crate always compiles; `theme.rs` falls back to Consolas at runtime.
use std::{env, fs, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let font = manifest.join("../../assets/JetBrainsMono-Regular.ttf");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap_or_default()).join("jbmono.ttf");
    let bytes = fs::read(&font).unwrap_or_default();
    if bytes.is_empty() {
        println!("cargo:warning=assets/JetBrainsMono-Regular.ttf missing; UI will fall back to Consolas");
    }
    if let Err(e) = fs::write(&out, bytes) {
        println!("cargo:warning=failed to stage font: {e}");
    }
    println!("cargo:rerun-if-changed={}", font.display());
    println!("cargo:rerun-if-changed=build.rs");
}
