//! Build script capturing pinned `smarthome-core` git revision, host git revision, and target triple.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn extract_core_rev(lock_text: &str) -> String {
    for line in lock_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("source = ") && trimmed.contains("smarthome-core.git") {
            if let Some((_, frag)) = trimmed.split_once('#') {
                let rev = frag.trim_end_matches('"').trim();
                if rev.len() >= 7 && rev.chars().all(|c| c.is_ascii_hexdigit()) {
                    return rev.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn host_git_rev() -> String {
    let out = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "unknown".to_string()
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let lock_path = manifest_dir.join("../../Cargo.lock");
    let git_head_path = manifest_dir.join("../../../.git/HEAD");
    println!("cargo:rerun-if-changed={}", lock_path.display());
    println!("cargo:rerun-if-changed={}", git_head_path.display());

    let core_rev = fs::read_to_string(&lock_path)
        .map(|s| extract_core_rev(&s))
        .unwrap_or_else(|_| "unknown".to_string());
    let host_rev = host_git_rev();
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());

    println!("cargo:rustc-env=SMARTHOME_CORE_REV={core_rev}");
    println!("cargo:rustc-env=HOST_GIT_REV={host_rev}");
    println!("cargo:rustc-env=BUILD_TARGET={target}");
}
