use std::path::Path;
use std::process::Command;

fn main() {
    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());

    // Emit rerun trigger only if .git/HEAD exists (omitted inside published .crate tarballs).
    let git_head = Path::new("../../.git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed=../../.git/HEAD");
        if let Ok(head_contents) = std::fs::read_to_string(git_head)
            && let Some(ref_path) = head_contents.trim().strip_prefix("ref: ")
        {
            let full_ref = Path::new("../..").join(".git").join(ref_path);
            if full_ref.exists() {
                println!("cargo:rerun-if-changed={}", full_ref.display());
            }
        }
    }

    let git_sha = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()));

    let full_version = match git_sha {
        Some(sha) => format!("{pkg_version} ({sha})"),
        None => pkg_version,
    };
    println!("cargo:rustc-env=MCPGEAR_BUILD_VERSION={full_version}");
}
