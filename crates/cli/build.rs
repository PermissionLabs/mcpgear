use std::path::Path;
use std::process::Command;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // The keychain hands the OAuth tokens to this binary, so it must not load foreign code.
        // A __RESTRICT segment makes dyld ignore DYLD_INSERT_LIBRARIES. The ad hoc signature is
        // the linker default only on arm64, and an unsigned binary has no keychain identity.
        println!("cargo:rustc-link-arg-bins=-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null");
        println!("cargo:rustc-link-arg-bins=-Wl,-adhoc_codesign");
    }

    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());

    // Only query git when the workspace itself owns `.git` (directory or worktree file).
    // Never walk parent directories in a tarball/crates.io unpack where `$HOME` might be a git repo!
    let git_entry = Path::new("../../.git");
    if git_entry.exists() {
        for sub in ["HEAD", "packed-refs"] {
            if let Ok(out) = Command::new("git")
                .args(["rev-parse", "--git-path", sub])
                .output()
                && out.status.success()
                && let Ok(rel) = String::from_utf8(out.stdout)
            {
                let p = rel.trim();
                if !p.is_empty() {
                    println!("cargo:rerun-if-changed={p}");
                }
            }
        }
        if let Ok(out) = Command::new("git")
            .args(["symbolic-ref", "-q", "HEAD"])
            .output()
            && out.status.success()
            && let Ok(ref_name) = String::from_utf8(out.stdout)
            && let Ok(ref_out) = Command::new("git")
                .args(["rev-parse", "--git-path", ref_name.trim()])
                .output()
            && ref_out.status.success()
            && let Ok(ref_path) = String::from_utf8(ref_out.stdout)
        {
            let p = ref_path.trim();
            if !p.is_empty() {
                println!("cargo:rerun-if-changed={p}");
            }
        }
    }

    let git_sha = if git_entry.exists() {
        Command::new("git")
            .args(["rev-parse", "--short", "HEAD"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()))
    } else {
        read_cargo_vcs_info_short_sha()
    };

    let full_version = match git_sha {
        Some(sha) => format!("{pkg_version} ({sha})"),
        None => pkg_version,
    };
    println!("cargo:rustc-env=MCPGEAR_BUILD_VERSION={full_version}");
}

fn read_cargo_vcs_info_short_sha() -> Option<String> {
    let raw = std::fs::read_to_string(".cargo_vcs_info.json")
        .or_else(|_| std::fs::read_to_string("../../.cargo_vcs_info.json"))
        .ok()?;
    let idx = raw.find("\"sha1\"")?;
    let after = &raw[idx + "\"sha1\"".len()..];
    let q1 = after.find('"')? + 1;
    let rest = &after[q1..];
    let q2 = rest.find('"')?;
    let sha = &rest[..q2];
    if sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(sha[..7].to_string())
    } else {
        None
    }
}
