//! The keychain gives the OAuth tokens to this binary, so another process must not be able to load
//! its own library into it.
#![cfg(target_os = "macos")]

use std::path::Path;
use std::process::Command;

fn output(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn injected_libraries_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(
        path("inject.c"),
        "#include <stdio.h>\n__attribute__((constructor)) static void f(void) { puts(\"INJECTED\"); fflush(stdout); }\n",
    )
    .unwrap();
    std::fs::write(path("plain.c"), "int main(void) { return 0; }\n").unwrap();
    let cc = |args: &[&str]| output(Command::new("cc").current_dir(dir.path()).args(args));
    cc(&["-dynamiclib", "inject.c", "-o", "inject.dylib"]);
    cc(&["plain.c", "-o", "plain"]);

    let run = |exe: &Path| {
        output(
            Command::new(exe)
                .arg("--version")
                .env("DYLD_INSERT_LIBRARIES", path("inject.dylib")),
        )
    };
    // Proves that the injection works against a binary without the protection.
    assert!(run(&path("plain")).contains("INJECTED"));
    let version = run(Path::new(env!("CARGO_BIN_EXE_mcpgear")));
    assert!(version.contains("mcpgear"), "{version}");
    assert!(!version.contains("INJECTED"), "{version}");
}

#[test]
fn binary_is_signed() {
    output(Command::new("/usr/bin/codesign").args(["--verify", env!("CARGO_BIN_EXE_mcpgear")]));
}
