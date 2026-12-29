//! Real macOS keychain behavior, only ever in a temporary keychain file. The login keychain, the
//! search list and the default keychain are not touched, and no call may open a dialog.
#![cfg(target_os = "macos")]

use mcpgear_auth::macos_keychain::MacKeychain;
use mcpgear_auth::{TokenVault, VaultError};
use std::path::{Path, PathBuf};
use std::process::Command;

const CHILD_KEYCHAIN: &str = "MCPGEAR_TEST_CHILD_KEYCHAIN";
const PASSWORD: &str = "fake-test-password";
const ACCOUNT: &str = "test.00000000000000000001.a";

fn run(program: &str, args: &[&str]) {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct TempKeychain {
    dir: tempfile::TempDir,
    path: PathBuf,
}

impl TempKeychain {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcpgear-test.keychain-db");
        let keychain = Self { dir, path };
        keychain.security(&["create-keychain", "-p", PASSWORD]);
        keychain
    }

    fn security(&self, args: &[&str]) {
        let path = self.path.to_str().unwrap();
        run("/usr/bin/security", &[args, &[path]].concat());
    }

    /// Reads the item from another process that runs `exe`.
    fn read_from(&self, exe: &Path) -> String {
        let out = Command::new(exe)
            .args(["--exact", "child_reads_item", "--nocapture"])
            .env(CHILD_KEYCHAIN, &self.path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text.lines().find_map(|l| l.split_once("child: "));
        line.unwrap_or_else(|| panic!("no result: {text}"))
            .1
            .to_string()
    }
}

impl Drop for TempKeychain {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/security")
            .arg("delete-keychain")
            .arg(&self.path)
            .output();
    }
}

#[test]
fn child_reads_item() {
    let Some(path) = std::env::var_os(CHILD_KEYCHAIN) else {
        return;
    };
    let vault = MacKeychain::at_path(Path::new(&path)).unwrap();
    match vault.read(ACCOUNT) {
        Ok(data) => println!("\nchild: read {}", String::from_utf8_lossy(&data)),
        Err(e) => println!("\nchild: {e:?}"),
    }
}

#[test]
fn only_the_creating_build_reads_an_item_silently() {
    let keychain = TempKeychain::new();
    let vault = MacKeychain::at_path(&keychain.path).unwrap();
    vault.check_writable().unwrap();
    assert!(vault.list().unwrap().is_empty());
    vault.create(ACCOUNT, b"fake-token").unwrap();
    assert_eq!(vault.list().unwrap(), [ACCOUNT]);
    assert_eq!(*vault.read(ACCOUNT).unwrap(), b"fake-token");

    // The same build in another process, also from another path.
    let me = std::env::current_exe().unwrap();
    let copy = keychain.dir.path().join("copy");
    std::fs::copy(&me, &copy).unwrap();
    assert_eq!(keychain.read_from(&copy), "read fake-token");

    // Any other code signature: another program, or mcpgear after an update.
    let other = keychain.dir.path().join("other");
    std::fs::copy(&me, &other).unwrap();
    let signature = ["-f", "-s", "-", "-i", "other"];
    run(
        "/usr/bin/codesign",
        &[&signature[..], &[other.to_str().unwrap()]].concat(),
    );
    assert_eq!(keychain.read_from(&other), "NeedsApproval");

    vault.delete(ACCOUNT).unwrap();
    assert_eq!(vault.read(ACCOUNT).unwrap_err(), VaultError::NotFound);
}

#[test]
fn a_locked_keychain_is_reported_as_locked() {
    let keychain = TempKeychain::new();
    let vault = MacKeychain::at_path(&keychain.path).unwrap();
    vault.create(ACCOUNT, b"fake-token").unwrap();
    keychain.security(&["lock-keychain"]);

    assert_eq!(vault.check_writable().unwrap_err(), VaultError::Locked);
    assert_eq!(vault.read(ACCOUNT).unwrap_err(), VaultError::Locked);
    assert_eq!(vault.create("b", b"x").unwrap_err(), VaultError::Locked);
    // Names stay visible, so a stored login is not mistaken for a missing one.
    assert_eq!(vault.list().unwrap(), [ACCOUNT]);

    keychain.security(&["unlock-keychain", "-p", PASSWORD]);
    assert_eq!(*vault.read(ACCOUNT).unwrap(), b"fake-token");
}

#[test]
fn a_missing_keychain_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let vault = MacKeychain::at_path(&dir.path().join("none.keychain-db")).unwrap();
    // `create` is not called: if this check were missing, macOS would write to the login keychain.
    // It opens the keychain through the same function as `list`.
    assert!(matches!(
        vault.check_writable(),
        Err(VaultError::Unavailable(_))
    ));
    assert!(matches!(vault.list(), Err(VaultError::Unavailable(_))));
}
