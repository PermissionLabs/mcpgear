//! The built binary with a real keychain, in a temporary home. `mcpgear` opens the login keychain by
//! its path below `$HOME`, so the keychain of the person who runs the tests is never touched.
//! `auth unlock` runs only where nothing needs an approval, so no dialog can open.
#![cfg(target_os = "macos")]

use mcpgear_auth::{compute_family_id, compute_identity_digest};
use mcpgear_core::config::ExpectedIdentity;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const NEW: &str = env!("CARGO_BIN_EXE_mcpgear");
const ORIGIN: &str = "https://mcp.example.invalid";

fn run(cmd: &mut Command) -> (i32, String) {
    let out = cmd.output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn run_ok(cmd: &mut Command) {
    let (code, text) = run(cmd);
    assert_eq!(code, 0, "{cmd:?}: {text}");
}

struct Daemon(Child);

impl Daemon {
    fn wait(&mut self) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "the daemon did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        // A short path, because a Unix socket path has a length limit.
        let dir = tempfile::Builder::new()
            .prefix("mg")
            .tempdir_in("/tmp")
            .unwrap();
        let home = Self { dir };
        std::fs::create_dir_all(home.state("")).unwrap();
        std::fs::create_dir_all(home.dir.path().join(".config/mcpgear")).unwrap();
        std::fs::create_dir_all(home.keychain().parent().unwrap()).unwrap();
        home.security(&["create-keychain", "-p", "fake"]);
        // Without arguments: never lock by itself.
        home.security(&["set-keychain-settings"]);
        assert!(home.keychain().is_file());
        // `security unlock-keychain` refuses the right password for a file with the login
        // keychain's name, so only a link has that name.
        std::os::unix::fs::symlink(
            home.keychain(),
            home.keychain().with_file_name("login.keychain-db"),
        )
        .unwrap();
        std::fs::write(
            home.state("machine.toml"),
            format!(
                r#"schema_version = 1
machine_id = "test"
trust_tier = "personal"
max_credential_classes = ["public", "dev", "personal"]
headless = false
[bindings.mock]
credential_class = "personal"
canonical_origin = "{ORIGIN}"
resource = "{ORIGIN}/mcp"
issuer = "{ORIGIN}"
[bindings.mock.expected_identity]
email_domain = "example.com"
"#
            ),
        )
        .unwrap();
        std::fs::write(
            home.dir.path().join(".config/mcpgear/mcpgear.yaml"),
            format!(
                r#"apiVersion: mcpgear/v1alpha1
servers:
  mock:
    description: "mock"
    transport:
      type: http
      url: "{ORIGIN}/mcp"
    auth:
      type: oauth2
      client_id: "client"
    credential_class: personal
    expose: folder
    tools:
      allow: ["echo"]
"#
            ),
        )
        .unwrap();
        home
    }

    fn state(&self, name: &str) -> PathBuf {
        self.dir.path().join(".local/state/mcpgear").join(name)
    }

    fn keychain(&self) -> PathBuf {
        self.dir.path().join("Library/Keychains/test.keychain-db")
    }

    fn security(&self, args: &[&str]) {
        run_ok(
            Command::new("/usr/bin/security")
                .args(args)
                .arg(self.keychain()),
        );
    }

    fn mcpgear(&self, exe: &Path, args: &[&str]) -> Command {
        assert!(self.keychain().is_file());
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .env_clear()
            .env("HOME", self.dir.path())
            .env("PATH", "/usr/bin:/bin")
            .env("MCPGEAR_NO_AUTOSTART", "1")
            .current_dir(self.dir.path());
        cmd
    }

    /// The same program with another signature, like the build before an update.
    fn other_build(&self) -> PathBuf {
        let other = self.dir.path().join("other-build");
        std::fs::copy(NEW, &other).unwrap();
        run_ok(
            Command::new("/usr/bin/codesign")
                .args(["-f", "-s", "-", "-i", "other-build"])
                .arg(&other),
        );
        other
    }

    fn start_daemon(&self, exe: &Path) -> Daemon {
        let child = self
            .mcpgear(exe, &["daemon", "start"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let daemon = Daemon(child);
        let end = Instant::now() + Duration::from_secs(20);
        while !run(&mut self.mcpgear(exe, &["doctor"]))
            .1
            .contains("daemon:       running")
        {
            assert!(Instant::now() < end, "the daemon did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    /// Writes the file as a version without keychain support would.
    fn write_plaintext_tokens(&self) {
        self.write_plaintext_tokens_with(&format!("{ORIGIN}/token"), None);
    }

    fn write_plaintext_tokens_with(&self, token_endpoint: &str, expires_at: Option<&str>) {
        let identity = ExpectedIdentity {
            email_domain: Some("example.com".into()),
            ..Default::default()
        };
        let resource = format!("{ORIGIN}/mcp");
        let family = compute_family_id(ORIGIN, &resource, "client", Some(&identity));
        let file = serde_json::json!({
            "schema_version": 1,
            "families": { family.clone(): {
                "family_id": family,
                "generation": 1,
                "issuer": ORIGIN,
                "resource": resource,
                "canonical_origin": ORIGIN,
                "identity_digest": compute_identity_digest(&identity).unwrap(),
                "client_id": "client",
                "token_endpoint": token_endpoint,
                "expires_at": expires_at,
                "access_token": "fake-access-token-0001",
                "refresh_token": "fake-refresh-token-0001",
                "updated_at": "2026-01-01T00:00:00Z",
            }},
        });
        std::fs::write(self.state("oauth-tokens.json"), file.to_string()).unwrap();
    }

    fn assert_moved(&self) {
        let text = std::fs::read_to_string(self.state("oauth-tokens.json")).unwrap();
        assert!(
            text.contains("keychain") && !text.contains("fake-"),
            "{text}"
        );
    }

    fn new_build(&self, args: &[&str]) -> (i32, String) {
        run(&mut self.mcpgear(Path::new(NEW), args))
    }

    fn call(&self) -> (i32, String) {
        self.new_build(&["call", "mock", "echo", "--json", "{}"])
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/security")
            .arg("delete-keychain")
            .arg(self.keychain())
            .output();
    }
}

#[test]
fn first_install_moves_the_tokens_although_a_daemon_is_running() {
    let home = Home::new();
    let other = home.other_build();
    let mut daemon = home.start_daemon(&other);
    home.write_plaintext_tokens();

    let (code, text) = home.new_build(&["auth", "status"]);
    assert_ne!(code, 0);
    assert!(text.contains("mcpgear auth unlock"), "{text}");

    let (code, text) = home.new_build(&["auth", "unlock"]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Stopped mcpgeard") && text.contains("keychain (ready)"),
        "{text}"
    );
    daemon.wait();
    home.assert_moved();
    let (code, text) = home.new_build(&["auth", "status"]);
    assert!(code == 0 && text.contains("mock"), "{text}");

    // A daemon of another build cannot read the item. The same command helps, whatever the order.
    let mut daemon = home.start_daemon(&other);
    let (code, text) = home.call();
    assert!(
        code == 4 && text.contains("mcpgear auth unlock"),
        "{code} {text}"
    );
    let (code, text) = home.new_build(&["auth", "unlock"]);
    assert!(code == 0 && text.contains("Stopped mcpgeard"), "{text}");
    daemon.wait();
}

#[test]
fn an_update_asks_for_the_unlock_command() {
    let home = Home::new();
    home.write_plaintext_tokens();
    // The previous build moves the tokens when its daemon starts, so the item belongs to it.
    let mut daemon = home.start_daemon(&home.other_build());
    home.assert_moved();
    run_ok(&mut home.mcpgear(Path::new(NEW), &["daemon", "stop"]));
    daemon.wait();

    let (_, text) = home.new_build(&["doctor"]);
    assert!(text.contains("keychain (needs_approval)"), "{text}");
    let _daemon = home.start_daemon(Path::new(NEW));
    let (code, text) = home.call();
    assert!(code == 4, "{code} {text}");
    // The error and the hint, and the state that later calls and `brief` report.
    assert!(text.matches("mcpgear auth unlock").count() >= 2, "{text}");
    let (_, text) = home.new_build(&["brief", "--json"]);
    assert!(!text.contains("fake-"), "{text}");
}

#[test]
fn a_locked_keychain_fails_the_call_and_works_again_when_unlocked() {
    let home = Home::new();
    home.write_plaintext_tokens();
    let _daemon = home.start_daemon(Path::new(NEW));
    home.assert_moved();
    // The host does not exist, so a call that has its token fails only later, at the transport.
    let (code, text) = home.call();
    assert_eq!(code, 6, "{text}");

    home.security(&["lock-keychain"]);
    let (code, text) = home.call();
    assert!(
        code == 4 && text.contains("keychain is locked"),
        "{code} {text}"
    );
    let (_, text) = home.new_build(&["doctor"]);
    assert!(text.contains("keychain (locked)"), "{text}");
    home.assert_moved();

    home.security(&["unlock-keychain", "-p", "fake"]);
    assert_eq!(home.call().0, 6);
}

#[test]
fn stopping_the_daemon_during_a_refresh_keeps_the_new_token() {
    let home = Home::new();
    let issuer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    issuer.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/token", issuer.local_addr().unwrap());
    home.write_plaintext_tokens_with(&endpoint, Some("2026-01-01T00:00:00Z"));
    let mut daemon = home.start_daemon(Path::new(NEW));

    std::thread::scope(|scope| {
        scope.spawn(|| home.call());
        let end = Instant::now() + Duration::from_secs(20);
        let mut request = loop {
            match issuer.accept() {
                Ok((socket, _)) => break socket,
                Err(_) => assert!(Instant::now() < end, "no token request"),
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let stop = scope.spawn(|| home.new_build(&["daemon", "stop"]));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!stop.is_finished(), "stop must wait for the daemon");

        request.set_nonblocking(false).unwrap();
        let _ = request.read(&mut [0; 4096]).unwrap();
        let reply = r#"{"access_token":"fake-access-token-0002","refresh_token":"fake-refresh-token-0002","token_type":"Bearer","expires_in":3600}"#;
        write!(
            request,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        )
        .unwrap();
        assert_eq!(stop.join().unwrap().0, 0);
    });
    daemon.wait();

    // The next daemon has a valid token and does not send the spent one again.
    let _daemon = home.start_daemon(Path::new(NEW));
    let (code, text) = home.call();
    assert_eq!(code, 6, "{text}");
    assert!(issuer.accept().is_err(), "the spent refresh token was sent");
}
