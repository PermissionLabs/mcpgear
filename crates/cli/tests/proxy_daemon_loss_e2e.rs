//! `mcpgear proxy` must outlive the daemon it talks to: agent hosts keep one proxy process for a
//! whole session, while the daemon can be restarted, upgraded or killed at any time.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const MOCK_SERVER: &str = r#"import sys, json, time
LOG = sys.argv[1]
TOOLS = [{"name": n, "description": n, "inputSchema": {"type": "object"}} for n in ("hello", "slow")]
for line in sys.stdin:
    req = json.loads(line)
    rid, m = req.get("id"), req.get("method")
    if rid is None:
        continue
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "demo", "version": "1"}}
    elif m == "tools/list":
        res = {"tools": TOOLS}
    elif m == "tools/call":
        if req["params"]["name"] == "slow":
            with open(LOG, "a") as f:
                f.write("ran\n")
            time.sleep(5)
        size = req["params"].get("arguments", {}).get("reply_bytes", 2)
        res = {"content": [{"type": "text", "text": "x" * size}], "isError": False}
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}) + "\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
    sys.stdout.flush()
"#;

struct Sandbox {
    tmp: tempfile::TempDir,
}

impl Sandbox {
    /// Returns `None` on hosts whose root-owned machine.toml cannot be overridden.
    fn new() -> Option<Self> {
        if Path::new("/etc/mcpgear/machine.toml").exists() {
            return None;
        }
        let tmp = tempfile::Builder::new()
            .prefix("mg-loss-")
            .tempdir_in("/tmp")
            .unwrap();
        let sb = Self { tmp };
        std::fs::create_dir_all(sb.home().join("run")).unwrap();
        let init = sb
            .cmd()
            .args(["init", "--machine", "loss-test", "--trust-tier", "personal"])
            .output()
            .unwrap();
        assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

        let mock = sb.home().join("mock.py");
        std::fs::write(&mock, MOCK_SERVER).unwrap();
        let py = if Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        };
        let args = format!("[\"{}\", \"{}\"]", mock.display(), sb.call_log().display());
        let machine = sb.home().join(".local/state/mcpgear/machine.toml");
        let mut toml = std::fs::read_to_string(&machine).unwrap();
        toml.push_str(&format!(
            "\n[bindings.demo]\ncredential_class = \"public\"\ncommand = \"{py}\"\nargv = {args}\n"
        ));
        std::fs::write(&machine, toml).unwrap();
        std::fs::write(
            sb.home().join(".config/mcpgear/mcpgear.yaml"),
            format!(
                r#"apiVersion: mcpgear/v1alpha1
servers:
  demo:
    description: "demo"
    transport:
      type: stdio
      command: "{py}"
      args: {args}
      lifecycle: stateful
    credential_class: public
    expose: native
"#
            ),
        )
        .unwrap();
        Some(sb)
    }

    fn home(&self) -> &Path {
        self.tmp.path()
    }

    fn call_log(&self) -> PathBuf {
        self.home().join("calls.log")
    }

    fn calls(&self) -> usize {
        std::fs::read_to_string(self.call_log())
            .unwrap_or_default()
            .lines()
            .count()
    }

    fn cmd(&self) -> Command {
        let home = self.home();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcpgear"));
        cmd.env("HOME", home)
            .env("CODEX_HOME", home.join(".codex"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("MCPGEAR_CONFIG_DIR", home.join(".config/mcpgear"))
            .env("MCPGEAR_STATE_DIR", home.join(".local/state/mcpgear"))
            .env("MCPGEAR_HOME", home.join(".mcpgear"))
            .env("MCPGEAR_RUN_DIR", home.join("run"))
            .env_remove("MCPGEAR_MACHINE_TOML")
            .env_remove("MCPGEAR_NO_AUTOSTART");
        cmd
    }

    fn daemon_pid(&self) -> u32 {
        let out = self.cmd().args(["status", "--json"]).output().unwrap();
        let status: Value = serde_json::from_slice(&out.stdout).unwrap();
        status["pid"].as_u64().expect("daemon pid") as u32
    }

    fn kill_daemon(&self) -> u32 {
        let pid = self.daemon_pid();
        assert!(
            Command::new("/bin/kill")
                .args(["-9", &pid.to_string()])
                .status()
                .unwrap()
                .success()
        );
        wait_until("the daemon is gone", || {
            std::os::unix::net::UnixStream::connect(self.home().join("run/data.sock")).is_err()
        });
        pid
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.cmd().args(["daemon", "stop"]).output();
    }
}

struct Proxy {
    child: Child,
    stdin: Option<ChildStdin>,
    replies: Receiver<Value>,
}

impl Proxy {
    fn start(mut cmd: Command) -> Self {
        let mut child = cmd
            .args(["proxy", "demo"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, replies) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut proxy = Self {
            child,
            stdin,
            replies,
        };
        proxy.send(1, "initialize", json!({}));
        assert!(proxy.reply(1)["result"].is_object());
        proxy
    }

    fn send(&mut self, id: u64, method: &str, params: Value) {
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin.as_mut().unwrap(), "{req}").unwrap();
    }

    fn reply(&self, id: u64) -> Value {
        let msg = self
            .replies
            .recv_timeout(Duration::from_secs(15))
            .unwrap_or_else(|e| panic!("no reply to request {id}: {e}"));
        assert_eq!(msg["id"], json!(id), "unexpected reply: {msg}");
        msg
    }

    fn assert_lists_tools(&mut self, id: u64) {
        self.send(id, "tools/list", json!({}));
        let reply = self.reply(id);
        let names: Vec<&str> = reply["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("no tools in {reply}"))
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, ["hello", "slow"]);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_until(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Agent hosts end a session by killing its process tree. A daemon that is still a child of the
/// proxy that auto-started it would die with that session and take every other session's
/// connection down.
#[test]
fn autostarted_daemon_is_not_a_child_of_the_proxy() {
    let Some(sb) = Sandbox::new() else { return };
    let proxy = Proxy::start(sb.cmd());
    let out = Command::new("ps")
        .args(["-o", "ppid=", "-p", &sb.daemon_pid().to_string()])
        .output()
        .unwrap();
    let ppid: u32 = String::from_utf8(out.stdout).unwrap().trim().parse().unwrap();
    assert_ne!(ppid, proxy.child.id());
}

#[test]
fn proxy_reconnects_on_the_next_request_after_the_daemon_dies() {
    let Some(sb) = Sandbox::new() else { return };
    let mut proxy = Proxy::start(sb.cmd());
    proxy.assert_lists_tools(2);

    let old_pid = sb.kill_daemon();
    proxy.assert_lists_tools(3);
    assert_ne!(sb.daemon_pid(), old_pid);

    // The reconnected session must survive losing the daemon again.
    sb.kill_daemon();
    proxy.assert_lists_tools(4);
}

/// The call may already have had side effects, so it must fail visibly and never be replayed.
#[test]
fn in_flight_call_fails_once_and_is_not_replayed() {
    let Some(sb) = Sandbox::new() else { return };
    let mut proxy = Proxy::start(sb.cmd());
    proxy.send(2, "tools/call", json!({"name": "slow", "arguments": {}}));
    wait_until("the slow call runs", || sb.calls() == 1);

    sb.kill_daemon();
    let reply = proxy.reply(2);
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("may or may not have run"), "got: {reply}");

    proxy.assert_lists_tools(3);
    assert_eq!(sb.calls(), 1, "the interrupted call was replayed");
}

#[test]
fn unreachable_daemon_is_reported_per_request_and_proxy_exits_on_stdin_eof() {
    let Some(sb) = Sandbox::new() else { return };
    let autostart = Proxy::start(sb.cmd());
    let mut cmd = sb.cmd();
    cmd.env("MCPGEAR_NO_AUTOSTART", "1");
    let mut proxy = Proxy::start(cmd);
    sb.kill_daemon();
    proxy.send(2, "tools/list", json!({}));
    let reply = proxy.reply(2);
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("was not sent"), "got: {reply}");
    drop(autostart);

    proxy.stdin = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while proxy.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "proxy did not exit on stdin EOF");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn assert_exits_after_stdout_closes(requests: Vec<Value>, close_after: Duration) {
    let Some(sb) = Sandbox::new() else { return };
    let mut child = sb
        .cmd()
        .args(["proxy", "demo"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take();
    let mut stdin = child.stdin.take().unwrap();
    // Written from a thread because the pipe may fill up. Returning `stdin` keeps it open.
    let writer = std::thread::spawn(move || {
        for req in requests {
            if writeln!(stdin, "{req}").is_err() {
                break;
            }
        }
        stdin
    });
    std::thread::sleep(close_after);
    drop(stdout);

    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("proxy kept running after its stdout was closed");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(writer.join().unwrap());
}

fn call_hello(id: u64, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "hello", "arguments": arguments}})
}

#[test]
fn proxy_exits_when_the_host_stops_reading_replies() {
    assert_exits_after_stdout_closes(vec![call_hello(1, json!({}))], Duration::ZERO);
}

/// Replies and a request are all stuck in full buffers when the host goes away.
#[test]
fn proxy_exits_when_the_host_goes_away_during_large_transfers() {
    const LARGE: usize = 2 * 1024 * 1024;
    assert_exits_after_stdout_closes(
        vec![
            call_hello(1, json!({"reply_bytes": LARGE})),
            call_hello(2, json!({"reply_bytes": LARGE})),
            call_hello(3, json!({"pad": "x".repeat(LARGE)})),
        ],
        Duration::from_secs(2),
    );
}
