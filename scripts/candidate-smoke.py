"""Offline check of one trusted local binary. Run with python3 -I."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

if sys.version_info < (3, 11):
    sys.exit("Candidate smoke requires Python 3.11+ (tomllib).")
import tomllib

SCRIPTS = Path(__file__).resolve().parent
FIXTURES = SCRIPTS.parent / "tests/fixtures"
HINT = ("Pass an explicit path to a trusted 0.4.0 build (v0.3.3 lacks --repo). "
        "Rebuild with cargo build --locked -p mcpgear. Check the editor's PATH and "
        "working directory. Before switching, run the old binary's 'daemon stop' "
        "and check any installed service unit.")


USER_JSON = {"custom": 42, "mcpServers": {"mine": {"command": "user"}}}
USER_TOML = "# keep this comment\nmodel = 'custom'\n[mcp_servers.mine]\ncommand = 'user'\n"
TIMEOUT = 30


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def targets(root, project):
    return {
        "claude": root / (".mcp.json" if project else ".claude.json"),
        "codex": root / ".codex/config.toml",
        "antigravity": root / (".agents/mcp_config.json" if project else ".gemini/config/mcp_config.json"),
    }


def verify_files(roots, active, binary):
    for server, root in roots.items():
        project = server != "github"
        command = "mcpgear" if project else str(binary)
        for agent, path in targets(root, project).items():
            check(not path.is_symlink(), f"unexpected link at {path}")
            text = path.read_text()
            if agent == "codex":
                expected = tomllib.loads(USER_TOML)
                entries = expected["mcp_servers"]
                check(text.startswith(USER_TOML), f"lost user settings or comment in {path}")
                try:
                    actual = tomllib.loads(text)
                except tomllib.TOMLDecodeError as error:
                    raise RuntimeError(f"invalid TOML in {path}: {error}") from error
                fields = {"enabled": True}
            else:
                entries = USER_JSON["mcpServers"].copy()
                expected = dict(USER_JSON, mcpServers=entries)
                try:
                    actual = json.loads(text)
                except json.JSONDecodeError as error:
                    raise RuntimeError(f"invalid JSON in {path}: {error}") from error
                fields = {"type": "stdio"} if agent == "claude" else {"disabled": False}
            if server in active:
                entries[server] = dict(command=command, args=["proxy", server], **fields)
            # Keep booleans distinct from 0/1 in Python's mapping equality.
            try:
                canonical = json.dumps(actual, sort_keys=True)
            except TypeError as error:
                raise RuntimeError(f"unexpected value type in {path}: {error}") from error
            check(canonical == json.dumps(expected, sort_keys=True),
                  f"unexpected entries or lost user settings in {path}")


def snapshot(home):
    result = {}
    for path in home.rglob("*"):
        info = path.lstat()
        value = None
        if stat.S_ISLNK(info.st_mode):
            value = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            value = path.read_bytes()
        result[path] = (info.st_mode, info.st_ino, info.st_mtime_ns, value)
    return result


def verify_report(output, operation, name, root, *, repeat=False):
    project = name != "github"
    expected = targets(root, project)
    if not project and operation == "rollback":
        # Global rollback only supports human-readable output.
        lines = [f"Rollback [{agent.capitalize()}] {path} (wrote=false, changes=1, conflicts=0)"
                 for agent, path in expected.items()]
        check(sorted(output.splitlines()) == sorted(lines), f"bad global rollback preview: {output}")
        return
    report = json.loads(output)
    message = f"unexpected {operation} report at {root}"
    dry_run = not repeat
    check(report["dry_run"] is dry_run and report["has_conflicts"] is False, message)
    if project:
        check(report["repo"] == str(root) and report["operation"] == operation and
              report["status"] == ("applied" if repeat else "dry_run") and
              report["error"] is None and report["unprocessed_providers"] == [] and
              report["unsupported_providers"] == [], message)
    changes = [] if repeat else [{"kind": "insert" if operation == "sync" else "delete", "id": name}]
    for target in report["targets"]:
        path = expected.pop(target["agent"], None)
        check(path and target["target_path"] == str(path) and target["dry_run"] is dry_run
              and target["wrote"] is False and target["conflicts"] == []
              and target["changes"] == changes, f"{message}: {target}")
    check(not expected, f"{message}: missing {list(expected)}")


@contextmanager
def defer_interrupts():
    # Do not lose the Popen handle to a signal between fork and assignment.
    pending = []

    def defer(signum, frame):
        pending.append(signum)

    previous = {sig: signal.signal(sig, defer) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if pending:
        raise KeyboardInterrupt


def stop_daemon(process, run):
    try:
        run("daemon", "stop", timeout=5)
        check(process.wait(timeout=5) == 0, f"daemon exited with {process.returncode}")
    finally:
        if process.poll() is None:
            # Only signal our live daemon's group. Stdio fixtures have their
            # own groups and exit on EOF when their input pipe closes.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
    check(json.loads(run("doctor", "--json", timeout=5))["daemon_running"] is False,
          "daemon still running")


@contextmanager
def daemon(binary, home, env, run):
    process = None
    try:
        with defer_interrupts():
            process = subprocess.Popen([binary, "daemon", "start"], cwd=home, env=env,
                                       stdin=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + TIMEOUT
        while True:
            check(process.poll() is None, f"daemon exited during startup: {process.returncode}")
            remaining = deadline - time.monotonic()
            check(remaining > 0, "daemon startup timed out")
            if json.loads(run("doctor", "--json", timeout=remaining))["daemon_running"] is True:
                break
            time.sleep(0.05)
        yield
    finally:
        if process is not None:
            failure = sys.exception()
            try:
                with defer_interrupts():
                    stop_daemon(process, run)
            except BaseException as cleanup:
                if failure is not None:
                    raise RuntimeError(f"{type(failure).__name__}: {failure}\n"
                                       f"Daemon cleanup failed: {cleanup}") from cleanup
                raise


def smoke(binary, home):
    env = {"HOME": home, "CODEX_HOME": home / ".codex", "MCPGEAR_RUN_DIR": home / "run",
           "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "MCPGEAR_NO_AUTOSTART": "1"}

    def run(*args, cwd=home, code=0, timeout=TIMEOUT):
        result = subprocess.run([binary, *args], cwd=cwd, env=env, capture_output=True,
                                text=True, timeout=timeout)
        check(result.returncode == code,
              f"{args} in {cwd} returned {result.returncode}, expected {code}: {result.stderr.strip()}")
        return result.stdout.strip()

    def preview(operation, *args):
        before = snapshot(home)
        output = run(operation, "--dry-run", *args)
        after = snapshot(home)
        changed = [p for p in before.keys() | after.keys() if before.get(p) != after.get(p)]
        check(not changed, f"{operation} preview changed files: {changed}")
        return output

    version = run("--version")
    check(re.fullmatch(r"mcpgear 0\.4\.0( \([0-9a-f]+\))?", version),
          f"Wrong version at {binary}: {version!r}")
    for cmd in ("add", "remove", "status", "sync", "rollback"):
        check("--repo <PATH>" in run(cmd, "--help"), f"{cmd} lacks --repo <PATH>")
    print(f"Checking {binary} — {version}", flush=True)

    run("init", "--machine", "fixture")
    machine = home / ".local/state/mcpgear/machine.toml"
    catalog = home / ".config/mcpgear/mcpgear.yaml"
    mock = home / "mock.py"
    shutil.copyfile(FIXTURES / "project_stdio_v1.py", mock)
    roots = {"github": home, "alpha": home / "a", "beta": home / "b"}
    servers = {}
    bindings = []
    for name, root in roots.items():
        scope = [] if root == home else ["--repo", root]
        if scope:
            subprocess.run(["git", "init", "-q", root], cwd=home, env=env, check=True,
                           timeout=TIMEOUT)
        for agent, path in targets(root, bool(scope)).items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(USER_TOML if agent == "codex" else json.dumps(USER_JSON))
        argv = [str(mock), name]
        plan = json.loads(preview("add", name, *scope, "--json", "--expose", "both",
                                  "--credential-class", "public", "--", "/usr/bin/python3", *argv))
        check(plan["wrote"] is False and plan["server"]["id"] == name,
              f"unexpected add preview for {name}")
        # As in repo_scope_e2e, seed only public fixtures. Never request OS approval.
        binding = plan["server"]["binding"]
        pin = binding.get("repo")
        check(binding["command"] == "/usr/bin/python3" and binding["argv"] == argv,
              f"wrong stdio binding for {name}")
        bindings.append(f'[bindings.{name}]\ncredential_class = "public"\n'
                        f'command = "/usr/bin/python3"\nargv = {json.dumps(argv)}\n')
        if scope:
            check(pin["root"] == str(root), f"wrong checkout for {name}")
            bindings.append(f'[bindings.{name}.repo]\nroot = "{root}"\nidentity = "{pin["identity"]}"\n')
        else:
            check(pin is None, "global plan was pinned")
        transport = plan["server"]["transport"]
        transport["lifecycle"] = "stateless"
        servers[name] = dict(description=name, transport=transport, repo_only=bool(scope), expose="both",
                             credential_class="public", auth={"type": "none"}, tools={"allow": ["hello"]})
    with machine.open("a") as output:
        output.write("\n".join(bindings))
    catalog.write_text(json.dumps({"apiVersion": "mcpgear/v1alpha1", "servers": servers}))
    run("validate")

    with daemon(binary, home, env, run):
        for name, root in roots.items():
            check(run("call", name, "hello", cwd=root) == name, f"bad reply for {name}")
            scope = [] if root == home else ["--repo", root]
            status = json.loads(run("status", *scope, "--json"))
            expected = {"github": "global"}
            if scope:
                expected[name] = "repo"
            check({s["id"]: s["scope"] for s in status["servers"]} == expected,
                  f"wrong server visibility at {root}")
            for other in roots.keys() - expected.keys():
                run("call", other, "hello", cwd=root, code=3)

    active = set()
    for operation, names in [("sync", roots), ("rollback", ("alpha", "github", "beta"))]:
        for name in names:
            root = roots[name]
            scope = [] if root == home else ["--repo", root]
            flags = ["--json"] if scope or operation == "sync" else []
            verify_report(preview(operation, *scope, *flags), operation, name, root)
            run(operation, *scope)
            if operation == "sync":
                active.add(name)
            else:
                active.remove(name)
            verify_files(roots, active, binary)
            if scope and operation == "sync":
                verify_report(run("sync", *scope, "--json"), operation, name, root, repeat=True)
                verify_files(roots, active, binary)
            if operation == "rollback":
                report = json.loads(preview("remove", name, *scope, "--json"))
                check(report["id"] == name and report["scope"] == (str(root) if scope else "global")
                      and report["removed_from_catalog"] is True and report["removed_from_bindings"] is True
                      and report["revoked_oauth"] is False and report["wrote"] is False,
                      f"unexpected remove preview for {name}")


def main():
    check(len(sys.argv) == 2 and "/" in sys.argv[1],
          "Usage: python3 -I scripts/candidate-smoke.py /path/to/mcpgear")
    candidate = Path(sys.argv[1]).resolve()
    check(candidate.is_file() and os.access(candidate, os.X_OK), f"Not executable: {candidate}")
    check(not os.path.lexists("/etc/mcpgear/machine.toml"),
          "System machine config detected. Use an isolated host.")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="mg-candidate-") as tmp:
        smoke(candidate, Path(tmp).resolve())


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        main()
    except (KeyboardInterrupt, OSError, RuntimeError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as exc:
        sys.exit(f"Candidate smoke FAILED: {str(exc) or type(exc).__name__}\n{HINT}")
    print("Candidate smoke PASSED (scope, calls, previews, sync, rollback, user settings)")
