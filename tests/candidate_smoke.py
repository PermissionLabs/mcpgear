"""Inject regressions into a real local run: python3 -I tests/candidate_smoke.py /path/to/mcpgear."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

RUNNER = Path(__file__).resolve().parents[1] / "scripts/candidate-smoke.py"
runner = runpy.run_path(str(RUNNER))
main = runner["main"]


class RunnerChecks(unittest.TestCase):
    def test_errors_name_the_affected_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = runner["targets"](root, False)
            for kind, path in files.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(runner["USER_TOML"] if kind == "codex" else json.dumps(runner["USER_JSON"]))
            for kind in files:
                with self.subTest(kind=kind):
                    path = files[kind]
                    saved = path.read_text()
                    path.write_text(saved + "extra = 2026-01-01\n" if kind == "codex" else "{")
                    with self.assertRaises(RuntimeError) as raised:
                        runner["verify_files"]({"github": root}, set(), root / "mcpgear")
                    self.assertIn(str(path), str(raised.exception))
                    path.write_text(saved)

    def test_cleanup_limits_and_reaped_leader(self):
        process = Mock(returncode=0)
        process.wait.return_value = process.poll.return_value = 0
        run = Mock(return_value='{"daemon_running": false}')
        with patch.object(os, "killpg") as killpg:
            runner["stop_daemon"](process, run)
            killpg.assert_not_called()
        process.wait.assert_called_once_with(timeout=5)
        self.assertEqual(run.call_args_list, [call("daemon", "stop", timeout=5),
                                              call("doctor", "--json", timeout=5)])


class CandidateSmoke(unittest.TestCase):
    def reject(self, mutate, message, error=RuntimeError, *, fail_stop=False, timeout_on=None,
               expect_daemon=True):
        run, popen = subprocess.run, subprocess.Popen
        daemons = []
        homes = set()

        def launch(argv, **kwargs):
            process = popen(argv, **kwargs)
            if argv[1:] == ["daemon", "start"]:
                daemons.append(process)
            return process

        def command(argv, **kwargs):
            self.assertGreater(kwargs["timeout"], 0)
            env = kwargs["env"]
            home = env["HOME"]
            homes.add(home)
            self.assertEqual(env["MCPGEAR_NO_AUTOSTART"], "1")
            if fail_stop and argv[1:] == ["daemon", "stop"]:
                # Leave the real daemon running so only the runner can reap it.
                return subprocess.CompletedProcess(argv, 1, "", "stop failed")
            if timeout_on and argv[1:] == timeout_on:
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            result = run(argv, **kwargs)
            mutate(home, argv[1:], result)
            return result

        with patch.object(subprocess, "run", command), patch.object(subprocess, "Popen", launch), \
                redirect_stdout(io.StringIO()), self.assertRaisesRegex(error, message):
            main()
        self.assertEqual(len(homes), 1)
        self.assertFalse(homes.pop().exists())
        if expect_daemon:
            self.assertEqual(len(daemons), 1)
        for process in daemons:
            if fail_stop:
                self.assertEqual(process.returncode, -signal.SIGKILL)
            self.assertIsNotNone(process.returncode)
            with self.assertRaises(ChildProcessError):
                os.waitpid(process.pid, os.WNOHANG)
            with self.assertRaises(ProcessLookupError):
                os.killpg(process.pid, 0)

    def test_codex(self):
        for fault in ("malformed", "absolute", "enabled", "args", "leftover"):
            def mutate(home, args, result):
                op = "rollback" if fault == "leftover" else "sync"
                if args != [op, "--repo", home / "a"]:
                    return
                path = home / "a/.codex/config.toml"
                text = path.read_text()
                path.write_text({
                    "malformed": text + "\n[broken",
                    "absolute": text.replace('"mcpgear"', json.dumps(str(result.args[0]))),
                    "enabled": text.replace("enabled = true", "enabled = 1"),
                    "args": text.replace('"proxy"', '"wrong"'),
                    "leftover": text + "\nleftover = true\n",
                }[fault])

            with self.subTest(fault=fault):
                self.reject(mutate, r"a/\.codex/config\.toml")

    def test_global_provider_commands(self):
        for relative in (".codex/config.toml", ".gemini/config/mcp_config.json"):
            def mutate(home, args, result):
                if args == ["sync"]:
                    path = home / relative
                    path.write_text(path.read_text().replace(str(result.args[0]), "mcpgear"))

            with self.subTest(relative=relative):
                self.reject(mutate, f"unexpected entries .*{relative}")

    def test_global_rollback_must_preserve_live_beta(self):
        def mutate(home, args, result):
            if args == ["rollback"]:
                path = home / "b/.agents/mcp_config.json"
                data = json.loads(path.read_text())
                del data["mcpServers"]["beta"]
                path.write_text(json.dumps(data))

        self.reject(mutate, r"b/\.agents/mcp_config\.json")

    def test_preview_writes(self):
        for operation in ("add", "remove"):
            def mutate(home, args, result):
                if args[:2] == [operation, "--dry-run"]:
                    if operation == "add":
                        (home / "empty").mkdir()
                    else:
                        (home / "dangling").symlink_to("missing")

            with self.subTest(operation=operation):
                self.reject(mutate, f"{operation} preview changed files", expect_daemon=operation != "add")

    def test_misleading_reports(self):
        for field, value in (("wrote", True), ("conflicts", [{}]), ("changes", [])):
            def mutate(home, args, result):
                if args == ["sync", "--dry-run", "--json"]:
                    report = json.loads(result.stdout)
                    report["targets"][-1][field] = value
                    result.stdout = json.dumps(report)

            with self.subTest(field=field):
                self.reject(mutate, "unexpected sync report")

        def rollback(home, args, result):
            if args == ["rollback", "--dry-run"]:
                result.stdout = result.stdout.replace("changes=1", "changes=0", 1)

        self.reject(rollback, "bad global rollback preview")

    def test_call_and_stop_fail_together(self):
        def mutate(home, args, result):
            if args == ["call", "github", "hello"]:
                result.stdout = "bad reply"

        self.reject(mutate, r"bad reply for github\nDaemon cleanup failed: .*stop failed",
                    fail_stop=True)

    def test_interrupt_and_timeout(self):
        def interrupt(home, args, result):
            if args == ["call", "github", "hello"]:
                signal.raise_signal(signal.SIGINT)

        self.reject(interrupt, "", KeyboardInterrupt)

        def startup_timeout(home, args, result):
            if args == ["doctor", "--json"] and json.loads(result.stdout)["daemon_running"]:
                raise subprocess.TimeoutExpired(args, 1)

        self.reject(startup_timeout, "timed out", subprocess.TimeoutExpired)
        for command in (["call", "github", "hello"], ["daemon", "stop"]):
            with self.subTest(command=command):
                self.reject(lambda *_: None, "timed out", subprocess.TimeoutExpired,
                            timeout_on=command)


if __name__ == "__main__":
    if len(sys.argv) != 2 or "/" not in sys.argv[1]:
        sys.exit(__doc__)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
