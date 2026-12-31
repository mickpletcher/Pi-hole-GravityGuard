"""Offline fault injection at the Docker command boundary (no daemon or DNS)."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from gravityguard import activate_candidate as activation
from gravityguard.build_candidate import build
from tests.fixtures import CandidateFixture


class InterruptedDocker:
    """Model only the dedicated fixture's file and loaded-DNS state."""

    cid = "a" * 64
    domain = "play.example.test"

    def __init__(self, old_bytes, new_bytes):
        self.files = {activation.ACTIVE: old_bytes}
        self.old = old_bytes
        self.new = new_bytes
        self.loaded = old_bytes
        self.calls = []
        self.fault = None
        self.interrupt = subprocess.TimeoutExpired(["docker", "exec", "mv"], 60)
        self.corrupt_backup = False
        self.bad_reload = False

    def __call__(self, args):
        self.calls.append(tuple(args))
        if args == ["inspect", "--type", "container", "--", "fixture"]:
            return json.dumps([{"Id": self.cid, "State": {"Running": True},
                                "Config": {"Labels": {"org.gravityguard.sandbox": "true"}},
                                "HostConfig": {"NetworkMode": "none", "Privileged": False,
                                               "PidMode": "", "IpcMode": "private", "UTSMode": ""},
                                "Mounts": []}])
        if len(args) == 3 and args[0] == "cp" and args[2].startswith(self.cid + ":"):
            dest = args[2].split(":", 1)[1]
            self.files[dest] = Path(args[1]).read_bytes()
            return ""
        if args[:2] != ["exec", self.cid]:
            raise AssertionError(f"Unexpected or unscoped command: {args}")
        cmd = args[2:]
        op = cmd[0]
        if op == "sha256sum":
            return hashlib.sha256(self.files[cmd[1]]).hexdigest() + "  " + cmd[1]
        if op == "sh":
            if cmd[-1] != activation.ACTIVE:
                raise AssertionError(cmd)
            return "ready" if (activation.ACTIVE in self.files and
                not any(activation.ACTIVE + suffix in self.files for suffix in ("-wal", "-shm", "-journal"))) else ""
        if cmd == ["stat", "-c", "%u:%g %a", activation.ACTIVE]:
            return "1000:1000 640"
        if op in {"chown", "chmod"}:
            if cmd[-1] not in self.files:
                raise AssertionError(cmd)
            return ""
        if cmd[:2] == ["cp", "-p"]:
            self.files[cmd[3]] = self.files[cmd[2]]
            return ""
        if cmd[:2] == ["mv", "-f"]:
            source, dest = cmd[2:]
            if dest != activation.ACTIVE:
                raise AssertionError(cmd)
            is_swap = source.endswith(".candidate")
            if is_swap and self.fault == "before":
                raise self.interrupt
            self.files[dest] = self.files.pop(source)
            if is_swap and self.fault in {"after", "unknown"}:
                if self.fault == "unknown":
                    self.files[dest] = b"unrecognized active database"
                # Model an ambiguous outcome where the new lists may already be in use.
                self.loaded = self.new
                if self.corrupt_backup:
                    backup = next(p for p in self.files if p.endswith(".backup"))
                    self.files[backup] = b"corrupted backup"
                raise self.interrupt
            return ""
        if cmd == ["pihole", "reloadlists"]:
            if not self.bad_reload:
                self.loaded = self.files[activation.ACTIVE]
            return ""
        if cmd == ["dig", "@127.0.0.1", self.domain, "A", "+time=2",
                   "+tries=1", "+noall", "+comments", "+answer"]:
            ip = "192.0.2.10" if self.loaded == self.old else "0.0.0.0"
            return f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n{self.domain}. 60 IN A {ip}\n"
        if cmd[:2] == ["rm", "-f"]:
            for name in cmd[2:]:
                if not name.endswith((".restore", ".candidate")):
                    raise AssertionError(cmd)
                self.files.pop(name, None)
            return ""
        raise AssertionError(f"Unexpected fixture command: {cmd}")


class InterruptedSwapTests(CandidateFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        build(self.base, self.result, self.feeds)
        self.old_bytes = self.base.read_bytes()
        self.new_bytes = self.result.read_bytes()
        self.run = InterruptedDocker(self.old_bytes, self.new_bytes)
        self.sandbox = activation.Sandbox("fixture", run=self.run)

    def cli(self):
        """Exercise the public CLI parser and main, substituting only Docker inspection/I/O."""
        args = ["--sandbox-container", "fixture", "--candidate", str(self.result),
                "--approved-current-sha256", hashlib.sha256(self.old_bytes).hexdigest(),
                "--approved-candidate-sha256", hashlib.sha256(self.new_bytes).hexdigest(),
                "--test-domain", self.run.domain, "--before", "192.0.2.10", "--after", "0.0.0.0"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(activation, "Sandbox", return_value=self.sandbox) as factory:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = activation.main(args)
            factory.assert_called_once_with("fixture")
        self.assertEqual(self.base.read_bytes(), self.old_bytes)
        self.assertEqual(self.result.read_bytes(), self.new_bytes)
        self.assertNotIn(self.sandbox.stage, self.run.files)
        self.assertNotIn(self.sandbox.restore, self.run.files)
        self.assertIn(self.sandbox.backup, self.run.files)
        return code, stdout.getvalue(), stderr.getvalue()

    def reloads(self):
        return self.run.calls.count(("exec", self.run.cid, "pihole", "reloadlists"))

    def restore_moves(self):
        return self.run.calls.count(("exec", self.run.cid, "mv", "-f",
                                     self.sandbox.restore, activation.ACTIVE))

    def assert_verified_original(self):
        code, stdout, stderr = self.cli()
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("original digest and DNS behavior verified", stderr)
        self.assertEqual(self.run.files[activation.ACTIVE], self.old_bytes)
        self.assertEqual(self.run.files[self.sandbox.backup], self.old_bytes)
        self.assertEqual(self.run.loaded, self.old_bytes)

    def assert_unverified_failure(self):
        code, stdout, stderr = self.cli()
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("rollback not verified", stderr)
        self.assertNotIn("original digest and DNS behavior verified", stderr)

    def test_success_model_uses_candidate_only_after_reload(self):
        code, stdout, stderr = self.cli()
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["state"], "SANDBOX_ACTIVATED_VERIFIED")
        self.assertEqual(self.run.files[activation.ACTIVE], self.new_bytes)
        self.assertEqual(self.run.loaded, self.new_bytes)
        self.assertEqual(self.reloads(), 1)

    def test_timeout_before_move_keeps_original_without_overwrite(self):
        self.run.fault = "before"
        self.assert_verified_original()
        self.assertEqual(self.restore_moves(), 0)
        self.assertEqual(self.reloads(), 0)

    def test_timeout_after_move_restores_and_reloads_original(self):
        self.run.fault = "after"
        self.assert_verified_original()
        self.assertEqual(self.restore_moves(), 1)
        self.assertEqual(self.reloads(), 1)

    def test_keyboard_interrupt_after_move_still_attempts_recovery(self):
        self.run.fault = "after"
        self.run.interrupt = KeyboardInterrupt()
        self.assert_verified_original()
        self.assertEqual(self.restore_moves(), 1)
        self.assertEqual(self.reloads(), 1)

    def test_unknown_digest_refuses_overwrite(self):
        self.run.fault = "unknown"
        self.assert_unverified_failure()
        self.assertEqual(self.run.files[activation.ACTIVE], b"unrecognized active database")
        self.assertEqual(self.run.files[self.sandbox.backup], self.old_bytes)
        self.assertEqual(self.restore_moves(), 0)
        self.assertEqual(self.reloads(), 0)

    def test_corrupt_backup_refuses_restore(self):
        self.run.fault = "after"
        self.run.corrupt_backup = True
        self.assert_unverified_failure()
        self.assertEqual(self.run.files[activation.ACTIVE], self.new_bytes)
        self.assertEqual(self.run.files[self.sandbox.backup], b"corrupted backup")
        self.assertEqual(self.restore_moves(), 0)
        self.assertEqual(self.reloads(), 0)

    def test_restored_file_without_original_dns_is_unverified(self):
        self.run.fault = "after"
        self.run.bad_reload = True
        self.assert_unverified_failure()
        self.assertEqual(self.run.files[activation.ACTIVE], self.old_bytes)
        self.assertEqual(self.run.loaded, self.new_bytes)
        self.assertEqual(self.restore_moves(), 1)
        self.assertEqual(self.reloads(), 1)
