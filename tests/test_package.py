"""Guard both command forms during the package transition."""
from pathlib import Path
import subprocess
import sys
import unittest

from tools.lifecycle import propose

ROOT = Path(__file__).resolve().parents[1]


class PackageTests(unittest.TestCase):
    def test_launchers_and_modules(self):
        for command in ("gravityguard", "activate_candidate", "build_candidate",
                        "collect_history", "troubleshoot"):
            with self.subTest(command=command):
                module = "gravityguard" if command == "gravityguard" else f"gravityguard.{command}"
                for args, name in ((["-m", module], f"python3 -m {module}"),
                                   ([f"{command}.py"], f"{command}.py")):
                    result = subprocess.run(
                        [sys.executable, *args, "--help"], cwd=ROOT,
                        text=True, capture_output=True, check=True, timeout=15,
                    )
                    self.assertTrue(result.stdout.startswith(f"usage: {name} "))

    def test_upgrade_suggestions_follow_moved_files(self):
        for old, new in (("gravityguard.py", "core.py"),
                         ("gravityguard.py", "snapshots.py"),
                         ("collect_history.py", "history.py"),
                         ("activate_candidate.py", "activate_candidate.py")):
            self.assertEqual(propose({old}, set()), propose({f"gravityguard/{new}"}, set()))

    def test_legacy_label_import(self):
        from gravityguard.core import LABEL
        from gravityguard.snapshots import LABEL as snapshot_label
        self.assertIs(LABEL, snapshot_label)

    def test_standalone_history_without_pythonpath(self):
        result = subprocess.run(
            [sys.executable, "-E", "tests/test_history.py"], cwd=ROOT,
            text=True, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stderr, r"Ran [1-9][0-9]* tests?")
