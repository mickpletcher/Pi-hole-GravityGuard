"""Run the same Docker wrapper used for offline operator builds."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from .schema_cases import RealSchema


class Launcher(RealSchema):
    def test_wrapper(self):
        with tempfile.TemporaryDirectory() as dest:
            feeds = self.root / "feeds"
            feeds.mkdir()
            for path in self.root.glob("*.txt"):
                shutil.move(path, feeds / path.name)
            out = Path(dest) / "result"
            original = self.src.read_bytes()
            cmd = ["sh", "tools/isolated_build.sh", self.root, out]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["schema_match"]["gravity_version"], 21)
            self.assertEqual(report["audit"]["verdict"], "REVIEW_REQUIRED")
            self.assertEqual(self.src.read_bytes(), original)
            self.assertEqual((out / "candidate.db").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main(defaultTest="Launcher.test_wrapper")
