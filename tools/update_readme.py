"""Refresh the public CLI guide without touching hand-written sections."""
import argparse
import difflib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
START = "<!-- gravityguard:usage:start -->"
END = "<!-- gravityguard:usage:end -->"


def render(original, guide):
    if original.count(START) != 1 or original.count(END) != 1:
        raise ValueError("Expected one pair of README usage markers")
    before, rest = original.split(START)
    if END not in rest or START in guide or END in guide:
        raise ValueError("Invalid usage markers")
    return before + START + "\n" + guide.strip() + "\n" + END + rest.split(END)[1]


def generate():
    guide = (ROOT / "docs/usage.md").read_text(encoding="utf8")
    sections = [guide.rstrip(), "## Command reference"]
    for script in sorted((ROOT / "gravityguard").glob("*.py")):
        if "ArgumentParser(" not in script.read_text(encoding="utf8"):
            continue
        module = "gravityguard" if script.stem == "core" else f"gravityguard.{script.stem}"
        help_text = subprocess.run(
            [sys.executable, "-B", "-m", module, "--help"], cwd=ROOT,
            env={**os.environ, "COLUMNS": "90", "NO_COLOR": "1"},
            check=True, text=True, capture_output=True, timeout=15,
        ).stdout.rstrip()
        if "usage:" not in help_text or "```" in help_text:
            raise ValueError(f"Unexpected help output: {script.name}")
        sections.append(f"### python3 -m {module}\n\n```text\n{help_text}\n```")
    if len(sections) == 2:
        raise ValueError("No command line tools found")
    return "\n\n".join(sections)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ROOT / "README.md"
    old = path.read_text(encoding="utf8")
    new = render(old, generate())
    if old == new:
        return 0
    if args.check:
        print("README.md needs a refresh: python3 tools/update_readme.py")
        sys.stdout.writelines(difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile="README.md", tofile="generated README.md",
        ))
        return 1
    path.write_text(new, encoding="utf8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
