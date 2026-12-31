"""Synthetic feed review tests; no network or actual provider data."""
import hashlib
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from gravityguard.source_review import main, review
from gravityguard.snapshots import AuditError


class SourceReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.feeds = self.root / "feeds"
        self.feeds.mkdir()
        self.registry = self.root / "registry.json"
        self.manifest = self.root / "manifest.json"
        self.registry.write_text(json.dumps({"version": 1, "sources": [
            {"id": "a", "format": "domains", "status": "review"},
            {"id": "b", "format": "domains", "status": "review"},
            {"id": "c", "format": "domains", "status": "review"},
            {"id": "held", "format": "hosts", "status": "hold"}]}))
        self.rows = []
        self.add("a", b"# comment\nALPHA.test.\nshared.test\nalpha.test\n", 2)
        self.add("b", b"shared.test\nbravo.test\n", 2)
        self.add("c", b"charlie.test\n", 1)
        self.save()

    def add(self, sid, raw, minimum):
        (self.feeds / (sid + ".txt")).write_bytes(raw)
        self.rows.append({"id": sid, "sha256": hashlib.sha256(raw).hexdigest(),
                          "min_unique": minimum})

    def save(self):
        self.manifest.write_text(json.dumps({"version": 1, "sources": self.rows}))

    def run_review(self):
        return review(self.registry, self.manifest, self.feeds)

    def test_membership_counts_and_privacy(self):
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with patch("socket.getaddrinfo", side_effect=AssertionError("network not allowed")):
            report = self.run_review()
        self.assertEqual(report["state"], "LOCAL_REVIEW_ONLY")
        self.assertFalse(report["live_activation"])
        self.assertEqual(report["union_entries"], 4)
        self.assertEqual(report["shared_by_multiple_sources"], 1)
        self.assertEqual(report["total_memberships"], 5)
        self.assertEqual(report["not_selected"], ["held"])
        self.assertEqual([s["exclusive_entries"] for s in report["sources"]], [1, 1, 1])
        self.assertEqual([p["shared_entries"] for p in report["pairwise_overlap"]], [1, 0, 0])
        self.assertNotIn("shared.test", json.dumps(report))
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_three_way_overlap_counts_once(self):
        self.rows.pop()
        self.add("c", b"shared.test\n", 1)
        self.save()
        report = self.run_review()
        self.assertEqual(report["union_entries"], 3)
        self.assertEqual(report["shared_by_multiple_sources"], 1)
        self.assertEqual(report["total_memberships"], 5)
        self.assertEqual([p["shared_entries"] for p in report["pairwise_overlap"]], [1, 1, 1])
        self.assertEqual(report["sources"][2]["exclusive_entries"], 0)

    def test_manifest_rejects_missing_held_duplicate_and_traversal_before_loading(self):
        for sid in ("missing", "held", "a", "../a"):
            with self.subTest(sid=sid):
                self.rows.append({"id": sid, "sha256": "a"*64, "min_unique": 1})
                self.save()
                with patch("gravityguard.source_review.load_file") as load:
                    with self.assertRaises(AuditError):
                        self.run_review()
                    load.assert_not_called()
                self.rows.pop()

    def test_digest_mismatch_and_missing_file(self):
        (self.feeds / "b.txt").write_bytes(b"other.test\n")
        with self.assertRaisesRegex(AuditError, "SHA-256 mismatch"):
            self.run_review()
        (self.feeds / "b.txt").unlink()
        with self.assertRaisesRegex(AuditError, "Missing regular source file"):
            self.run_review()

    def test_minimum_after_deduplication(self):
        self.rows[0]["min_unique"] = 3
        self.save()
        with self.assertRaisesRegex(AuditError, "below manifest minimum"):
            self.run_review()

    def test_unsupported_syntax_never_returns_partial_report(self):
        for raw in (b"valid.test\n||example.test^\n", b"0.0.0.0 bad.test\n",
                    b"valid.test\n@@||allowed.test^\n", b"\xff", b"# only comment\n"):
            with self.subTest(raw=raw):
                self.rows.pop()
                self.add("c", raw, 1)
                self.save()
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = main(["--registry", str(self.registry), "--manifest",
                                 str(self.manifest), "--source-dir", str(self.feeds)])
                self.assertEqual(code, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("valid.test", err.getvalue())

    def test_symlink_and_duplicate_json_key_rejected(self):
        target = self.feeds / "b.txt"
        target.unlink()
        target.symlink_to(self.feeds / "a.txt")
        with self.assertRaisesRegex(AuditError, "Missing regular source file"):
            self.run_review()
        self.manifest.write_text('{"version":1,"version":1,"sources":[]}')
        with self.assertRaisesRegex(AuditError, "Duplicate JSON key"):
            self.run_review()
