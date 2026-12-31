import unittest
from tools.update_readme import START, END, render, generate


class ReadmeTests(unittest.TestCase):
    def test_preserve_manual_text_and_repeat(self):
        old = f"heading\n{START}\nold\n{END}\nfooter"
        updated = render(old, "updated")
        self.assertEqual(updated, old.replace("old", "updated"))
        self.assertEqual(render(updated, "updated"), updated)

    def test_bad_markers(self):
        for text in ("", END + START, START + START + END, START):
            with self.assertRaises(ValueError):
                render(text, "example")

    def test_real_help(self):
        guide = generate()
        for name in ("gravityguard", "collect_history", "troubleshoot",
                     "build_candidate", "activate_candidate"):
            module = "gravityguard" if name == "gravityguard" else f"gravityguard.{name}"
            self.assertIn(f"usage: python3 -m {module} ", guide)
