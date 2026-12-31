# Project map
- CLI and comparison engine: gravityguard.py
- Synthetic regression tests: tests/test_gravityguard.py
- Public entry point: README.md; run tests with python3 -m unittest discover -s tests -v
- Requirements/architecture/validation govern implementation; assessment and tech-debt list limits. Future and completed upgrades track the approved lifecycle.
- No Pi-hole production or repository integration at this stage.
- Local history collection entry point: collect_history.py; optional --history argument on gravityguard.py. Regression cases in tests/test_history.py.

- Device troubleshooting CLI: troubleshoot.py; optional --include-client-history flag on collect_history.py.

- Independent candidate builder: build_candidate.py; tests/test_builder.py.

- Sandbox-only activation adapter: activate_candidate.py; tests/test_activation.py.

- README usage: edit docs/usage.md, regenerate via tools/update_readme.py (Python 3.12); .github/workflows/readme.yml checks PRs and proposes updates after main changes.

- Change history and three-tier roadmap: tools/lifecycle.py; see docs/lifecycle.md for completion evidence and review.
