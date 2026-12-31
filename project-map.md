# Project map
- Comparison: python3 -m gravityguard → gravityguard/__main__.py → gravityguard/core.py
- Synthetic regression tests: tests/test_gravityguard.py
- Public entry point: README.md; run tests with python3 -m unittest discover -s tests -v
- Project documentation: [architecture](docs/architecture.md), [requirements](docs/requirements.md), [validation](docs/validation.md), [assessment](docs/assessment.md), [tech-debt](docs/tech-debt.md), [project-standard](docs/project-standard.md). Future and completed upgrades track the approved lifecycle.
- No live Pi-hole integration. Root scripts only forward to package commands.
- Local history collection entry point: gravityguard/collect_history.py; optional --history argument on gravityguard/core.py. Regression cases in tests/test_history.py.

- Device troubleshooting CLI: gravityguard/troubleshoot.py; optional --include-client-history flag on gravityguard/collect_history.py.

- Independent candidate builder: gravityguard/build_candidate.py; tests/test_builder.py.

- Sandbox-only activation adapter: gravityguard/activate_candidate.py; tests/test_activation.py.

- README usage: edit docs/usage.md, regenerate via tools/update_readme.py (Python 3.12); .github/workflows/readme.yml checks PRs and proposes updates after main changes.

- Change history and three-tier roadmap: tools/lifecycle.py; see docs/lifecycle.md for completion evidence and review.
