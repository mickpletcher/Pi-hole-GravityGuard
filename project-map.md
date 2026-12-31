# Project map
- Comparison: python3 -m gravityguard → gravityguard/__main__.py → gravityguard/core.py
- Synthetic regression tests: tests/test_gravityguard.py
- Public entry point: README.md; run tests with python3 -m unittest discover -s tests -v
- Project documentation: [architecture](docs/architecture.md), [requirements](docs/requirements.md), [validation](docs/validation.md), [assessment](docs/assessment.md), [tech-debt](docs/tech-debt.md), [project-standard](docs/project-standard.md). Future and completed upgrades track the approved lifecycle.
- No live Pi-hole integration. Root scripts only forward to package commands.
- Local history: gravityguard/collect_history.py is the CLI; gravityguard/history.py owns FTL collection, validation and impact summaries. gravityguard/core.py accepts --history for comparison. See tests/test_history.py.
- Snapshot validation, hashing and read-only gravity queries: gravityguard/snapshots.py.

- Device troubleshooting CLI: gravityguard/troubleshoot.py; optional --include-client-history flag on gravityguard/collect_history.py.

- Independent candidate builder: gravityguard/build_candidate.py; tests/test_builder.py. Offline Core 6.7: tools/isolated_build.sh, gravityguard/schema_match.py, integration/schema_cases.py and .github/workflows/schema.yml.

- Sandbox-only activation adapter: gravityguard/activate_candidate.py; tests/test_activation.py.

- README usage: edit docs/usage.md, regenerate via tools/update_readme.py (Python 3.12); .github/workflows/readme.yml checks PRs and proposes updates after main changes.

- Change history and three-tier roadmap: tools/lifecycle.py; see docs/lifecycle.md for completion evidence and review.

- Shared synthetic data and staging setup: tests/fixtures.py. Run a single suite with python3 -m unittest tests.test_activation.

- Review-only source inventory: sources/initial.json, gravityguard/source_review.py, tests/test_source_review.py and docs/source-review.md. No automatic provider activation or feed publication.
