# Recording upgrades

The [queue](../future-upgrades.md) is a list of proposals, not approval to change code or DNS. Keep one line per item, with a unique GU number. The tiers prioritize safety, coverage, then optional features. Keep existing IDs stable.

After approval, implementation and verification, include a **new** file named for the item in the implementation PR. Example: `docs/completions/GU-008.md`. Write actual evidence, not the example:

```text
Shipped: Describe what changed.
Verified: Name the test, environment, outcome and any remaining limits.
Assessment: State the impact and what remains at risk.
```

Use synthetic or redacted evidence. Never commit queries, client IPs, credentials or snapshots. Reviewers verify the claims; the script checks structure, not truth. No completion is inferred from a title or checkbox. Never delete or reuse completion records.

After the test suite passes on main, the workflow runs `python3 tools/lifecycle.py` with full Git history. It logs first-parent updates with dates, subjects, changed-file counts and links to the actual diffs. A merge represents its combined changes. Generated records-only sync commits are omitted to avoid recursion. Existing release notes stay intact.

Each receipt moves one item to [completed](../completed-upgrades.md) and replaces it in the same tier. Local rules derive a new test, performance, documentation or privacy proposal from affected components, skipping exact duplicates. No external model or paid API is used. After the basic scenarios, proposals increase stress-test workloads. Review proposals before accepting them.

The records and README are submitted together via a pull request, never directly to main. Use the latest sync if several changes arrive before review: it includes earlier history. Keep the generated PR title intact on squash. Normal merges also recognize a single generated commit on the merged branch. Mixed code changes remain logged. If Actions cannot open PRs, enable the repository's Actions PR creation permission or open the prepared branch manually. Rerun the workflow on main to retry. To reproduce locally in a clean full checkout, run the unit tests, then the lifecycle script and README generator and inspect the diff.
