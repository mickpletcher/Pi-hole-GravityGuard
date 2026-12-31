# Synthetic comparison reports

[Current example (v0.4.0)](comparison.json): both snapshots have two entries.
The candidate replaces gone.test with new.test and retains keep.test.
Removing one out of two entries exceeds the default loss threshold, so the
command returns REVIEW_REQUIRED (exit 1) despite no change in total size.
The sample uses `--sample-limit 2` to show the synthetic domains.

## Historical formats

- [v0.1.0 scale comparison](sample-report-v010.json)
- [v0.2.0 history impact](sample-history-report.json)

Never commit real DNS history or private reports.
