# Technical debt
- Verify actual current v6 schemas and large-data performance in isolated Pi-hole instances.
- Implement and verify full runtime policy semantics, including ABP, antigravity, regex, manual rules, and client group unions.
- Detect candidate source freshness independently of the recorded status.
- Design snapshot generation and safe transactional rollback; current CLI accepts snapshots only.
- Add reproducible CI, packaging and security review before release.
- Validate native FTL snapshot generation and actual status/schema compatibility; add privacy-preserving automated refresh, retention and monitoring only after approval. Current history dictionary assumes observed distinct-name set fits memory.

- Test detailed event storage size and query latency at real site volumes, validate native privacy masking, flushing lag, retention and per-site attribution. Consider query-type/CNAME target evidence only when supported by verified FTL schema.

- Native exact/hosts/ABP parser and database equivalence, source freshness/redirect/compression compatibility, scheduler locks and transactional activation. Test FTL reload and DNS health with rollback; test physical DNS history expiration and CNAME attribution separately.

- Execute isolated Docker acceptance (including exclusive writers, native schema/parsing parity and real FTL before/after probes); validate ambiguous swap/reload and process crash recovery, then design production transactional writer coordination.
