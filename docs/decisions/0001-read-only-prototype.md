# ADR 0001: Start with an offline audit
Accepted for prototype: DNS is a critical dependency. Compare stable snapshots before integrating live Pi-hole. SQL read-only and bounded-memory streaming reduce risk without altering the Pi-hole codebase or exposing DNS history. Full policy simulation and candidate builds are intentionally out of scope for v0.1.0.
