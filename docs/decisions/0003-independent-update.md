# Independent update workflow
Owner chose an independent background GravityGuard update engine without pihole -g. Initial builder stages exact lists, requires every source and never modifies live DNS. Separate activation adapter is gated on a native parity test, lock with admin changes, baseline verification, rollback and FTL reload health. FTL docs prefer reloadlists (RT0) after gravity DB modifications; ordinary DNS cache remains intact. Client cache can persist. No native scheduling changes until authorized and validated.

Sandbox-only adapter implemented with a dedicated disconnected Docker fixture guard; mocked verification passed. No real Docker environment available and no production use authorized.
