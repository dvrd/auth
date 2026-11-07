# OKAMI-129 — explicit Auth/Saba trusted-proxy identity

Implemented 2026-11-07 in the auth repository. Default `handler`/`handle` and the
legacy convenience facade continue using socket-peer identity. The optional
`Adapter`, `Identity_Resolver` and `handle_with_identity` entry point permit an
explicit host policy without adding proxy state to auth/core or Saba/core.

The built-in resolver has bounded CIDR configuration and literal-only XFF
parsing. It combines repeated fields, walks right-to-left over trusted addresses,
normalizes mapped IPv4/equivalent IPv6 identities, ignores all forwarding input
from untrusted peers and rejects malformed/oversized trusted input before auth
admission. Missing XFF falls back to the peer. Public policy and deployment
limits are documented in `saba/README.md`, including process/Config-local quotas,
1024 shared limiter slots, fail-closed exhaustion and expiration recovery.

Validation on Darwin arm64, Odin `dev-2026-11:c826157de`:

| Check | Result |
| --- | --- |
| `odin test shared/auth/saba -warnings-as-errors -sanitize:address` | 3 tests pass; strict grammar, CIDR families/bit boundaries, mapped aliases, spoofed prefixes, repeated fields, nil allocation, exact/cap+1 limits |
| `odin test shared/auth/core -warnings-as-errors -sanitize:address` | 5 tests pass; includes all 1024 limiter slots, active-key retention and post-window recovery |
| `odin test shared/auth/http -warnings-as-errors -sanitize:address` | 4 tests pass |
| `odin test shared/auth/tests -warnings-as-errors -sanitize:address -define:ODIN_TEST_THREADS=1` | 9 legacy tests pass |
| `python3 shared/auth/saba/tests/proxy_identity.py --odin ./odin --sanitize address` | 6 wire groups pass |
| `python3 shared/auth/saba/tests/wire.py --odin ./odin --report /tmp/auth-proxy-legacy-wire.json` | 5 existing signup/login/session wire groups pass under ASan |

Use paths relative to the Odin repository root above; from shared/ remove the
`shared/` prefix and use `../odin`. All listeners, sockets, SQLite stores and
requests are test-owned. The proxy wire corpus checks real per-peer admission
across separate connections, distinct forwarded clients through a trusted proxy,
spoofed headers from untrusted peers/default host, repeated fields/multi-hop
boundaries, canonical IPv6/mapped IPv4 quotas and strict rejection. No external
providers or messages were used. No Mesa deployment, distributed limiter,
Forwarded/PROXY-protocol support or non-Darwin runtime certification is claimed.
