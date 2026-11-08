# OKAMI-122 auth resource integration

Darwin arm64, matching repository compiler and LLVM22. This is library evidence;
application integration is separately recorded in the continuation workspace.
All SQLite data, mail/provider ports, TLS peers and synthetic credentials are owned
by the fixtures. No live provider or real credential is used.

- Eleven real auth/offload HTTP wire groups pass under ASan and TSan. They retain
  the full-strength600000-iteration password KDF, typed SQLite transactions, provider/
  mail lane saturation, cheap/DB route progress, state replay rejection and late
  snapshots after peer/deadline/server retirement. A shared application parent scope
  now proves jobs/running/bytes remain positive after the server is destroyed, then
  bytes/streams/jobs return to zero, only the parent node remains, and tracked
  metadata returns to zero without bad frees after the final late job disposes.
- Five independent native TLS wire cases pass ASan and TSan: original success,
  no-redirect and body-bound cases, plus a covered managed arena and a budget denial
  before any HTTP request reaches the peer. Successful managed TLS records at least
  the1MiB flight backing; stream usage ends at transport completion while arena
  backing remains charged until actual destruction. Final usage/real heap return0.
- Two focused auth/surf allocator/scope tests pass ASan, including mixed arena
  backing rejection, direct managed recognition, unrelated scope denial and heap0.
- Existing25 auth tests pass ASan:9legacy,5core,7SQLite,4HTTP. The facade uses a
  physical shared source closure so root AWS relative imports cannot accidentally
  select a second physical HTTP/Surf package. The initial symlinked-source compile
  limitation is separate from semantic test evidence.

Core crypto, Service and Store source hashes remain identical to the91 baseline.
No transaction, identity quota, clock freshness, replay policy or password-strength
change is made. Scope recognition is a trusted host ownership contract and does not
infer arbitrary pointer provenance or extend a caller arena's lifetime.

Reproduction from shared/ with a physical shared collection or isolated candidate:

```sh
PATH=/opt/homebrew/opt/llvm@22/bin:$PATH python3 auth/offload/tests/wire.py \
  --odin /absolute/Odin/odin --shared /absolute/physical/shared \
  --sanitize address --report /tmp/auth-budget-address.json
PATH=/opt/homebrew/opt/llvm@22/bin:$PATH python3 auth/surf/tests/owned_tls.py \
  --odin /absolute/Odin/odin --shared /absolute/physical/shared \
  --sanitize address --report /tmp/auth-budget-native-address.json
```

Repeat with thread sanitizer. Final source/compiler/commands/log receipts are in
shared/.webtools-worktrees/budgets122/evidence/auth-agent/. No push, full app migration,
Linux/Windows runtime or performance certification is claimed.
