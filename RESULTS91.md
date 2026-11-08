# OKAMI-91 auth offload evidence

The optional offload adapter retains the explicit Service and unchanged HTTP
mapping/SQLite transaction rules. It copies requests/results across separate
owned arenas. Tests run on Darwin arm64 with the matching repository compiler
and LLVM22 sanitizer runtime. All sockets, SQLite data, FIFO files, callback
responses and strings are test-owned. No external provider or real secret is used.

Eleven owned wire groups pass under both ASan and TSan. Existing regression
gates pass: nine legacy tests, five core, seven SQLite and four HTTP under ASan;
five synchronous wire groups and six trusted-proxy identity groups also pass.
A strict vet check of the new adapter/helper packages passes. The blocking-mail
regression fails against an overlay restoring the old database-lane selection,
then passes with email requests assigned to the provider lane. A TSan fixture
report exposed variadic formatting of live atomic counters; formatting explicit
local snapshots removes those fixture races. Red receipts are preserved.

The owned wire corpus covers chunked signup, persistent login/restore, repeated
arena reuse, password revocation and idempotent logout. Four real PBKDF2 jobs fill
two password workers and four slots; the next request receives 503, while twenty
cheap probes and a database-lane session read progress. Stored hashes are decoded
and independently verified with Python hashlib: PBKDF2-SHA256, 600,000 iterations,
16-byte salt and 32-byte digest. Crypto/core/Store sources are unchanged.

Real OAuth/SQLite state transitions use an in-process test HTTP port that blocks
at token exchange, then returns synthetic Google token/userinfo JSON. One worker
and two retained slots bound these calls. Overload rejects; cheap/session routes
progress. Successful callbacks consume state once; replay makes no additional
HTTP call. This validates the Service's provider port, not an external network
provider or the optional native Surf transport. A blocking Mail.send regression
likewise verifies that email requests use the provider lane, leaving DB capacity.

A test-owned Store wrapper performs a real SQLite read, releases the DB lock,
then blocks with the job's copied email still borrowed. Peer close and deadline
retire the request while this call remains active. A third case destroys the
serving runtime before allowing the function to read the snapshot again and
finish its real auth use case. ASan checks actual heap ownership, with no request
arena retained as a lifetime workaround. Running jobs may complete side effects;
there is no cancellation rollback or automatic replay claim.

Standalone pool/signal and generic Saba offload/FIFO gates are recorded in their
own repositories. They cover allocator/startup rollback, retained results,
concurrent shutdown and detached wake lifetime. Application integration is
separate from these library results.

Reproduce from shared/ (create the report directory first):

```sh
PATH=/opt/homebrew/opt/llvm@22/bin:$PATH python3 auth/offload/tests/wire.py \
  --odin /absolute/Odin/odin --shared /absolute/Odin/shared \
  --sanitize address --report /tmp/auth-offload-address.json
```

Repeat with `--sanitize thread`. Run existing `auth/tests`, `auth/core`,
`auth/sqlite`, `auth/http` package tests under ASan with
`-define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true`.
The existing synchronous wire and trusted-proxy suites remain separate gates.
