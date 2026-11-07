# OKAMI-118 validation

Executed on Darwin arm64 with the existing Odin compiler. No toolchain was
modified. All processes, sockets, in-memory databases, fixture keys and provider
responses belong to the tests. No external providers or real credentials used.

| Validation | Result |
| --- | --- |
| Existing legacy facade tests | 9 ASan/allocation-tracking tests pass |
| Explicit core | 5 ASan/allocation-tracking tests pass |
| SQLite Store integration | 7 ASan/allocation-tracking tests pass |
| SQLite Store concurrency | Same 7 tests pass under TSan with no warnings |
| Transport-independent HTTP mapper | 4 ASan/allocation-tracking tests pass |
| Real Saba-core + SQLite server | 5 local wire groups pass under ASan |
| Native Surf port + independent Python TLS1.3 peer | 3 owned-response/policy cases pass under ASan |
| Physically isolated core-only sources | Build/run/import/link gate passes; no Saba/SQLite/curl/Surf source or linked SQLite/curl |
| Semantic checks | Core Linux arm64 and Windows amd64, SQLite/HTTP Linux arm64 pass |

These are 25 distinct ASan test functions, with iterations/fixtures inside them;
TSan is a repeated suite, not seven additional distinct tests. Semantic checks are
not cross-platform runtime certification. The build/link gate is not behavior
certification. No latency/throughput/RSS/Go-Tokio result is claimed.

The reusable conformance helper invokes all nineteen semantic Store operations.
Additional tests cover consumed-transaction rollback, deferred-FK COMMIT failure
with empty token/model outputs, concurrent single-use link redemption and eight
lock-wait expiry variants: find/delete/revoke/session proof, email-change proof,
provider transaction, authorization code, pending link and provider-only reauth.
A request whose clock advances during password verification cannot delete an
account. Delayed Google provider work and an independently signed Apple token
expiring during JWKS fetch cannot create an account/code; valid controls succeed.
Provider request metadata and 64 KiB returned-body boundaries also cover custom ports.
The shared fake-clock fixture uses atomic access in threaded tests.

The wire corpus uses a real core connection with no database field: signup,
login/restore, repeated request-arena reuse on keep-alive, password revocation and
idempotent logout. The native port copies its response before Surf destroys the
original owner; only that copy remains in the audited caller allocator, then
releases to zero. A redirect target is not followed and a smaller response limit
is honored. Test-only OpenSSL keys are discarded; public JWT/JWK fixtures remain.

## Reproduction

Run from the Odin repository, using an installed compiler with this core and a
shared collection containing these packages. Use the installed compiler directly
for the core closure gate; the local worktree wrapper is only for selecting its
shared collection during builds/tests.

```sh
odin test shared/auth/tests -sanitize:address -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
odin test shared/auth/core -sanitize:address -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
odin test shared/auth/sqlite -sanitize:address -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
odin test shared/auth/sqlite -sanitize:thread -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
odin test shared/auth/http -sanitize:address -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
python3 shared/auth/saba/tests/wire.py --odin /absolute/path/to/odin --report /absolute/evidence/wire.json
python3 shared/auth/surf/tests/owned_tls.py --odin /absolute/path/to/odin --report /absolute/evidence/native-tls.json
python3 shared/auth/tests/core_closure.py --odin /absolute/path/to/odin --report /absolute/evidence/core-closure.json
```

The host must create the evidence directory and permit test-owned loopback sockets.
The crypto fixture generator was a one-off local OpenSSL operation; reproducing
these tests does not require the discarded key or a live identity provider.

Independent review found and resolved a legacy account_proof regression: direct callers again need no ambient Config. A new test ran red against the candidate and green after constructing its minimal storage/clock service. All nine legacy tests independently pass ASan; the four-field legacy proof shape remains unchanged.
