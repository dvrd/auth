# Explicit services and optional auth hosts — OKAMI-118

| Import | Responsibility |
| --- | --- |
| `shared:auth/core` | Typed synchronous use cases, configuration, crypto/provider logic and nineteen semantic Store operations |
| `shared:auth/sqlite` | Schema/migrations and atomic SQLite implementation of Store |
| `shared:auth/http` | Transport-independent mapping of the existing27 routes |
| `shared:auth/saba` | Optional Saba-core handler using an application-owned Service |
| `shared:auth/surf` | Optional native HTTP port with explicit Surf configuration |
| `shared:auth` | Compatibility facade, environment loading and legacy HTTPS bridge over Surf |

Core has no Saba, SQLite, curl or Surf import, implicit host state, environment
lookup, installed clock, network executor or background worker. Config validates
URLs through core:net helpers, and provider verification uses native RSA/JSON.
Core-only physical-copy build/link checking confirms the optional dependencies
are absent. Selecting adapters is an import choice; no runtime enabled flags
pretend to remove compiled dependencies.

## Host setup

```odin
import auth "shared:auth/core"
import sqlite "shared:auth/sqlite"
import host "shared:auth/saba"
import server "shared:saba/core"
import db "shared:kakunou"

run :: proc() -> bool {
    database: ^db.SQLite_DB
    if db.open(&database, "app.sqlite").kind != .None { return false }
    defer db.close(database)
    if sqlite.init_schema(database).kind != .None { return false }
    config := auth.Config {development=true, public_origin="http://localhost:8080"}
    service := auth.Service {
        config=&config, store=sqlite.store(database), clock=host.system_clock(),
    }
    return server.serve({port=8080, handler=host.handler, handler_data=&service})
}
```

The real core connection has no database field. The host owns database, Config,
Service, callback data and Store ops/data until requests finish. Config contains
mutexes/caches: keep it stable and never copy it after use. Service and its
published dependency pointers are stable/immutable during calls. Only internal
cache/limiter state changes under locks. Callback concurrency belongs to the host.

A mixed application can call `host.handles` and `host.handle(&app.service,...)`.
`host.handle_with_call` accepts a trusted explicit identity/time scope for other
hosts/tests. For opt-in proxy identity, use `host.Adapter` with an injected
`Identity_Resolver`; see [Saba identity policy](saba/README.md) for explicit CIDRs,
strict XFF parsing and lifetime rules. Default socket hosts ignore forwarding
headers and format peer IP into bounded stack storage.
No connection-wrapper allocation or per-request service allocation is needed.

Set `service.mail={data=...,send=...}` for mail. Nil mail disables email actions;
signup still succeeds with verification_sent=false. Configured OAuth providers
require an explicit HTTP port. `service_valid` requires all nineteen Store ops,
valid Config and a Clock, and fails before writes when a required op is missing.
Legacy Config.client/mailer fields are retained only for the compatibility bridge;
new use cases read Service.mail/http instead.

## Scope and ownership

A direct typed call supplies `auth.Call{allocator,peer_identity,now_unix,now_tick}`.
The allocator must be a request region/arena supporting bulk reset. Intermediates
and returned strings/rows borrow that region until reset; they are not separate
heap owners. No caller input or callback output may be retained beyond its
contract. Callback HTTP responses use the supplied request allocator. Core rejects returned
provider bodies over64KiB before parsing and rejects unsafe request metadata.
The host callback still owns bounding receive/temporary allocations before return;
this postcondition cannot undo an unbounded custom receive. Calls and
callbacks are synchronous. Side effects are not retried automatically, and a
failed result is not proof that an external mail/provider operation had no effect.

`admit_request` runs before HTTP body decoding, so malformed mutations consume
the same global/peer budget. Its marker is trusted one-request accounting metadata
bound to Service/peer/timestamps/strength. Never marshal, save or reuse it on a
later request. Read admission can upgrade once to mutation without double charge.
Rate limits remain process/Config local; this adds neither distributed admission
nor automatic proxy trust. Optional host policy is explicit; active limiter
buckets are bounded and not evicted.

`Call.now_unix` is admission metadata, not lasting authority. Service.clock is
read again after password/provider work. Atomic stores obtain fresh time after
acquiring their transaction lock, then recheck session/idle expiry, password
snapshot and optional provider-only proof.reauth_until. The five-minute provider
reauthentication boundary is inclusive, matching legacy behavior; later mutation
fails. Clock callbacks must be pure, bounded, synchronous and non-reentrant; they
must not call Store, mail or HTTP. Only Clock may run inside a transaction.

## Store contract and compatibility

Store operations express atomic account/session/email/OAuth changes, including
single-use state consumption, revocation and dependent writes. They must not be
implemented as independent CRUD calls. Failure must roll back partial writes and
return empty model/token outputs. `auth/conformance.verify_store` exercises all
nineteen operations against a fresh store; alternate backends must additionally
validate their concurrency/expiry/rollback semantics.

SQLite owns existing SQL bodies/schema/migration behavior in one package. Its
explicit adapter uses Store_Context.allocator for row allocation and rereads the
pure clock inside the actual transaction. Existing root/SQLite SQL call signatures
retain caller-supplied timestamps and the original four-field Account_Proof.
Wrappers convert it into the new core proof with reauth_until=0. New typed callers
receive the stronger explicit deadline proof; legacy helpers cannot invent that
missing deadline. All previous public root names and the eight legacy tests are
preserved. Root HTTP entry points use the shared typed mapper; legacy helper
wrappers and the old environment callback remain for source compatibility.

The legacy `Client` callback stays. `https_exchange` now calls Surf rather than
libcurl: HTTPS only, GET/POST, no redirects or proxies, at most 64 KiB, and
`HTTPS_Options` for a private CA plus setup and total deadlines. A completed
non-2xx is still success. The returned body borrows the temporary allocator.
Nothing is retried. The opt-in Surf adapter is unchanged: keep
`auth_surf.Adapter` stable and assign `service.http=auth_surf.client(&adapter)`.
It enforces the same HTTPS, GET/POST, no-redirect and 64 KiB bounds; a smaller
configured body limit still applies. It copies the response into the request
allocator before destroying Surf's owner. Trust roots and deadlines there are
explicit Surf Config. This does not certify TLS 1.2, credential refresh, or an
async client.

## Validation

Reproducible commands and results live in RESULTS118.md. Tests use in-memory
SQLite, fake time/mail/HTTP, synthetic OpenSSL-signed JWT/JWK fixtures and owned
loopback TLS/server peers. No real provider credentials or external requests are
needed. No throughput, RSS, Go/Tokio, Linux runtime or deployment claim is made.
