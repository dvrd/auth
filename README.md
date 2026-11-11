# Auth

Authentication use cases with explicit host dependencies and optional adapters.
Prefer `shared:auth/core`; see [explicit services and adapters](EXPLICIT_SERVICE.md).

For bounded synchronous work on Saba, select the optional
[`shared:auth/offload` adapter](offload/README.md).

Operation/connection/global limits for the optional adapters are described in
[resource budgets](RESOURCE_BUDGETS.md). Core Service/Store/crypto semantics stay
independent of these adapters.

The convenience `shared:auth` import retains the existing Saba/Kakunou facade.
Install this repository at `$(odin root)/shared/auth` and import `shared:auth`.
It has no application imports or dependency on application tables, pages, or assets.
The convenience import requires Odin and system SQLite. Its outbound HTTPS client
is Surf: verified TLS, no redirects or proxies, a 64 KiB body, and separate setup
and total deadlines. It does not link libcurl. Core imports none of Saba, SQLite,
curl or Surf. Import adapters explicitly to select their dependency closure.

## Legacy convenience integration

```odin
import auth "shared:auth"
import db "shared:kakunou"
import server "shared:saba"
```

The host application owns the database connection and configuration lifetime:

1. Load environment defaults with `server.load_environment_file` if desired.
2. Call `auth.load_config(development, port)` and validate it with
   `auth.config_error(&config)` before opening the database.
3. Call `auth.init_schema(database)` before applying application migrations.
4. Route requests recognized by `auth.handles(request)` to `auth.handle` with
   `context.user_ptr = &config`; restore the previous pointer afterward.
5. Start an `auth.Maintenance` worker if needed, and stop it before closing the
   database. Its optional `extra_cleanup` hook belongs to the application.

Keep Config at a stable address. Do not copy it after its mutexes and caches are
active. Database tables are shared with the host application; auth owns users,
accounts, identities, sessions, email tokens, and OAuth records only. Existing
schemas migrate transactionally without requiring application domain tables.

Environment settings are `AUTH_PUBLIC_ORIGIN`, `AUTH_CLIENT_ID`, and
`AUTH_REDIRECT_URIS`, plus `AUTH_{GOOGLE,APPLE,GITHUB,TWITTER}_CLIENT_ID` and matching
`_CLIENT_SECRET` values. Development defaults to `http://localhost:8080`, client
`web`, and `/oauth/callback`. Applications can override these settings or set
Config fields before validation. Production origins and provider callbacks require
HTTPS. Twitter public PKCE clients may omit their secret.

The public config endpoint advertises enabled providers and `/oauth/callback` as
the first-party callback. The application supplies the browser UI and the
`/verifyEmail`, `/magicLink`, `/resetPassword`, and `/confirmEmail` views expected
by generated account links. The package serves JSON and redirects, not UI assets.

The limiter uses socket peers rather than forwarded headers. Budgets are local to
one Config/process: 200 mutations/OAuth requests per minute globally, 30 per peer,
and 10 credential/email attempts per account. The explicit `shared:auth/saba` host
offers an [opt-in trusted-proxy resolver](saba/README.md); the legacy convenience
host keeps socket-peer identity. Multiple instances need separate deployment-wide
admission when quotas must be shared. Generic email responses do not
reveal account existence by status or body, but are not timing-independent.

## API and lifecycle

| Method and path | Behavior |
| --- | --- |
| `POST /accounts` | Password signup; sends verification when mail is available. |
| `POST /sessions` | Password login; sets HttpOnly session cookie. |
| `GET /session`, `DELETE /session` | Restore or idempotently end the current session. |
| `GET /sessions` | List up to 100 active sessions belonging to this account. |
| `DELETE /account/sessions/:id` | Revoke an owned session. |
| `DELETE /sessions` | Revoke all sessions and outstanding account links/codes. |
| `GET /account` | Current account and connected provider names. |
| `PATCH /account/password` | Change password with current-password confirmation. |
| `POST /account/email` | Confirm identity and send a link to the new address. |
| `DELETE /account` | Confirm identity and typed `DELETE`; delete account and dependent records. |
| `DELETE /account/identities/:provider` | Confirm identity and disconnect a provider; preserve the last login method. |
| `POST /email/verification`, `POST /email/verify` | Request/redeem verification. |
| `POST /magic-links`, `POST /magic-links/redeem` | Request/redeem passwordless login. |
| `POST /password/resets`, `POST /password/resets/redeem` | Request/redeem password recovery or provider-account password setup. |
| `POST /email/confirm` | Redeem an email-address change. |
| `GET /auth/config` | Public provider/client metadata. |
| `GET /oauth/authorize` | Start provider authorization. |
| `GET|POST /oauth/providers/:provider/callback` | Consume provider response. |
| `POST /oauth/token` | Redeem first-party authorization code with PKCE. |
| `POST /accounts/:id/identities` | Confirm a pending provider link. |

Paths above are relative to `/api/v1`. The legacy `GET|DELETE /sessions/:id`
endpoints continue to require that session's own token. Session listing never
exposes hashes or tokens. Session IDs in the new management endpoints are strings.

New passwords require 12 Unicode code points and at most 1,024 UTF-8 bytes. Existing
shorter passwords remain usable. Passwords use salted PBKDF2-SHA256 with 600,000
iterations; comparison is constant-time. Email addresses follow a shared bare
ASCII dot-atom policy and normalize to lowercase.

Sessions expire after 30 days, with a seven-day idle limit. Cookies are HttpOnly,
SameSite=Lax, Path=/, and Secure in production. Password/email changes, unlinking,
account deletion, and logout-all revoke all account sessions and pending links/codes.
Account mutations require the current password, or a provider-only session created
within five minutes. Mutation transactions recheck session validity and the
password snapshot to prevent concurrent revocation from regaining authority.

Email tokens contain 256 random bits; only SHA-256 hashes are stored. Tokens are
bound to account, address, and purpose, atomically consumed, and expire after
24 hours (verification), ten minutes (magic login), or 15 minutes (recovery/email
change). Resend cooldown is one minute. Auth links place tokens in URL fragments;
the UI removes the fragment and requires explicit POST submission. GET requests
never consume tokens. Mail scanners cannot redeem by fetching a link.

## External email delivery

Email delivery will be provided by a separate service. Auth retains
`Config.mailer: Mail_Client` and `Config.mail_data` as its delivery boundary:

```odin
Mail_Client :: proc(data: rawptr, recipient, subject, body: string) -> bool
```

The callback returns whether the external service accepted the message. No
transport is installed by default, and production startup does not require one.
Without an adapter, public configuration reports `email_enabled:false`, email
request endpoints return `503 email_unavailable`, and signup reports
`verification_sent:false`. Password and OAuth sign-in remain available; accounts
are never marked verified just because delivery is unavailable. Existing valid
links can still be redeemed.

A future integration can set the callback and its client data. Saba does not
provide mail transport, a queue, a separate mail database, or mail configuration.
The auth tests use an in-memory delivery adapter to verify single-use links
without sending messages externally.

## Development

From this repository:

```sh
odin check . -no-entry-point -warnings-as-errors
odin test tests -define:ODIN_TEST_THREADS=4 -warnings-as-errors
```

Standalone tests cover initialization without application tables, credentials,
PKCE, delivery adapters, token expiry/replay, and session revocation. Consumer
applications keep their integration tests, including browser, provider, and TLS
flows. No remote repository is configured by the local extraction.
