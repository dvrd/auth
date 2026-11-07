# Auth identity at the Saba boundary

`handler` and `handle` continue to identify clients by the socket peer. Forwarding
headers have no effect by default. A host can explicitly opt into a resolver:

```odin
range, valid := host.parse_proxy_range("10.42.0.0/16")
assert(valid)
policy := host.Trusted_Proxy_Policy{ranges={range}}
resolver, ready := host.trusted_proxy_resolver(&policy)
assert(ready)
adapter := host.Adapter{service=&service, identity=resolver}
server.serve({handler=host.adapter_handler, handler_data=&adapter, port=8080})
```

The application owns Service, Adapter, policy, range storage and callback data at
stable addresses until serving and all synchronous handlers finish. Publish them
once and keep configuration immutable during requests. `Identity_Resolver.resolve`
is an injectable synchronous host callback receiving the actual peer address and
borrowed header list. It returns a value address, retaining no request data. Custom
callbacks must be bounded, concurrency-safe and implement their own trust policy.
False or a nil address produces 400 before authentication/admission. A nil callback
uses the peer. Mixed apps can call `handle_with_identity` directly. The legacy
`shared:auth` convenience host retains its socket-peer behavior.

## Supported proxy policy

The built-in resolver reads only `X-Forwarded-For`, with these explicit rules:

- The socket peer must be within a configured CIDR before any header is trusted.
  Direct/untrusted peers ignore all forwarding input, including malformed values.
- All XFF field lines, matched case-insensitively, form one ordered list. Starting
  with the socket peer, walk the list right to left only while the current address
  is trusted. The first untrusted address is the identity. Untrusted prefixes to
  its left cannot choose another identity. If every hop is trusted, use the
  leftmost address. Missing XFF uses the socket peer.
- Only bare dotted decimal IPv4 and IPv6 literals are supported. IPv4 requires
  four decimal octets, without leading zeros. Reject hostnames, brackets, ports,
  zone IDs, quotes, obfuscated identifiers and empty elements. Whitespace is only
  permitted around a list element. IPv4-mapped IPv6 is canonicalized to IPv4, and
  equivalent IPv6 spellings share the same limiter identity.
- Parse the whole list before selection. Malformed/oversized XFF from trusted
  peers fails closed with 400, including malformed untrusted prefixes; never
  fall back to a header fragment. `Forwarded`, `X-Real-IP`, forwarded protocol
  and forwarded host have no effect. No automatic header precedence or hostname
  lookup is performed.
- Hard ceilings: 64 trusted ranges, 32 forwarded addresses, 2048 aggregate XFF
  value bytes and 128 request fields. `max_hops` and `max_bytes` may lower their
  respective ceilings; zero selects the ceiling. Exact limits are accepted.
  Invalid policy is rejected by `trusted_proxy_resolver`; direct construction of
  invalid policy also fails closed on resolution. CIDR parsing accepts explicit
  `/0` through `/32` or `/128`; mapped IPv6 CIDRs require `/96` or narrower and
  convert to the equivalent IPv4 prefix. An empty range list trusts no proxies.

Configure only proxies you control and configure them to replace or append the
actual connecting client to XFF. Broad ranges such as `/0` delegate identity
selection to every caller in that family. Trust is about who may assert the next
hop, rather than whether an address looks private. These semantics follow the
right-to-left trust boundary documented by [NGINX realip](https://nginx.org/en/docs/http/ngx_http_realip_module.html)
and [Apache remoteip](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html);
this implementation deliberately accepts a narrower literal-only input format.

## Process-local rate limits

Budgets belong to a stable `auth.Config`, shared by Services using that Config:
200 mutations/OAuth requests per minute globally, 30 per resolved identity and
10 credential/email attempts per account. Admission occurs before body decoding,
so malformed mutations consume global/identity quotas. Changing identity does
not bypass the Config-wide global quota. Limits are independent across Config
instances, processes and replicas; deployment-wide limiting requires a separate
host/distributed admission layer. No distributed backend is installed here.

The limiter has exactly 1024 total buckets shared by global, identity and account
keys. Active buckets are never evicted. Once all slots are active, new keys fail
closed (HTTP 429 with Retry-After), and exhausted keys continue to fail. Expired
buckets become reusable after the one-minute window; teardown/restart also resets
local state. Identity parsing uses fixed stack storage with no allocation, DNS,
workers or retained request views. Config/limiter storage remains host-owned.

## Verification

From `shared/`, using a matching Odin compiler:

```sh
../odin test auth/saba -warnings-as-errors -sanitize:address -out:/tmp/auth-proxy-tests
../odin test auth/core -warnings-as-errors -sanitize:address -out:/tmp/auth-core-tests
python3 auth/saba/tests/proxy_identity.py --odin "$PWD/../odin" --sanitize address
python3 auth/saba/tests/wire.py --odin "$PWD/../odin" --report /tmp/auth-wire.json
```

The owned loopback harness checks the real per-peer quota across distinct socket
connections, default/untrusted spoof rejection, multiple proxy hops and repeated
headers, IPv6 and mapped IPv4 identity aliases, malformed input and caps. Pure
parser/range tests run with panic allocators. Existing core tests fill all 1024
buckets, verify no active eviction and verify recovery after expiry. No external
provider call, distributed quota behavior or Mesa deployment is implied.
