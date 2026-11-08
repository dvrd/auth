# Resource budgets for optional auth adapters

Core Service, Store, Config, HTTP use cases and password hashing are unchanged.
Select Saba's resource configuration and the optional auth/offload adapter for
bounded request-owned work. The Saba operation scope includes its connection and
server/application ancestors; global counters can span multiple configured lanes
and servers through an explicitly shared parent. No hidden process singleton or
extra executor is created.

The adapter allocates its job record and request/result arena through an independent
core:mem/budget Binding at that operation scope. Both arena backing allocators are
charged, including pointer tables and full requested backing/header/alignment. The
job retains its standalone Request_Context; it stores no Task, Connection, server
runtime, socket or request arena pointer. Owner-side result copying charges the
real temporary overlap before releasing the job. Scope closure blocks new backing
admission but does not refund existing memory or roll back running side effects.

The offload pool owns one job credit through queue, execution, retained result and
physical data/notification cleanup. Cancelling a non-interruptible job or destroying
its HTTP owner does not refund that credit or its bytes. Per-call implicit/temporary
allocations use charged backing too. A job's Binding and scope nodes survive until
all of their allocation owners retire; joining dependencies remains explicit.

Before submission, managed allocation pressure returns503 and closes the connection.
Legacy unscoped hosts retain their previous unmanaged500 allocation-failure behavior.
Saba can emit its rejection head without a successful arena allocation. Existing
worker/slot metadata, host caches, C/OS internal memory and caller-owned trust roots
are distinct from managed requested backing; this is not process RSS accounting.

The native auth/surf port recognizes a direct managed allocator or a known
Dynamic_Arena whose block, used/unused pointer-table and out-band allocators all
share one managed default scope. It supplies that scope and the explicit covered-
allocator annotation to Surf, avoiding duplicate global byte charges. Hosts must
keep that arena/Binding live throughout the synchronous port call and must not
externally rebind its private backing allocations. A scope reference does not
extend arena lifetime. An unrelated configured adapter scope rejects before IO.
Unknown aggregating allocators require the host's explicit Surf coverage contract.

Surf accounts the actual TLS flight/verification work, response storage and active
transport through its managed call context. The auth port still enforces HTTPS,
no redirects, the existing trust profile and64KiB returned-body boundary. It copies
its result before destroying Surf's owner. Covered arena allocations remain charged
until their real arena destruction, not merely until response_destroy returns.
No external provider, real credential or production callback is used by validation.

Validation and exact boundaries: [RESULTS122](RESULTS122.md). Full application
migration, async provider transport, global host caches and external-platform
certification remain separate work.
