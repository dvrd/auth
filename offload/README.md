# Bounded auth work for Saba

Import `shared:auth/offload` explicitly. Existing `auth/core`, synchronous
`auth/saba`, and convenience handlers keep their signatures and behavior.
The adapter uses the bounded `async/offload` pool and Saba's pre-header deferred
response. It creates no thread for a request or connection.

Configure stable pools before serving, then pass a stable `Adapter` as handler
state. Each pool has fixed workers and retained-job capacity; completed but
unclaimed results consume capacity too. Admission rejects immediately with 503
when full or stopped. Missing lanes fail closed with 503. Failed jobs produce
500; deadline expiry produces 408 and closes the connection. Normal HTTP mapping
and its response headers/statuses remain authoritative after successful work.

The `password` lane runs signup, login, account/password/email mutations, identity
unlink and email redemption. The `provider` lane runs OAuth authorization,
callback/token/link operations and email requests that may call Mail.send. Other
routes use `database`. Use separate pools to isolate these classes, or explicitly
share a pool when that is the desired host policy. A whole use case runs once on
its selected lane, including synchronous Store, Mail and HTTP port calls; there
is no nested submission or cross-lane transaction. Signup/email changes can also
send mail on their existing password lane. This is bounded isolation by use case,
not independent scheduling of each internal operation.

Resolve socket/trusted-proxy identity on the connection owner. The job copies
method, path, query, every header name/value, body and canonical identity into
its own heap-backed arena. It retains only the standalone Request_Context.
It never retains a Request, Connection, request allocator, Task, runtime, or
socket pointer. On success, the owner copies response headers/strings/body into
the live request arena before releasing the job. Late results are discarded.

The worker samples a fresh clock/tick before calling the unchanged HTTP mapper
and explicit Service. Existing admission, identity quotas, password verification,
single-use state and fresh transactional authorization checks remain in force.
Queue rejection is a transport overload response and performs no auth use case.
PBKDF2-SHA256 remains at 600,000 iterations, with the original salt/digest sizes.

Cancellation prevents queued work from starting when observed before dispatch.
A running non-interruptible service call can finish and commit side effects after
its client disconnects. Cancellation is not transaction rollback. Results are
never replayed or automatically retried. Saba detaches the independently retained
wake target before request/task/runtime retirement; the worker keeps its copied
inputs until it returns. Shutdown of serving does not wait for these jobs.

The host keeps Service, Config, Store/DB, Mail, HTTP, Clock and all callback data
alive until pools are shut down/joined and every job/lease retires. Config contains
mutexes and must not be copied after use. Ports must support concurrent calls;
Clock is pure, bounded and non-reentrant. Join/destroy pools outside connection
workers and before closing their dependencies. The adapter's optional identity
resolver is bounded and runs only on the connection owner.

Saba's deferred timeout caps waiting even when handler_timeout is zero; a nonzero
request deadline also caps it. Waiting monitors peer close while retaining at
most the normal header limit of pipelined input. Managed Saba requests now carry
operation/connection/global byte, stream and
job limits; see [resource budgets](../RESOURCE_BUDGETS.md). Native asynchronous
provider transport and universal process-memory accounting remain separate work.

See [validation](../RESULTS91.md) and the reproducible owned wire fixture in
`tests/wire.py`. Tests use synthetic provider/mail ports and owned local SQLite;
no live provider, credential, deployment, or full application migration is claimed.


Managed requests give the job an independent charged allocator Binding. Its own
record and both Dynamic_Arena backing allocators use that Binding; actual heap
backing remains charged after connection/runtime retirement until the job drops.
The shared offload pool accounts one queued/running/held job through physical
cleanup. Allocation pressure before submission produces503 without changing the
Service/Store transaction or quota policy. Legacy unscoped host requests retain
the previous unmanaged allocation behavior.
