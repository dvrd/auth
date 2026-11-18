package auth

import "base:runtime"
import core "core"
import tls_api "core:crypto/tls"
import "core:crypto/x509"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import mapping "http"
import http "shared:http"
import db "shared:kakunou"
import server "shared:saba"
import surf "shared:surf"
import sqlite "sqlite"

HTTPS_BODY_LIMIT :: 64 * 1024
HTTPS_HEADER_LIMIT :: 8 * 1024

// Production uses nil client_data. These options also allow local TLS peers in tests.
HTTPS_Options :: struct {
	ca_file:            string,
	connect_timeout_ms: int,
	timeout_ms:         int,
}

// Surf owns framing and certificate validation. Setup and the full exchange have
// separate deadlines. Redirects and proxies stay off. One attempt: a failed or
// unknown write is not replayed. The body borrows context.temp_allocator.
// A completed response, including non-2xx, is ok.
https_exchange :: proc(
	data: rawptr,
	method, url, content_type, accept, authorization: string,
	body: []byte,
) -> (
	status: int,
	response: []byte,
	ok: bool,
) {
	if method != "GET" && method != "POST" {
		return
	}
	if !strings.has_prefix(url, "https://") || len(body) > HTTPS_BODY_LIMIT {
		return
	}
	for value in ([]string{url, content_type, accept, authorization}) {
		if header_injection(value) {
			return
		}
	}
	options: HTTPS_Options
	if data != nil {
		options = (cast(^HTTPS_Options)data)^
	}
	if options.connect_timeout_ms == 0 {
		options.connect_timeout_ms = 5_000
	}
	if options.timeout_ms == 0 {
		options.timeout_ms = 10_000
	}
	limit := int(max(i64) / i64(time.Millisecond))
	if options.connect_timeout_ms < 0 ||
	   options.timeout_ms < 0 ||
	   options.connect_timeout_ms > limit ||
	   options.timeout_ms > limit {
		return
	}
	if header_injection(options.ca_file) {
		return
	}

	platform: [1]^x509.Certificate
	roots := platform[:0]
	pool: ^tls_api.Root_Pool
	defer if pool != nil {
		tls_api.root_pool_destroy(pool)
		free(pool)
	}
	if options.ca_file != "" {
		allocated, pool_error := new(tls_api.Root_Pool)
		if pool_error != nil || allocated == nil {
			return
		}
		pool = allocated
		if tls_api.root_pool_load_file(pool, options.ca_file).kind != .None {
			return
		}
		roots = pool.roots[:pool.count]
	}
	headers: [3]http.Header
	count := 0
	for field in ([]http.Header {
			{"Content-Type", content_type},
			{"Accept", accept},
			{"Authorization", authorization},
		}) {
		if field.value == "" {
			continue
		}
		headers[count] = field
		count += 1
	}
	// GET must not append a body after the header block.
	payload := body if method == "POST" else nil
	call, error := surf.execute(
		{method = .POST if method == "POST" else .GET, url = url, headers = headers[:count], body = payload},
		{
			tls = {root_cas = roots},
			max_body_size = HTTPS_BODY_LIMIT,
			max_redirects = 0,
			timeout = time.Duration(options.timeout_ms) * time.Millisecond,
			setup_timeout = time.Duration(options.connect_timeout_ms) * time.Millisecond,
			allow_http = false,
		},
		context.allocator,
	)
	defer surf.response_destroy(&call)
	if error.kind != .None || len(call.header_storage) > HTTPS_HEADER_LIMIT || len(call.body) > HTTPS_BODY_LIMIT {
		return
	}
	copied, copy_error := make([]byte, len(call.body), context.temp_allocator)
	if copy_error != nil {
		return
	}
	copy(copied, call.body)
	return call.status, copied, true
}

header_injection :: proc(value: string) -> bool {
	return strings.index_any(value, "\r\n\x00") >= 0
}

legacy_clock :: proc(_: rawptr) -> i64 {
	return sqlite.unix_now()
}

legacy_call :: proc(allocator: mem.Allocator) -> core.Call {
	return {allocator = allocator, peer_identity = "legacy-helper", now_unix = sqlite.unix_now(), now_tick = time.tick_now()}
}

// The returned service is already validated; an invalid one rejects every request.
legacy_service :: proc(database: ^db.SQLite_DB, config: ^Config) -> core.Service {
	service := core.Service {
		config = config,
		store = sqlite.store(database),
		clock = {now_unix = legacy_clock},
		mail = {data = config.mail_data, send = config.mailer},
		http = {data = config, exchange = legacy_exchange},
	}
	core.service_init(&service)

	return service
}

// Config.client returns its body in context.temp_allocator; point that at the
// request allocator the core service asked for.
legacy_exchange :: proc(data: rawptr, input: core.HTTP_Request, allocator: mem.Allocator) -> (int, []byte, bool) {
	config := cast(^Config)data
	if config == nil || config.client == nil {
		return 0, nil, false
	}
	context.temp_allocator = allocator

	return config.client(
		config.client_data,
		input.method,
		input.url,
		input.content_type,
		input.accept,
		input.authorization,
		input.body,
	)
}

legacy_handle :: proc(conn: ^server.Connection, request: ^server.Request, config: ^Config) -> server.Response {
	if conn == nil || request == nil || config == nil || conn.database == nil {
		return {status = .Internal_Server_Error}
	}

	// Forwarded headers are ignored: only the socket peer is trusted.
	peer, error := net.peer_endpoint(conn.socket)
	if error != .None {
		return {status = .Internal_Server_Error}
	}
	buffer: [128]u8
	call := legacy_call(request.allocator)
	call.peer_identity = fmt.bprintf(buffer[:], "%v", peer.address)
	service := legacy_service(conn.database, config)
	mapped := mapping.Request {
		allocator          = request.allocator,
		method             = request.method,
		path               = request.path,
		query              = request.query,
		headers            = request.headers,
		body               = request.body,
		has_content_length = request.has_content_length || request.chunked,
	}

	response := mapping.handle(&service, call, &mapped)
	if mapped.route.pattern != "" {
		request.route = mapped.route.pattern
	}

	return {status = response.status, headers = response.headers, body = response.body}
}

// Matching publishes the route's path parameters on the request.
handles :: proc(request: ^server.Request) -> bool {
	if request == nil {
		return false
	}

	for route in mapping.ROUTES {
		if server.match_route(request, route.method, route.pattern) {
			return true
		}
	}

	return false
}

// Config comes from context.user_ptr. Responses that carry no cache policy,
// including bare failures, are marked uncacheable.
handle :: proc(conn: ^server.Connection, request: ^server.Request) -> server.Response {
	response := legacy_handle(conn, request, cast(^Config)context.user_ptr)
	if request == nil {
		return response
	}

	for header in response.headers {
		if strings.equal_fold(header.name, "Cache-Control") {
			return response
		}
	}

	headers := make([]server.Header, len(response.headers) + 2, request.allocator)
	copy(headers, response.headers)
	headers[len(response.headers)] = {"Cache-Control", "no-store"}
	headers[len(response.headers) + 1] = {"Pragma", "no-cache"}
	response.headers = headers

	return response
}

Maintenance :: struct {
	database:      ^db.SQLite_DB,
	worker:        ^thread.Thread,
	logger:        log.Logger,
	stopped:       bool,
	extra_cleanup: proc(database: ^db.SQLite_DB, now: i64) -> db.Database_Error,
}

start_maintenance :: proc(state: ^Maintenance) -> bool {
	state.logger = context.logger
	state.worker = thread.create_and_start_with_data(state, maintenance_worker, runtime.default_context())

	return state.worker != nil
}

stop_maintenance :: proc(state: ^Maintenance) {
	sync.atomic_store(&state.stopped, true)

	if state.worker != nil {
		thread.destroy(state.worker)
		state.worker = nil
	}
}

maintenance_worker :: proc(data: rawptr) {
	state := cast(^Maintenance)data
	context.logger = state.logger
	next := time.tick_now()

	for !sync.atomic_load(&state.stopped) {
		if time.tick_diff(time.tick_now(), next) <= 0 {
			arena: mem.Dynamic_Arena
			mem.dynamic_arena_init(&arena)
			previous := context.temp_allocator
			context.temp_allocator = mem.dynamic_arena_allocator(&arena)
			outcome := sqlite.cleanup_expired(state.database, sqlite.unix_now())
			if outcome.kind == .Failed {
				db.log_error(outcome.err, "Could not clean expired auth records")
			}

			if state.extra_cleanup != nil {
				if error := state.extra_cleanup(state.database, sqlite.unix_now()); error.kind != .None {
					db.log_error(error, "Could not clean expired application invitations")
				}
			}

			context.temp_allocator = previous
			mem.dynamic_arena_destroy(&arena)
			next = time.tick_add(time.tick_now(), time.Minute)
		}

		time.sleep(100 * time.Millisecond)
	}
}
