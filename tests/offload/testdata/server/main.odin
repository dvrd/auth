package main

import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:sync"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/budget"
import auth "shared:auth/core"
import adapter "shared:auth/offload"
import host "shared:auth/saba"
import sqlite "shared:auth/sqlite"
import db "shared:kakunou"
import server "shared:saba/core"

State :: struct {
	resources:                    budget.Scope,
	resource_tracker:             mem.Tracking_Allocator,
	mail_release:                 sync.Sema,
	mail_hold:                    bool,
	mail_calls:                   int,
	original_store:               auth.Store,
	ops:                          auth.Store_Ops,
	late_release:                 sync.Sema,
	late_entered, late_finished:  int,
	provider_release:             sync.Sema,
	provider_calls:               int,
	adapter:                      adapter.Adapter,
	password, database, provider: async.Offload_Pool,
	control:                      server.Server_Control,
	result:                       bool,
}
route :: proc(p: rawptr, conn: ^server.Connection, request: ^server.Request) -> server.Response {
	state := cast(^State)p
	if response, handled := mail_route(state, request); handled {
		return response
	}

	if request.path == "/late-release" {
		sync.post(&state.late_release)
		return {status = .OK}
	}

	if request.path == "/late-stats" {
		s := async.offload_stats(&state.password)
		entered := sync.atomic_load(&state.late_entered)
		finished := sync.atomic_load(&state.late_finished)
		body := fmt.aprintf("%d %d %d %d", entered, finished, s.running, s.retained, allocator = request.allocator)
		return {status = .OK, body = transmute([]u8)body}
	}

	if request.path == "/provider-release" {
		for _ in 0 ..< 4 {
			sync.post(&state.provider_release)
		}
		return {status = .OK}
	}

	if request.path == "/provider-stats" {
		s := async.offload_stats(&state.provider)
		calls := sync.atomic_load(&state.provider_calls)
		body := fmt.aprintf("%d %d %d %d", s.running, s.queued, s.retained, calls, allocator = request.allocator)
		return {status = .OK, body = transmute([]u8)body}
	}

	if request.path == "/cheap" {
		return {status = .OK, body = transmute([]u8)string("cheap")}
	}

	if request.path == "/stats" {
		s := async.offload_stats(&state.password)
		body := fmt.aprintf("%d %d %d", s.running, s.queued, s.retained, allocator = request.allocator)
		return {status = .OK, body = transmute([]u8)body}
	}

	local := state.adapter
	if request.query == "lifetime=deadline" {
		local.timeout = 80 * time.Millisecond
	}
	response := adapter.handler(&local, conn, request)

	if request.query == "lifetime=peer" || request.query == "lifetime=deadline" || request.query == "lifetime=stop" {
		request.route = "/late-auth"
	}

	return response
}
serve :: proc(state: ^State) {
	state.result = server.serve(
		{
			port = 0,
			workers = 1,
			max_connections = 32,
			initial_connections = 2,
			handler = route,
			handler_data = state,
			control = &state.control,
			resources = {parent = state.resources},
			observability = {data = state, on_complete = observe},
			timeouts = {response = 30 * time.Second},
			keep_alive = {enabled = true, max_requests = 64, idle_timeout = 30 * time.Second},
		},
	)
}
main :: proc() {
	database: ^db.SQLite_DB
	assert(db.open(&database, ":memory:").kind == .None)
	defer db.close(database)
	assert(sqlite.init_schema(database).kind == .None)
	config := auth.Config {
		development   = true,
		public_origin = "http://localhost:8080",
	}

	service := auth.Service {
		config = &config,
		store  = sqlite.store(database),
		clock  = host.system_clock(),
	}
	assert(auth.service_init(&service))

	state: State
	mem.tracking_allocator_init(&state.resource_tracker, rt.heap_allocator(), rt.heap_allocator())
	application, created := budget.create_root(
		{bytes = 256 * mem.Megabyte, streams = 128, jobs = 128},
		mem.tracking_allocator(&state.resource_tracker),
	)
	assert(created == .None)
	state.resources = application
	configure(&state, &service, &config)
	// Every worker is joined before main returns: nothing reads this frame afterwards.
	defer fixture = nil
	assert(async.offload_init(&state.password, {workers = 2, capacity = 4}) == .None)
	assert(async.offload_init(&state.database, {workers = 1, capacity = 8}) == .None)
	assert(async.offload_init(&state.provider, {workers = 1, capacity = 2}) == .None)
	state.adapter = {
		service  = &service,
		password = &state.password,
		database = &state.database,
		provider = &state.provider,
		timeout  = 30 * time.Second,
	}

	worker := thread.create_and_start_with_poly_data(&state, serve)
	assert(worker != nil)

	for _ in 0 ..< 5000 {
		endpoint, ready := server.server_endpoint(&state.control)

		if ready {
			fmt.printf("ready %d\n", endpoint.port)
			os.flush(os.stdout)
			break
		}

		time.sleep(time.Millisecond)
	}

	_, ready := server.server_endpoint(&state.control)
	assert(ready)
	command: [1]u8
	os.read(os.stdin, command[:])
	server.stop_server(&state.control)
	thread.join(worker)
	thread.destroy(worker)
	assert(state.result)
	view, observed := budget.snapshot(state.resources)
	assert(observed == .None)
	assert(view.used.jobs == 1 && view.used.running == 1 && view.used.bytes > 0)
	fmt.printf("retired %d\n", sync.atomic_load(&state.late_finished))
	os.flush(os.stdout)
	os.read(os.stdin, command[:])
	sync.post(&state.late_release)
	lanes := []^async.Offload_Pool{&state.password, &state.database, &state.provider}

	for lane in lanes {
		async.offload_shutdown(lane)
		assert(async.offload_join(lane) == .None)
		assert(async.offload_destroy(lane) == .None)
	}

	view, observed = budget.snapshot(state.resources)
	assert(observed == .None)
	assert(view.used == (budget.Usage{}) && view.scope_nodes == 1)
	budget.release_scope(&state.resources)
	assert(state.resource_tracker.current_memory_allocated == 0 && len(state.resource_tracker.bad_free_array) == 0)
	mem.tracking_allocator_destroy(&state.resource_tracker)
	row, found, outcome := service.store.ops.find_account_by_email(
		service.store.data,
		{allocator = context.temp_allocator, clock = service.clock},
		"wire@example.test",
	)
	assert(found && outcome.kind == .Ok)
	fmt.printf("hash %s\nstopped\n", row.password_hash)
	os.flush(os.stdout)
}

// Test-owned Google HTTP port; no external request or real credentials. The
// token callback deliberately remains non-interruptible until the host releases
// it, then the real service decodes identity and commits via the SQLite Store.
provider_http :: proc(p: rawptr, request: auth.HTTP_Request, _: mem.Allocator) -> (int, []u8, bool) {
	state := cast(^State)p
	sync.atomic_add(&state.provider_calls, 1)

	if request.url == auth.PROVIDERS[.Google].token_url {
		assert(sync.sema_wait_with_timeout(&state.provider_release, 10 * time.Second))
		return 200, transmute([]u8)string(`{"access_token":"owned-fixture"}`), true
	}

	assert(request.url == "https://www.googleapis.com/oauth2/v3/userinfo")

	return 200,
		transmute([]u8)string(`{"sub":"offload-subject","email":"provider@example.test","email_verified":true}`),
		true
}

// This test-owned wrapper performs an actual SQLite read before holding the
// independent job snapshot across connection/runtime retirement. No DB lock is
// held at the barrier. All other semantic operations use the original Store.
fixture: ^State
late_find :: proc(
	p: rawptr,
	scope: auth.Store_Context,
	email: string,
) -> (
	auth.Account_Row,
	bool,
	auth.Store_Outcome,
) {
	row, found, outcome := fixture.original_store.ops.find_account_by_email(p, scope, email)
	if email == "late@example.test" {
		sync.atomic_add(&fixture.late_entered, 1)
		assert(sync.sema_wait_with_timeout(&fixture.late_release, 10 * time.Second))
		assert(email == "late@example.test") // Read after original request storage is freed.
	}
	return row, found, outcome
}
observe :: proc(p: rawptr, event: ^server.Request_Event) {
	if event.route == "/late-auth" {
		sync.atomic_add(&(cast(^State)p).late_finished, 1)
	}
}

configure :: proc(state: ^State, service: ^auth.Service, config: ^auth.Config) {
	fixture = state
	state.original_store = service.store
	state.ops = service.store.ops^
	state.ops.find_account_by_email = late_find
	service.store.ops = &state.ops
	config.client_id, config.redirect_count = "fixture-client", 1
	config.redirect_uris[0] = "https://client.example/callback"
	config.providers[.Google] = {
		client_id     = "fixture-google",
		client_secret = "fixture-secret",
	}

	service.mail = {
		data = state,
		send = mail_send,
	}

	service.http = {
		data     = state,
		exchange = provider_http,
	}

	for cookie in ([]string{"offload-a", "offload-b", "offload-c"}) {
		hash := auth.token_hash(cookie, context.temp_allocator)
		scope := auth.Store_Context {
			allocator = context.temp_allocator,
			clock     = service.clock,
		}

		input := auth.Save_Transaction_Input {
			state_hash     = hash,
			client_state   = "fixture-state",
			redirect_uri   = config.redirect_uris[0],
			code_challenge = "fixture-challenge",
			provider       = "google",
			verifier       = "fixture-verifier",
			expires_at     = service.clock.now_unix(nil) + 600,
		}

		assert(service.store.ops.save_transaction(service.store.data, scope, input).kind == .Ok)
	}
}

mail_send :: proc(p: rawptr, recipient, subject, body: string) -> bool {
	state := cast(^State)p
	if !sync.atomic_load(&state.mail_hold) {
		return false
	}
	sync.atomic_add(&state.mail_calls, 1)
	assert(sync.sema_wait_with_timeout(&state.mail_release, 10 * time.Second))
	assert(recipient == "wire@example.test" && subject != "" && len(body) > 0)

	return true
}

mail_route :: proc(state: ^State, request: ^server.Request) -> (server.Response, bool) {
	if request.path == "/mail-hold" {
		sync.atomic_store(&state.mail_hold, true)
		return {status = .OK}, true
	}

	if request.path == "/mail-release" {
		for _ in 0 ..< 2 {
			sync.post(&state.mail_release)
		}
		return {status = .OK}, true
	}

	if request.path == "/mail-stats" {
		s := async.offload_stats(&state.provider)
		calls := sync.atomic_load(&state.mail_calls)
		body := fmt.aprintf("%d %d %d %d", s.running, s.queued, s.retained, calls, allocator = request.allocator)
		return {status = .OK, body = transmute([]u8)body}, true
	}

	return {}, false
}
