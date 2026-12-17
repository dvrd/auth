package auth_core_test

import "base:runtime"
import "core:bytes"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import "shared:async"
import auth "shared:auth/core"
import conformance "shared:auth/conformance"
import "shared:surf"

Apple :: struct {
	now:   i64,
	late:  bool,
	calls: int,
}

@(test)
apple_signed_token_expiring_during_jwks_fetch_is_rejected :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	for late in ([?]bool{false, true}) {
		state := Apple{1_700_000_000, late, 0}
		provider: conformance.Fake_Provider
		conformance.fake_provider_start(&provider, proc(data: rawptr, request: ^async.HTTP_Received_Request) -> async.HTTP_Response {
			state := cast(^Apple)data
			state.calls += 1

			if request.path != "/auth/keys" || request.method != .GET {
				return {status = .Not_Found}
			}
			if state.late {
				sync.atomic_store(&state.now, 1_700_000_005)
			}
			return {status = .OK, body = #load("testdata/apple_jwks.json")}
		}, &state)
		defer conformance.fake_provider_stop(&provider)

		config: auth.Config
		config.providers[.Apple].client_id = "fixture-client"
		service := auth.Service {
			config = &config,
			surf_config = conformance.fake_provider_config(&provider),
			provider_test_origin = conformance.fake_provider_origin(&provider),
			clock = {data = &state, now_unix = proc(data: rawptr) -> i64 {return sync.atomic_load(&(cast(^Apple)data).now)}},
		}
		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena)
		defer mem.dynamic_arena_destroy(&arena)
		allocator := mem.dynamic_arena_allocator(&arena)
		identity, ok := auth.apple_identity(
			&service,
			{allocator = allocator},
			#load("testdata/apple_token.json"),
			auth.token_hash("fixture-cookie", allocator),
		)
		testing.expect_value(t, ok, !late)
		testing.expect_value(t, state.calls, 1)

		if ok {
			testing.expect(t, identity.subject == "fixture-subject" && identity.verified)
		}
	}
}

Echo :: struct {
	calls: int,
	reply: []u8,
	seen:  struct {
		path, query, content_type, accept, authorization, user_agent, body: string,
	},
}

echo_answer :: proc(data: rawptr, request: ^async.HTTP_Received_Request) -> async.HTTP_Response {
	echo := cast(^Echo)data
	echo.calls += 1
	echo.seen.path = strings.clone(request.path, runtime.heap_allocator())
	echo.seen.query = strings.clone(request.query, runtime.heap_allocator())
	echo.seen.body = strings.clone(string(request.body), runtime.heap_allocator())

	for header in request.headers {
		if strings.equal_fold(header.name, "Content-Type") {
			echo.seen.content_type = strings.clone(header.value, runtime.heap_allocator())
		} else if strings.equal_fold(header.name, "Accept") {
			echo.seen.accept = strings.clone(header.value, runtime.heap_allocator())
		} else if strings.equal_fold(header.name, "User-Agent") {
			echo.seen.user_agent = strings.clone(header.value, runtime.heap_allocator())
		} else if strings.equal_fold(header.name, "Authorization") {
			echo.seen.authorization = strings.clone(header.value, runtime.heap_allocator())
		}
	}

	if request.path == "/elsewhere" {
		return {status = .Found, headers = {{"Location", "/token"}}}
	}
	return {status = .Created, body = echo.reply}
}

echo_clear :: proc(echo: ^Echo) {
	for text in ([]string{echo.seen.path, echo.seen.query, echo.seen.content_type, echo.seen.accept, echo.seen.authorization, echo.seen.user_agent, echo.seen.body}) {
		delete(text, runtime.heap_allocator())
	}
	echo.seen = {}
}

@(test)
provider_request_sends_its_fields_and_bounds_the_answer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	reply := make([]u8, auth.MAX_PROVIDER_BODY_BYTES + 1)
	defer delete(reply)
	echo := Echo{reply = reply[:auth.MAX_PROVIDER_BODY_BYTES]}
	provider: conformance.Fake_Provider
	conformance.fake_provider_start(&provider, echo_answer, &echo)
	defer conformance.fake_provider_stop(&provider)
	service := auth.Service {
		surf_config = conformance.fake_provider_config(&provider),
		provider_test_origin = conformance.fake_provider_origin(&provider),
	}
	call := auth.Call{allocator = context.temp_allocator}

	status, body, ok := auth.provider_request(
		&service,
		call,
		.POST,
		"https://provider.example/token?a=b",
		"text/plain",
		"application/json",
		"Bearer secret",
		transmute([]u8)string("code=1"),
	)
	testing.expect(t, ok && bytes.equal(body, echo.reply))
	testing.expect_value(t, status, async.HTTP_Status.Created)
	testing.expect_value(t, echo.seen.path, "/token")
	testing.expect_value(t, echo.seen.query, "a=b")
	testing.expect_value(t, echo.seen.content_type, "text/plain")
	testing.expect_value(t, echo.seen.accept, "application/json")
	testing.expect_value(t, echo.seen.authorization, "Bearer secret")
	testing.expect(t, echo.seen.user_agent != "", "GitHub refuses a request without a User-Agent")
	testing.expect_value(t, echo.seen.body, "code=1")
	echo_clear(&echo)

	// A redirect is an answer, never followed: the secret goes to one place.
	status, _, ok = auth.provider_request(&service, call, .GET, "https://provider.example/elsewhere", "", "", "Bearer secret", nil)
	testing.expect(t, ok && status == .Found && echo.calls == 2)
	echo_clear(&echo)

	echo.reply = reply
	_, body, ok = auth.provider_request(&service, call, .GET, "https://provider.example/token", "", "", "", nil)
	testing.expect(t, !ok && body == nil)
	echo_clear(&echo)

	// Refused before anything is sent.
	calls := echo.calls
	_, _, ok = auth.provider_request(&service, call, .GET, "https://provider.example/token", "", "", "Bearer injected\r\nHeader: value", nil)
	testing.expect(t, !ok)
	_, _, ok = auth.provider_request(&service, call, .PUT, "https://provider.example/token", "", "", "", nil)
	testing.expect(t, !ok)
	_, _, ok = auth.provider_request(&service, call, .GET, "http://provider.example/token", "", "", "", nil)
	testing.expect(t, !ok)
	testing.expect_value(t, echo.calls, calls)
}

@(test)
an_arena_has_a_scope_only_when_all_its_backing_shares_it :: proc(t: ^testing.T) {
	first, error := async.budget_create_root({bytes = 64 * 1024, streams = 1}, context.allocator)
	assert(error == .None)
	second, child := async.budget_create_child(first, {bytes = 64 * 1024, streams = 1})
	assert(child == .None)
	one, e1 := async.budget_binding_create(first)
	two, e2 := async.budget_binding_create(second)
	assert(e1 == nil && e2 == nil)
	defer {
		async.budget_binding_release(&one)
		async.budget_binding_release(&two)
		async.budget_release_scope(&second)
		async.budget_release_scope(&first)
	}

	scope, found := auth.allocator_scope(async.budget_allocator(one))
	testing.expect(t, found && async.budget_same_scope(scope, first))

	for arrays in ([]mem.Allocator{async.budget_allocator(one), async.budget_allocator(two)}) {
		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena, block_allocator = async.budget_allocator(one), array_allocator = arrays)
		defer mem.dynamic_arena_destroy(&arena)
		scope, found = auth.allocator_scope(mem.dynamic_arena_allocator(&arena))
		shared := arrays == async.budget_allocator(one)
		testing.expect(t, found == shared && (!shared || async.budget_same_scope(scope, first)))
	}

	_, found = auth.allocator_scope(context.allocator)
	testing.expect(t, !found)
}

// A host that set a budget for provider requests is not bypassed by a Call
// whose allocator charges another one: the request is refused, unsent.
@(test)
a_call_outside_the_configured_budget_is_refused :: proc(t: ^testing.T) {
	caller, e1 := async.budget_create_root({bytes = 65536, streams = 1})
	configured, e2 := async.budget_create_root({bytes = 65536, streams = 1})
	assert(e1 == .None && e2 == .None)
	binding, error := async.budget_binding_create(caller)
	assert(error == nil)
	service := auth.Service {
		surf_config = surf.Config {
			scope = configured,
			address_policy = proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
				panic("a refused request resolved its host")
			},
		},
	}
	status, body, ok := auth.provider_request(
		&service,
		{allocator = async.budget_allocator(binding)},
		.GET,
		"https://no-network.invalid/token",
		"",
		"",
		"",
		nil,
	)
	testing.expect(t, status == .None && body == nil && !ok)
	async.budget_binding_release(&binding)
	async.budget_release_scope(&caller)
	async.budget_release_scope(&configured)
}
