package auth_core
import "core:mem"
import "core:testing"

Apple_Test :: struct {
	now:     i64,
	advance: bool,
	calls:   int,
}
apple_test_clock :: proc(data: rawptr) -> i64 {
	return (cast(^Apple_Test)data).now
}
apple_test_http :: proc(data: rawptr, input: HTTP_Request, _: mem.Allocator) -> (int, []u8, bool) {
	state := cast(^Apple_Test)data
	state.calls += 1
	assert(input.url == APPLE_KEYS_URL)

	if state.advance {
		state.now = 1_700_000_005
	}

	return 200, transmute([]u8)string(#load("../../tests/core/testdata/apple_jwks.json")), true
}
@(test)
apple_signed_token_expiring_during_jwks_fetch_is_rejected :: proc(t: ^testing.T) {
	for delayed in ([?]bool{false, true}) {
		state := Apple_Test {
			now     = 1_700_000_000,
			advance = delayed,
		}

		config := Config{}
		config.providers[.Apple].client_id = "fixture-client"
		service := Service {
			config = &config,
			http = {data = &state, exchange = apple_test_http},
			clock = {data = &state, now_unix = apple_test_clock},
		}

		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena)
		defer mem.dynamic_arena_destroy(&arena)
		identity, ok := apple_identity(
			&service,
			{allocator = mem.dynamic_arena_allocator(&arena)},
			transmute([]u8)string(#load("../../tests/core/testdata/apple_token.json")),
			token_hash("fixture-cookie", mem.dynamic_arena_allocator(&arena)),
		)
		testing.expect_value(t, ok, !delayed)
		testing.expect_value(t, state.calls, 1)

		if ok {
			testing.expect(t, identity.subject == "fixture-subject" && identity.verified)
		}
	}
}
