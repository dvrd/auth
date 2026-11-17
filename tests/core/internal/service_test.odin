package auth_core
import "core:fmt"
import "core:mem"
import "core:testing"
import "core:time"
TEST_STORE_OPS := Store_Ops {
	create_password_account = proc(
		_: rawptr,
		_: Store_Context,
		_: Create_Account_Input,
	) -> (
		i64,
		i64,
		Store_Outcome,
	) {return 0, 0, {kind = .Failed}},
	find_account_by_email = proc(
		_: rawptr,
		_: Store_Context,
		_: string,
	) -> (
		Account_Row,
		bool,
		Store_Outcome,
	) {return {}, false, {kind = .Failed}},
	find_account_by_id = proc(
		_: rawptr,
		_: Store_Context,
		_: i64,
	) -> (
		Account_Row,
		bool,
		Store_Outcome,
	) {return {}, false, {kind = .Failed}},
	account_providers = proc(
		_: rawptr,
		_: Store_Context,
		_: i64,
	) -> (
		[Provider]bool,
		Store_Outcome,
	) {return {}, {kind = .Failed}},
	mutate_account = proc(
		_: rawptr,
		_: Store_Context,
		_: Mutate_Account_Input,
	) -> Store_Outcome {return {kind = .Failed}},
	create_session = proc(
		_: rawptr,
		_: Store_Context,
		_: Create_Session_Input,
	) -> (
		Session_Record,
		string,
		Store_Outcome,
	) {return {}, "", {kind = .Failed}},
	find_session = proc(
		_: rawptr,
		_: Store_Context,
		_: Find_Session_Input,
	) -> (
		Session_Record,
		bool,
		Store_Outcome,
	) {return {}, false, {kind = .Failed}},
	delete_session = proc(
		_: rawptr,
		_: Store_Context,
		_: Delete_Session_Input,
	) -> Store_Outcome {return {kind = .Failed}},
	list_sessions = proc(
		_: rawptr,
		_: Store_Context,
		_: List_Sessions_Input,
	) -> (
		[]Active_Session,
		Store_Outcome,
	) {return nil, {kind = .Failed}},
	revoke_owned_session = proc(
		_: rawptr,
		_: Store_Context,
		_: Revoke_Session_Input,
	) -> Store_Outcome {return {kind = .Failed}},
	issue_email_token = proc(
		_: rawptr,
		_: Store_Context,
		_: Issue_Token_Input,
	) -> (
		string,
		Store_Outcome,
	) {return "", {kind = .Failed}},
	redeem_email_token = proc(
		_: rawptr,
		_: Store_Context,
		_: Redeem_Token_Input,
	) -> (
		Session_Record,
		string,
		Store_Outcome,
	) {return {}, "", {kind = .Failed}},
	save_transaction = proc(
		_: rawptr,
		_: Store_Context,
		_: Save_Transaction_Input,
	) -> Store_Outcome {return {kind = .Failed}},
	load_transaction = proc(
		_: rawptr,
		_: Store_Context,
		_: string,
	) -> (
		Transaction_Row,
		bool,
		Store_Outcome,
	) {return {}, false, {kind = .Failed}},
	delete_transaction = proc(_: rawptr, _: Store_Context, _: string) -> Store_Outcome {return {kind = .Failed}},
	complete_provider_login = proc(
		_: rawptr,
		_: Store_Context,
		_: Provider_Login_Input,
	) -> (
		Login_Result,
		Store_Outcome,
	) {return {}, {kind = .Failed}},
	redeem_authorization = proc(
		_: rawptr,
		_: Store_Context,
		_: Redeem_Authorization_Input,
	) -> (
		Session_Record,
		string,
		Store_Outcome,
	) {return {}, "", {kind = .Failed}},
	attach_identity = proc(
		_: rawptr,
		_: Store_Context,
		_: Attach_Identity_Input,
	) -> (
		Attach_Result,
		Store_Outcome,
	) {return {}, {kind = .Failed}},
	cleanup_expired = proc(_: rawptr, _: Store_Context, _: i64) -> Store_Outcome {return {kind = .Failed}},
}
test_clock :: proc(_: rawptr) -> i64 {
	return 1_700_000_000
}
test_config :: proc() -> Config {
	return {public_origin = "https://app.example.test"}
}
test_call :: proc() -> Call {
	return {
		allocator = context.temp_allocator,
		peer_identity = "peer",
		now_unix = 1_700_000_000,
		now_tick = time.tick_now(),
	}
}
@(test)
missing_required_dependencies_fail_before_use_cases :: proc(t: ^testing.T) {
	config := test_config()
	s := Service {
		config = &config,
		store = {ops = &TEST_STORE_OPS},
		clock = {now_unix = test_clock},
	}

	testing.expect(t, service_init(&s))
	testing.expect(t, service_valid(&s))
	invalid := TEST_STORE_OPS
	invalid.mutate_account = nil
	s.store.ops = &invalid
	testing.expect(t, !service_init(&s), "re-init sees the changed store")
	_, e := create_account(&s, test_call(), {email = "person@example.test", password = "correct long password"})
	testing.expect_value(t, e.kind, .Missing_Dependency)
	s.store.ops = &TEST_STORE_OPS
	s.clock = {}
	testing.expect(t, !service_init(&s))
	_, e = create_session(&s, test_call(), {email = "person@example.test", password = "correct long password"})
	testing.expect_value(t, e.kind, .Missing_Dependency)
}
@(test)
service_that_skips_init_fails_closed :: proc(t: ^testing.T) {
	config := test_config()
	s := Service {
		config = &config,
		store = {ops = &TEST_STORE_OPS},
		clock = {now_unix = test_clock},
	}

	testing.expect(t, !service_valid(&s), "hand-built service is not valid before init")
	_, e := create_account(&s, test_call(), {email = "person@example.test", password = "correct long password"})
	testing.expect_value(t, e.kind, .Missing_Dependency)
	_, failure := admit_request(&s, test_call(), false)
	testing.expect_value(t, failure.kind, .Missing_Dependency)
	testing.expect(t, !service_init(nil))
	testing.expect(t, service_init(&s))
	_, failure = admit_request(&s, test_call(), false)
	testing.expect_value(t, failure.kind, .None)
	copied := s
	_, failure = admit_request(&copied, test_call(), false)
	testing.expect_value(t, failure.kind, .None)
}
@(test)
service_init_runs_the_config_check_once :: proc(t: ^testing.T) {
	config := test_config()
	s := Service {
		config = &config,
		store = {ops = &TEST_STORE_OPS},
		clock = {now_unix = test_clock},
	}

	testing.expect(t, service_init(&s))
	// The verdict is memoised: a host mutation after init is not re-read per
	// request (the documented contract), and only a new init observes it.
	config.public_origin = "not a url"
	_, failure := admit_request(&s, test_call(), false)
	testing.expect_value(t, failure.kind, .None)
	testing.expect(t, !service_init(&s))
	_, failure = admit_request(&s, test_call(), false)
	testing.expect_value(t, failure.kind, .Missing_Dependency)
}
@(test)
admission_is_bound_to_service_and_upgrades_once :: proc(t: ^testing.T) {
	config := test_config()
	s := Service {
		config = &config,
		store = {ops = &TEST_STORE_OPS},
		clock = {now_unix = test_clock},
	}
	assert(service_init(&s))

	call := test_call()
	read, e := admit_request(&s, call, false)
	assert(e.kind == .None)
	strong, e2 := admit_request(&s, read, true)
	assert(e2.kind == .None)
	_, e2 = admit_request(&s, strong, true)
	testing.expect_value(t, e2.kind, .None)
	// A copied Service cannot reuse another Service's request accounting marker.
	other := s
	_, e2 = admit_request(&other, strong, true)
	assert(e2.kind == .None)

	for _ in 0 ..< 28 {
		_, f := admit_request(&s, call, true)
		assert(f.kind == .None)
	}

	_, limited := admit_request(&s, call, true)
	testing.expect_value(t, limited.kind, .Rate_Limited)
}
@(test)
bounded_limiter_does_not_evict_active_peers :: proc(t: ^testing.T) {
	limiter: Rate_Limiter
	now := time.tick_now()

	for i in 0 ..< len(limiter.buckets) {
		buffer: [64]u8
		key := fmt.bprintf(buffer[:], "peer-%d", i)
		assert(rate_allow(&limiter, key, 1, now))
	}

	testing.expect(t, !rate_allow(&limiter, "new-peer", 1, now))
	testing.expect(t, !rate_allow(&limiter, "peer-0", 1, now))
	testing.expect(t, rate_allow(&limiter, "new-peer", 1, time.tick_add(now, RATE_WINDOW)))
}

Provider_Limit_Fixture :: struct {
	calls: int,
	large: bool,
	body:  [MAX_PROVIDER_BODY_BYTES + 1]u8,
}
provider_limit_fixture :: proc(data: rawptr, _: HTTP_Request, _: mem.Allocator) -> (int, []u8, bool) {
	p := cast(^Provider_Limit_Fixture)data
	p.calls += 1

	return 200, p.body[:] if p.large else p.body[:MAX_PROVIDER_BODY_BYTES], true
}
@(test)
custom_provider_port_cannot_bypass_receive_parse_or_header_bounds :: proc(t: ^testing.T) {
	fixture := new(Provider_Limit_Fixture)
	defer free(fixture)
	service := Service {
		http = {data = fixture, exchange = provider_limit_fixture},
	}

	call := test_call()
	_, body, ok := provider_http(&service, call, "GET", "https://provider.example/test", "", "", "", nil)
	testing.expect(t, ok && len(body) == MAX_PROVIDER_BODY_BYTES)
	fixture.large = true
	_, body, ok = provider_http(&service, call, "GET", "https://provider.example/test", "", "", "", nil)
	testing.expect(t, !ok && body == nil)
	calls := fixture.calls
	_, _, ok = provider_http(
		&service,
		call,
		"GET",
		"https://provider.example/test",
		"",
		"",
		"Bearer injected\r\nHeader: value",
		nil,
	)
	testing.expect(t, !ok && fixture.calls == calls)
	_, _, ok = provider_http(&service, call, "PUT", "https://provider.example/test", "", "", "", nil)
	testing.expect(t, !ok && fixture.calls == calls)
}
