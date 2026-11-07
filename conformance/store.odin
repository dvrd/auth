package auth_conformance
import auth "../core"
import "core:testing"

// Run against a fresh empty store. Scope/clock/allocator and all returned rows
// are host-owned; this suite requires no SQL driver or HTTP server.
verify_store :: proc(t: ^testing.T, store: auth.Store, scope: auth.Store_Context) {
	assert(auth.store_valid(store))
	now := scope.clock.now_unix(scope.clock.data); ops := store.ops; data := store.data
	id, user, outcome := ops.create_password_account(
		data,
		scope,
		{email = "owner@example.test", password_hash = "fixture-hash", now = now},
	)
	assert(outcome.kind == .Ok && id > 0 && user > 0)
	_, _, duplicate := ops.create_password_account(
		data,
		scope,
		{email = "owner@example.test", password_hash = "different", now = now},
	)
	testing.expect_value(t, duplicate.kind, .Conflict)
	account, found, read := ops.find_account_by_email(data, scope, "owner@example.test")
	assert(read.kind == .Ok && found && account.id == id)
	account, found, read = ops.find_account_by_id(data, scope, id)
	assert(read.kind == .Ok && found && account.user_id == user)
	providers, pread := ops.account_providers(data, scope, id); assert(pread.kind == .Ok)
	for present in providers {testing.expect(t, !present)}
	first, token, created := ops.create_session(
		data,
		scope,
		{account_id = id, now = now, password_snapshot = "fixture-hash"},
	)
	assert(created.kind == .Ok && token != "")
	hash := auth.token_hash(token, scope.allocator)
	session, active, restored := ops.find_session(data, scope, {token_hash = hash, now = now})
	assert(restored.kind == .Ok && active && session.id == first.id)
	second, _, second_outcome := ops.create_session(
		data,
		scope,
		{account_id = id, now = now, password_snapshot = "fixture-hash"},
	); assert(second_outcome.kind == .Ok)
	proof := auth.Account_Proof {
		session_id    = first.id,
		account_id    = id,
		token_hash    = hash,
		password_hash = "fixture-hash",
	}
	rows, list := ops.list_sessions(
		data,
		scope,
		{account_id = id, current_id = first.id, now = now},
	); assert(list.kind == .Ok && len(rows) == 2)
	testing.expect_value(
		t,
		ops.revoke_owned_session(data, scope, {proof = proof, id = second.id, now = now}).kind,
		.Ok,
	)
	raw, issued := ops.issue_email_token(
		data,
		scope,
		{account_id = id, email = account.email, purpose = .Verify, now = now},
	)
	assert(issued.kind == .Ok && raw != "")
	_, _, redeemed := ops.redeem_email_token(
		data,
		scope,
		{raw = raw, purpose = .Verify, now = now},
	); testing.expect_value(t, redeemed.kind, .Ok)
	_, _, twice := ops.redeem_email_token(data, scope, {raw = raw, purpose = .Verify, now = now})
	testing.expect_value(t, twice.kind, .Not_Found)
	// A new provider account gets one authorization code, consumed exactly once.
	testing.expect_value(
		t,
		ops.save_transaction(data, scope, {state_hash = "new-state", client_state = "client-state", redirect_uri = "https://client.example/callback", code_challenge = "challenge", provider = "google", verifier = "verifier", expires_at = now + 600}).kind,
		.Ok,
	)
	transaction, exists, loaded := ops.load_transaction(data, scope, "new-state")
	assert(loaded.kind == .Ok && exists && transaction.client_state == "client-state")
	login, completed := ops.complete_provider_login(
		data,
		scope,
		{
			state_hash = "new-state",
			provider = "google",
			subject = "new-subject",
			email = "provider@example.test",
			verified = true,
			client_id = "client",
			cookie_hash = "new-state",
			now = now,
		},
	)
	assert(completed.kind == .Ok && login.kind == .Code && login.code != "")
	code_hash := auth.token_hash(login.code, scope.allocator)
	_, bearer, code_result := ops.redeem_authorization(
		data,
		scope,
		{
			code_hash = code_hash,
			client_id = "client",
			redirect_uri = "https://client.example/callback",
			challenge = "challenge",
			now = now,
		},
	); assert(code_result.kind == .Ok && bearer != "")
	empty, empty_token, code_twice := ops.redeem_authorization(
		data,
		scope,
		{
			code_hash = code_hash,
			client_id = "client",
			redirect_uri = "https://client.example/callback",
			challenge = "challenge",
			now = now,
		},
	)
	testing.expect(t, code_twice.kind == .Not_Found && empty.id == 0 && empty_token == "")
	// A verified provider email matching an existing account needs explicit proof.
	testing.expect_value(
		t,
		ops.save_transaction(data, scope, {state_hash = "link-state", client_state = "link-client", redirect_uri = "https://client.example/callback", code_challenge = "challenge", provider = "github", verifier = "verifier", expires_at = now + 600}).kind,
		.Ok,
	)
	pending, started := ops.complete_provider_login(
		data,
		scope,
		{
			state_hash = "link-state",
			provider = "github",
			subject = "link-subject",
			email = account.email,
			verified = true,
			client_id = "client",
			cookie_hash = "link-cookie",
			now = now,
		},
	)
	assert(started.kind == .Ok && pending.kind == .Email_Exists)
	attached, linked := ops.attach_identity(
		data,
		scope,
		{
			account_id = id,
			state_hash = auth.token_hash("link-client", scope.allocator),
			cookie_hash = "link-cookie",
			now = now,
			proof = proof,
		},
	)
	assert(linked.kind == .Ok && attached.provider == "github")
	_, linked_twice := ops.attach_identity(
		data,
		scope,
		{
			account_id = id,
			state_hash = auth.token_hash("link-client", scope.allocator),
			cookie_hash = "link-cookie",
			now = now,
			proof = proof,
		},
	); testing.expect_value(t, linked_twice.kind, .Not_Found)
	providers, pread = ops.account_providers(data, scope, id)
	assert(pread.kind == .Ok && providers[.GitHub])
	testing.expect_value(
		t,
		ops.delete_session(data, scope, {id = first.id, now = now, token_hash = hash}).kind,
		.Ok,
	)
	third, third_token, third_result := ops.create_session(
		data,
		scope,
		{account_id = id, now = now, password_snapshot = "fixture-hash"},
	); assert(third_result.kind == .Ok)
	proof = {
		session_id    = third.id,
		account_id    = id,
		token_hash    = auth.token_hash(third_token, scope.allocator),
		password_hash = "fixture-hash",
	}
	testing.expect_value(
		t,
		ops.mutate_account(data, scope, {proof = proof, action = .Logout_All, now = now}).kind,
		.Ok,
	)
	_, still_active, _ := ops.find_session(data, scope, {token_hash = proof.token_hash, now = now})
	testing.expect(t, !still_active)
	testing.expect_value(
		t,
		ops.save_transaction(data, scope, {state_hash = "discard-state", client_state = "discard", redirect_uri = "https://client.example/callback", code_challenge = "challenge", provider = "google", verifier = "verifier", expires_at = now + 600}).kind,
		.Ok,
	)
	testing.expect_value(t, ops.delete_transaction(data, scope, "discard-state").kind, .Ok)
	_, discarded, _ := ops.load_transaction(data, scope, "discard-state")
	testing.expect(t, !discarded)
	testing.expect_value(t, ops.cleanup_expired(data, scope, now).kind, .Ok)
}
