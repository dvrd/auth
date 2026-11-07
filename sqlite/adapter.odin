package auth_sqlite
import core "../core"
import db "shared:kakunou"
store :: proc(database: ^db.SQLite_DB) -> core.Store {
	if database == nil {
		return {}
	}; return {data = database, ops = &STORE_OPS}
}
convert_outcome :: proc(o: Outcome) -> core.Store_Outcome {
	return {kind = o.kind, driver_code = i32(o.err.sqlite_code)}
}
@(private)
STORE_OPS := core.Store_Ops {
	create_password_account = port_create_password_account,
	find_account_by_email   = port_find_account_by_email,
	find_account_by_id      = port_find_account_by_id,
	account_providers       = port_account_providers,
	mutate_account          = port_mutate_account,
	create_session          = port_create_session,
	find_session            = port_find_session,
	delete_session          = port_delete_session,
	list_sessions           = port_list_sessions,
	revoke_owned_session    = port_revoke_owned_session,
	issue_email_token       = port_issue_email_token,
	redeem_email_token      = port_redeem_email_token,
	save_transaction        = port_save_transaction,
	load_transaction        = port_load_transaction,
	delete_transaction      = port_delete_transaction,
	complete_provider_login = port_complete_provider_login,
	redeem_authorization    = port_redeem_authorization,
	attach_identity         = port_attach_identity,
	cleanup_expired         = port_cleanup_expired,
}
@(private)
port_create_password_account :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Create_Account_Input,
) -> (
	i64,
	i64,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return 0, 0, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := create_password_account_with_clock(
		cast(^db.SQLite_DB)data,
		input.email,
		input.password_hash,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return 0, 0, convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_find_account_by_email :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: string,
) -> (
	core.Account_Row,
	bool,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, false, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := find_account_by_email(cast(^db.SQLite_DB)data, input)
	if outcome.kind != .Ok {
		return {}, false, convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_find_account_by_id :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: i64,
) -> (
	core.Account_Row,
	bool,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, false, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := find_account_by_id(cast(^db.SQLite_DB)data, input)
	if outcome.kind != .Ok {
		return {}, false, convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_account_providers :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: i64,
) -> (
	[core.Provider]bool,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, outcome := account_providers(cast(^db.SQLite_DB)data, input)
	if outcome.kind != .Ok {
		return {}, convert_outcome(outcome)
	}
	return v0, convert_outcome(outcome)
}
@(private)
port_mutate_account :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Mutate_Account_Input,
) -> core.Store_Outcome {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {kind = .Failed}
	}
	if core.account_action_text(input.action) == "" {
		return {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	outcome := mutate_account_with_clock(
		cast(^db.SQLite_DB)data,
		input.proof,
		core.account_action_text(input.action),
		input.value,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return convert_outcome(outcome)
	}
	return convert_outcome(outcome)
}
@(private)
port_create_session :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Create_Session_Input,
) -> (
	core.Session_Record,
	string,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, "", {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := create_session_with_clock(
		cast(^db.SQLite_DB)data,
		input.account_id,
		input.now,
		input.password_snapshot,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return {}, "", convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_find_session :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Find_Session_Input,
) -> (
	core.Session_Record,
	bool,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, false, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := find_session_with_clock(
		cast(^db.SQLite_DB)data,
		input.token_hash,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return {}, false, convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_delete_session :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Delete_Session_Input,
) -> core.Store_Outcome {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	outcome := delete_session_with_clock(
		cast(^db.SQLite_DB)data,
		input.id,
		input.now,
		input.token_hash,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return convert_outcome(outcome)
	}
	return convert_outcome(outcome)
}
@(private)
port_list_sessions :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.List_Sessions_Input,
) -> (
	[]core.Active_Session,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return nil, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, outcome := list_sessions(cast(^db.SQLite_DB)data, input)
	if outcome.kind != .Ok {
		return nil, convert_outcome(outcome)
	}
	return v0, convert_outcome(outcome)
}
@(private)
port_revoke_owned_session :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Revoke_Session_Input,
) -> core.Store_Outcome {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	outcome := revoke_owned_session_with_clock(
		cast(^db.SQLite_DB)data,
		input.proof,
		input.id,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return convert_outcome(outcome)
	}
	return convert_outcome(outcome)
}
@(private)
port_issue_email_token :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Issue_Token_Input,
) -> (
	string,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return "", {kind = .Failed}
	}
	if core.token_purpose_text(input.purpose) == "" {
		return "", {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, outcome := issue_email_token_with_clock(
		cast(^db.SQLite_DB)data,
		input.account_id,
		input.email,
		core.token_purpose_text(input.purpose),
		input.now,
		input.proof,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return "", convert_outcome(outcome)
	}
	return v0, convert_outcome(outcome)
}
@(private)
port_redeem_email_token :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Redeem_Token_Input,
) -> (
	core.Session_Record,
	string,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, "", {kind = .Failed}
	}
	if core.token_purpose_text(input.purpose) == "" {
		return {}, "", {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := redeem_email_token_with_clock(
		cast(^db.SQLite_DB)data,
		input.raw,
		core.token_purpose_text(input.purpose),
		input.password_hash,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return {}, "", convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_save_transaction :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Save_Transaction_Input,
) -> core.Store_Outcome {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	outcome := save_transaction(
		cast(^db.SQLite_DB)data,
		input.state_hash,
		input.client_state,
		input.redirect_uri,
		input.code_challenge,
		input.provider,
		input.verifier,
		input.expires_at,
	)
	if outcome.kind != .Ok {
		return convert_outcome(outcome)
	}
	return convert_outcome(outcome)
}
@(private)
port_load_transaction :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: string,
) -> (
	core.Transaction_Row,
	bool,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, false, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := load_transaction(cast(^db.SQLite_DB)data, input)
	if outcome.kind != .Ok {
		return {}, false, convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_delete_transaction :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: string,
) -> core.Store_Outcome {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	outcome := delete_transaction(cast(^db.SQLite_DB)data, input)
	if outcome.kind != .Ok {
		return convert_outcome(outcome)
	}
	return convert_outcome(outcome)
}
@(private)
port_complete_provider_login :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Provider_Login_Input,
) -> (
	core.Login_Result,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, outcome := complete_provider_login_with_clock(
		cast(^db.SQLite_DB)data,
		input.state_hash,
		input.provider,
		input.subject,
		input.email,
		input.verified,
		input.client_id,
		input.cookie_hash,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return {}, convert_outcome(outcome)
	}
	return v0, convert_outcome(outcome)
}
@(private)
port_redeem_authorization :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Redeem_Authorization_Input,
) -> (
	core.Session_Record,
	string,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, "", {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, v1, outcome := redeem_authorization_with_clock(
		cast(^db.SQLite_DB)data,
		input.code_hash,
		input.client_id,
		input.redirect_uri,
		input.challenge,
		input.now,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return {}, "", convert_outcome(outcome)
	}
	return v0, v1, convert_outcome(outcome)
}
@(private)
port_attach_identity :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: core.Attach_Identity_Input,
) -> (
	core.Attach_Result,
	core.Store_Outcome,
) {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {}, {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	v0, outcome := attach_identity_with_clock(
		cast(^db.SQLite_DB)data,
		input.account_id,
		input.provider,
		input.subject,
		input.state_hash,
		input.cookie_hash,
		input.now,
		input.open_session,
		input.proof,
		scope.clock,
	)
	if outcome.kind != .Ok {
		return {}, convert_outcome(outcome)
	}
	return v0, convert_outcome(outcome)
}
@(private)
port_cleanup_expired :: proc(
	data: rawptr,
	scope: core.Store_Context,
	input: i64,
) -> core.Store_Outcome {
	if data == nil || scope.allocator.procedure == nil || scope.clock.now_unix == nil {
		return {kind = .Failed}
	}
	previous := context.temp_allocator; context.temp_allocator = scope.allocator
	defer context.temp_allocator = previous
	outcome := cleanup_expired_with_clock(cast(^db.SQLite_DB)data, input, scope.clock)
	if outcome.kind != .Ok {
		return convert_outcome(outcome)
	}
	return convert_outcome(outcome)
}
