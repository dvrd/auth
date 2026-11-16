package auth_sqlite

import core "../core"
import db "shared:kakunou"
import strings "core:strings"
import "core:time"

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

Outcome :: struct {
	kind: Store_Kind,
	err:  db.Database_Error,
}

begin :: proc(database: ^db.SQLite_DB) -> (outcome: Outcome) {
	err := db.begin_immediate(database)
	if err.kind != .None do outcome = {
		kind = .Failed,
		err  = err,
	}
	return
}

commit :: proc(database: ^db.SQLite_DB) -> (outcome: Outcome) {
	err := db.commit_transaction(database)
	if err.kind != .None do outcome = {
		kind = .Failed,
		err  = err,
	}
	return
}

rollback :: proc(database: ^db.SQLite_DB) {
	db.rollback_transaction(database)
}

write_row :: proc(
	database: ^db.SQLite_DB,
	sql: cstring,
	parameters: []db.SQLite_Value,
) -> Outcome {
	err := db.insert(database, sql, parameters)
	if err.kind != .None do return {kind = .Failed, err = err}
	return {}
}

fetch :: proc(
	database: ^db.SQLite_DB,
	sql: cstring,
	parameters: []db.SQLite_Value,
	output: ^$T,
	decode: proc(statement: ^db.SQLite_Statement, output: ^T) -> db.Database_Error,
) -> (
	found: bool,
	outcome: Outcome,
) {
	err: db.Database_Error
	found, err = db.query_one(database, sql, parameters, output, decode)
	if err.kind != .None do outcome = {
		kind = .Failed,
		err  = err,
	}
	return
}

one_text :: proc(value: string) -> (text: cstring, outcome: Outcome) {
	if strings.contains_rune(value, 0) || value == "" {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "SQL text is empty"),
		}
		return
	}
	pointer, err := strings.clone_to_cstring(value, context.temp_allocator)
	if err != nil {
		outcome = {
			kind = .Failed,
			err  = db.make_error(
				.Allocation_Failed,
				"Could not copy SQL text",
				allocator_error = err,
			),
		}
		return
	}
	text = pointer
	return
}

two_text :: proc(left, right: string) -> (first, second: cstring, outcome: Outcome) {
	first, outcome = one_text(left)
	if outcome.kind != .Ok do return
	second, outcome = one_text(right)
	return
}

two_text_values :: proc(
	left, right: string,
) -> (
	first, second: db.SQLite_Value,
	outcome: Outcome,
) {
	left_text, right_text, bind := two_text(left, right)
	if bind.kind != .Ok {
		outcome = bind
		return
	}

	first = left_text
	second = right_text

	return
}

optional_texts :: proc(left, right: string) -> (first, second: db.SQLite_Value, outcome: Outcome) {
	first = cstring(nil)
	second = cstring(nil)

	if left != "" {
		pointer, bind := one_text(left)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		first = pointer
	}
	if right != "" {
		pointer, bind := one_text(right)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		second = pointer
	}

	return
}

texts :: proc(values: ..string) -> (bound: [6]db.SQLite_Value, outcome: Outcome) {
	if len(values) > len(bound) {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Too many SQL values"),
		}
		return
	}

	for value, index in values {
		pointer, bind := one_text(value)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		bound[index] = pointer
	}

	return
}

constraint_text :: proc(outcome: Outcome, text: string) -> bool {
	diagnostic := outcome.err
	return(
		outcome.kind == .Failed &&
		outcome.err.sqlite_code == .CONSTRAINT &&
		strings.contains(db.error_text(diagnostic.message[:]), text) \
	)
}

Legacy_Account_Proof :: struct {
	session_id, account_id:    i64,
	token_hash, password_hash: string,
}
Account_Proof :: Legacy_Account_Proof
legacy_proof :: proc(p: Legacy_Account_Proof) -> core.Account_Proof {
	return {
		session_id = p.session_id,
		account_id = p.account_id,
		token_hash = p.token_hash,
		password_hash = p.password_hash,
	}
}
Provider :: core.Provider
Account_Row :: core.Account_Row
Session_Record :: core.Session_Record
Transaction_Row :: core.Transaction_Row
Login_Kind :: core.Login_Kind
Login_Result :: core.Login_Result
Attach_Result :: core.Attach_Result
Code_Row :: core.Code_Row
Pending_Row :: core.Pending_Row
Identity_Account :: core.Identity_Account
Active_Session :: core.Active_Session
Store_Kind :: core.Store_Kind
PASSWORD_ITERATIONS :: core.PASSWORD_ITERATIONS
PASSWORD_MIN :: core.PASSWORD_MIN
PASSWORD_MAX :: core.PASSWORD_MAX
OAUTH_SECONDS :: core.OAUTH_SECONDS
SESSION_SECONDS :: core.SESSION_SECONDS
SESSION_IDLE_SECONDS :: core.SESSION_IDLE_SECONDS
bytes_equal :: core.bytes_equal
parse_i64 :: core.parse_i64
valid_email :: core.valid_email
password_ok :: core.password_ok
provider_name :: core.provider_name
provider_from_name :: core.provider_from_name
random_token :: proc() -> (string, bool) {return core.random_token(context.temp_allocator)}
token_hash :: proc(token: string) -> string {return core.token_hash(token, context.temp_allocator)}
code_challenge :: proc(verifier: string) -> string {
	return core.code_challenge(verifier, context.temp_allocator)
}
base64_url :: proc(data: []byte) -> string {return core.base64_url(data, context.temp_allocator)}
base64_url_decode :: proc(value: string) -> ([]byte, bool) {
	return core.base64_url_decode(value, context.temp_allocator)
}
hash_password :: proc(password: string) -> (string, bool) {
	return core.hash_password(password, context.temp_allocator)
}
check_password :: proc(password, encoded: string) -> bool {
	return core.check_password(password, encoded, context.temp_allocator)
}
parse_password_hash :: proc(encoded: string) -> ([]byte, []byte, bool) {
	return core.parse_password_hash(encoded, context.temp_allocator)
}
hex_encode :: proc(data: []byte) -> string {return core.hex_encode(data, context.temp_allocator)}
normalize_email :: proc(value: string) -> (string, bool) {
	return core.normalize_email(value, context.temp_allocator)
}
unix_now :: proc() -> i64 {return time.to_unix_seconds(time.now())}

// users is the person. accounts is that person's single login (user_id is unique).
// Email and the password live on the account. Identities and sessions point at the account.
init_schema :: proc(database: ^db.SQLite_DB) -> (err: db.Database_Error) {
	err = db.execute_sql(database, "PRAGMA busy_timeout = 5000;")
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "users",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "created_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "accounts",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "user_id", data_type = .Integer, not_null = true, unique = true},
				{name = "email", data_type = .Text, unique = true},
				{name = "password_hash", data_type = .Text},
				{name = "created_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "identities",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "provider", data_type = .Text, not_null = true},
				{name = "subject", data_type = .Text, not_null = true},
				{name = "email", data_type = .Text},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "sessions",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "token_hash", data_type = .Text, not_null = true, unique = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "oauth_transactions",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "state_hash", data_type = .Text, not_null = true, unique = true},
				{name = "client_state", data_type = .Text, not_null = true},
				{name = "redirect_uri", data_type = .Text, not_null = true},
				{name = "code_challenge", data_type = .Text, not_null = true},
				{name = "provider", data_type = .Text, not_null = true},
				{name = "verifier", data_type = .Text, not_null = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "authorization_codes",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "code_hash", data_type = .Text, not_null = true, unique = true},
				{name = "client_id", data_type = .Text, not_null = true},
				{name = "redirect_uri", data_type = .Text, not_null = true},
				{name = "code_challenge", data_type = .Text, not_null = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "pending_links",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "state_hash", data_type = .Text, not_null = true, unique = true},
				{name = "cookie_hash", data_type = .Text, not_null = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "provider", data_type = .Text, not_null = true},
				{name = "subject", data_type = .Text, not_null = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = migrate(database)
	return
}

// The initial schema predates version tracking. Rebuild its related tables once
// so both existing and new databases receive the same foreign keys and columns.
AUTH_MIGRATION_1 :: `
CREATE TABLE accounts_next (
 id INTEGER PRIMARY KEY,
 user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
 email TEXT UNIQUE,
 password_hash TEXT,
 created_at INTEGER NOT NULL,
 email_verified_at INTEGER
);
INSERT INTO accounts_next SELECT a.id, a.user_id, a.email, a.password_hash, a.created_at,
 CASE WHEN EXISTS (SELECT 1 FROM identities i WHERE i.account_id=a.id AND i.email=a.email)
 THEN a.created_at ELSE NULL END FROM accounts a;
CREATE TABLE identities_next (
 id INTEGER PRIMARY KEY,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 provider TEXT NOT NULL CHECK(provider IN ('google','apple','github','twitter')),
 subject TEXT NOT NULL,
 email TEXT,
 UNIQUE(provider, subject)
);
INSERT INTO identities_next SELECT id,account_id,provider,subject,email FROM identities;
CREATE TABLE sessions_next (
 id INTEGER PRIMARY KEY,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
 expires_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL,
 last_seen_at INTEGER NOT NULL
);
INSERT INTO sessions_next SELECT id,account_id,token_hash,expires_at,
 MAX(0,expires_at-2592000),MAX(0,expires_at-2592000) FROM sessions;
CREATE TABLE authorization_codes_next (
 id INTEGER PRIMARY KEY,
 code_hash TEXT NOT NULL UNIQUE,
 client_id TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 code_challenge TEXT NOT NULL,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
INSERT INTO authorization_codes_next SELECT * FROM authorization_codes;
CREATE TABLE pending_links_next (
 id INTEGER PRIMARY KEY,
 state_hash TEXT NOT NULL UNIQUE,
 cookie_hash TEXT NOT NULL,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 provider TEXT NOT NULL,
 subject TEXT NOT NULL,
 expires_at INTEGER NOT NULL
);
INSERT INTO pending_links_next SELECT * FROM pending_links;
DROP TABLE pending_links;
DROP TABLE authorization_codes;
DROP TABLE sessions;
DROP TABLE identities;
DROP TABLE accounts;
ALTER TABLE accounts_next RENAME TO accounts;
ALTER TABLE identities_next RENAME TO identities;
ALTER TABLE sessions_next RENAME TO sessions;
ALTER TABLE authorization_codes_next RENAME TO authorization_codes;
ALTER TABLE pending_links_next RENAME TO pending_links;
CREATE TABLE email_tokens (
 id INTEGER PRIMARY KEY,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 email TEXT NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose IN ('verify','magic','reset','email_change')),
 token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
 expires_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL
);
CREATE INDEX sessions_account ON sessions(account_id);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE INDEX sessions_idle ON sessions(last_seen_at);
CREATE INDEX email_tokens_expiry ON email_tokens(expires_at);
CREATE INDEX oauth_transactions_expiry ON oauth_transactions(expires_at);
CREATE INDEX authorization_codes_expiry ON authorization_codes(expires_at);
CREATE INDEX pending_links_expiry ON pending_links(expires_at);
`

migrate :: proc(database: ^db.SQLite_DB) -> db.Database_Error {
	err := db.execute_sql(
		database,
		"CREATE TABLE IF NOT EXISTS auth_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
	)
	if err.kind != .None do return err
	// SQLite requires this outside the rebuild transaction. Re-enable on every exit.
	err = db.execute_sql(database, "PRAGMA foreign_keys=OFF;")
	if err.kind != .None do return err
	defer _ = db.execute_sql(database, "PRAGMA foreign_keys=ON;")
	err = db.begin_immediate(database)
	if err.kind != .None do return err
	committed := false
	defer if !committed do db.rollback_transaction(database)
	version: i64
	decode_version :: proc(stmt: ^db.SQLite_Statement, value: ^i64) -> db.Database_Error {
		n, error := db.column_int(stmt, 0)
		value^ = n
		return error
	}
	_, read := db.query_one(
		database,
		"SELECT COALESCE(MAX(version),0) FROM auth_migrations;",
		nil,
		&version,
		decode_version,
	)
	if read.kind != .None do return read
	if version > 1 do return db.make_error(.Execution_Failed, "Auth schema is newer than this application")
	if version == 0 {
		err = db.execute_sql(database, AUTH_MIGRATION_1)
		if err.kind != .None do return err
		err = db.insert(
			database,
			"INSERT INTO auth_migrations(version,applied_at) VALUES(1,?);",
			{unix_now()},
		)
		if err.kind != .None do return err
	}
	// Reject existing corruption without discarding accounts or orphaned rows.
	violations: i64
	_, checked := db.query_one(
		database,
		"SELECT COUNT(*) FROM pragma_foreign_key_check;",
		nil,
		&violations,
		decode_version,
	)
	if checked.kind != .None do return checked
	if violations != 0 do return db.make_error(.Execution_Failed, "Auth migration found orphaned records")
	err = db.commit_transaction(database)
	committed = true // commit_transaction releases its lock on success and failure.
	return err
}

cleanup_expired :: proc(database: ^db.SQLite_DB, now: i64) -> (outcome: Outcome) {
	return cleanup_expired_with_clock(database, now, {})
}

@(private)
cleanup_expired_with_clock :: proc(
	database: ^db.SQLite_DB,
	initial_now: i64,
	clock: core.Clock,
) -> (
	outcome: Outcome,
) {
	outcome = begin(database)
	if outcome.kind != .Ok do return

	now := initial_now
	if clock.now_unix != nil {
		now = clock.now_unix(clock.data); if now <= 0 {
			rollback(database); outcome = {
				kind = .Failed,
				err  = db.make_error(.Execution_Failed, "Invalid auth clock"),
			}; return
		}
	}
	committed := false
	defer if !committed do rollback(database)
	// Bounded batches keep cleanup from monopolizing the shared connection.
	for sql in ([]cstring {
			"DELETE FROM email_tokens WHERE id IN (SELECT id FROM email_tokens WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM oauth_transactions WHERE id IN (SELECT id FROM oauth_transactions WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM authorization_codes WHERE id IN (SELECT id FROM authorization_codes WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM pending_links WHERE id IN (SELECT id FROM pending_links WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE expires_at<=? LIMIT 1000);",
		}) {
		outcome = write_row(database, sql, {now})
		if outcome.kind != .Ok do return
	}
	outcome = write_row(
		database,
		"DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE last_seen_at<=? LIMIT 1000);",
		{now - SESSION_IDLE_SECONDS},
	)
	if outcome.kind != .Ok do return
	outcome = commit(database)
	committed = true
	return
}
