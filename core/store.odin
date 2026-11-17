package auth_core
import "core:mem"
import "core:time"

// A trusted one-request host scope. allocator must be a caller-owned request
// region/arena: intermediate/result allocations live until its bulk reset.
// Never decode admission metadata or timestamps from user input.
Call :: struct {
	allocator:                     mem.Allocator,
	peer_identity:                 string,
	now_unix:                      i64,
	now_tick:                      time.Tick,
	_admitted_service:             ^Service,
	_admitted_peer:                string,
	_admitted_unix:                i64,
	_admitted_tick:                time.Tick,
	_admitted, _admitted_mutation: bool,
}
// Pure, bounded, synchronous and non-reentrant. Stores may invoke this while
// holding their transaction lock; it must never call mail/HTTP or reenter Store.
Clock :: struct {
	data:     rawptr,
	now_unix: proc(_: rawptr) -> i64,
}
Store_Context :: struct {
	allocator: mem.Allocator,
	clock:     Clock,
}
Store_Kind :: enum {
	Ok,
	Not_Found,
	Conflict,
	Failed,
}
Store_Outcome :: struct {
	kind:        Store_Kind,
	driver_code: i32,
}
Account_Action :: enum {
	Password,
	Delete,
	Logout_All,
	Unlink,
}
Token_Purpose :: enum {
	Verify,
	Magic,
	Reset,
	Email_Change,
}
Active_Session :: struct {
	id:                                   string,
	created_at, last_seen_at, expires_at: i64,
	current:                              bool,
}
Create_Account_Input :: struct {
	email, password_hash: string,
	now:                  i64,
}
Create_Session_Input :: struct {
	account_id, now:   i64,
	password_snapshot: string,
}
Find_Session_Input :: struct {
	token_hash: string,
	now:        i64,
}
Delete_Session_Input :: struct {
	id, now:    i64,
	token_hash: string,
}
List_Sessions_Input :: struct {
	account_id, current_id, now: i64,
}
Revoke_Session_Input :: struct {
	proof:   Account_Proof,
	id, now: i64,
}
Mutate_Account_Input :: struct {
	proof:  Account_Proof,
	action: Account_Action,
	value:  string,
	now:    i64,
}
Issue_Token_Input :: struct {
	account_id: i64,
	email:      string,
	purpose:    Token_Purpose,
	now:        i64,
	proof:      Account_Proof,
}
Redeem_Token_Input :: struct {
	raw:           string,
	purpose:       Token_Purpose,
	password_hash: string,
	now:           i64,
}
Save_Transaction_Input :: struct {
	state_hash, client_state, redirect_uri, code_challenge, provider, verifier: string,
	expires_at:                                                                 i64,
}
Provider_Login_Input :: struct {
	state_hash, provider, subject, email: string,
	verified:                             bool,
	client_id, cookie_hash:               string,
	now:                                  i64,
}
Redeem_Authorization_Input :: struct {
	code_hash, client_id, redirect_uri, challenge: string,
	now:                                           i64,
}
Attach_Identity_Input :: struct {
	account_id:                                 i64,
	provider, subject, state_hash, cookie_hash: string,
	now:                                        i64,
	open_session:                               bool,
	proof:                                      Account_Proof,
}
// Synchronous semantic operations, not a generic CRUD interface. data and ops
// stay stable while calls are active. Returned rows borrow scope.allocator.
// Mutations must atomically recheck session/password snapshots, expiry and
// proof.reauth_until with a fresh scope.clock read AFTER acquiring their lock;
// consume one-use state together with dependent writes and roll back on failure.
// Input.now is an initial hint, never delayed authorization authority.
// find_session is read-mostly: it observes the record in a plain read scope
// and takes the write lock only when it must delete an expired or idle session
// or refresh last_seen_at; the write step re-reads the record and the clock
// under that lock, so a concurrent change in between is never acted on. Readers
// must not assume find_session serialises with other readers. No mail/HTTP/user
// callback runs inside a transaction; only the pure Clock is permitted there.
// Failure outputs must be empty. Missing callbacks fail closed before writes.
Store :: struct {
	data: rawptr,
	ops:  ^Store_Ops,
}
Store_Ops :: struct {
	create_password_account: proc(_: rawptr, _: Store_Context, _: Create_Account_Input) -> (i64, i64, Store_Outcome),
	find_account_by_email:   proc(_: rawptr, _: Store_Context, _: string) -> (Account_Row, bool, Store_Outcome),
	find_account_by_id:      proc(_: rawptr, _: Store_Context, _: i64) -> (Account_Row, bool, Store_Outcome),
	account_providers:       proc(_: rawptr, _: Store_Context, _: i64) -> ([Provider]bool, Store_Outcome),
	mutate_account:          proc(_: rawptr, _: Store_Context, _: Mutate_Account_Input) -> Store_Outcome,
	create_session:          proc(
		_: rawptr,
		_: Store_Context,
		_: Create_Session_Input,
	) -> (
		Session_Record,
		string,
		Store_Outcome,
	),
	find_session:            proc(
		_: rawptr,
		_: Store_Context,
		_: Find_Session_Input,
	) -> (
		Session_Record,
		bool,
		Store_Outcome,
	),
	delete_session:          proc(_: rawptr, _: Store_Context, _: Delete_Session_Input) -> Store_Outcome,
	list_sessions:           proc(
		_: rawptr,
		_: Store_Context,
		_: List_Sessions_Input,
	) -> (
		[]Active_Session,
		Store_Outcome,
	),
	revoke_owned_session:    proc(_: rawptr, _: Store_Context, _: Revoke_Session_Input) -> Store_Outcome,
	issue_email_token:       proc(_: rawptr, _: Store_Context, _: Issue_Token_Input) -> (string, Store_Outcome),
	redeem_email_token:      proc(
		_: rawptr,
		_: Store_Context,
		_: Redeem_Token_Input,
	) -> (
		Session_Record,
		string,
		Store_Outcome,
	),
	save_transaction:        proc(_: rawptr, _: Store_Context, _: Save_Transaction_Input) -> Store_Outcome,
	load_transaction:        proc(_: rawptr, _: Store_Context, _: string) -> (Transaction_Row, bool, Store_Outcome),
	delete_transaction:      proc(_: rawptr, _: Store_Context, _: string) -> Store_Outcome,
	complete_provider_login: proc(
		_: rawptr,
		_: Store_Context,
		_: Provider_Login_Input,
	) -> (
		Login_Result,
		Store_Outcome,
	),
	redeem_authorization:    proc(
		_: rawptr,
		_: Store_Context,
		_: Redeem_Authorization_Input,
	) -> (
		Session_Record,
		string,
		Store_Outcome,
	),
	attach_identity:         proc(
		_: rawptr,
		_: Store_Context,
		_: Attach_Identity_Input,
	) -> (
		Attach_Result,
		Store_Outcome,
	),
	cleanup_expired:         proc(_: rawptr, _: Store_Context, _: i64) -> Store_Outcome,
}
store_valid :: proc(s: Store) -> bool {
	if s.ops == nil {
		return false
	}

	return(
		s.ops.create_password_account != nil &&
		s.ops.find_account_by_email != nil &&
		s.ops.find_account_by_id != nil &&
		s.ops.account_providers != nil &&
		s.ops.mutate_account != nil &&
		s.ops.create_session != nil &&
		s.ops.find_session != nil &&
		s.ops.delete_session != nil &&
		s.ops.list_sessions != nil &&
		s.ops.revoke_owned_session != nil &&
		s.ops.issue_email_token != nil &&
		s.ops.redeem_email_token != nil &&
		s.ops.save_transaction != nil &&
		s.ops.load_transaction != nil &&
		s.ops.delete_transaction != nil &&
		s.ops.complete_provider_login != nil &&
		s.ops.redeem_authorization != nil &&
		s.ops.attach_identity != nil &&
		s.ops.cleanup_expired != nil \
	)
}
token_purpose_text :: proc(p: Token_Purpose) -> string {
	switch p {
	case .Verify:
		return "verify"
	case .Magic:
		return "magic"
	case .Reset:
		return "reset"
	case .Email_Change:
		return "email_change"
	case:
		return ""
	}
}
account_action_text :: proc(a: Account_Action) -> string {
	switch a {
	case .Password:
		return "password"
	case .Delete:
		return "delete"
	case .Logout_All:
		return "logout_all"
	case .Unlink:
		return "unlink"
	case:
		return ""
	}
}
