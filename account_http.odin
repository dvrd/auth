package auth
import core "core"
import "core:log"
import mapping "http"
import db "shared:kakunou"
import server "shared:saba"
import sqlite "sqlite"
account_proof :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	password: string,
	reauthenticate: bool,
) -> (
	Account_Proof,
	server.Response,
	bool,
) {
	if conn == nil || conn.database == nil || request == nil {
		return {}, {status = .Internal_Server_Error}, false
	}
	// This legacy helper never required routing/provider configuration. Its
	// shared proof operation only uses storage and a fresh clock.
	service := core.Service {
		store = sqlite.store(conn.database),
		clock = {now_unix = legacy_clock},
	}
	call := legacy_call(request.allocator)
	p, e := core.proof_for(&service, call, presented_token(request), password, reauthenticate)
	if e.kind != .None {
		r := mapping.Request {
			allocator = request.allocator,
		}; response := mapping.failure_response(&r, e)
		return {},
			{status = response.status, headers = response.headers, body = response.body},
			false
	}
	return {p.session_id, p.account_id, p.token_hash, p.password_hash}, {}, true
}
require_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
) -> (
	Session_Record,
	server.Response,
	bool,
) {
	session, response, ok := authenticated_session(conn, request)
	if !ok && response.status == .Not_Found do response = api_error(request, .Unauthorized, "unauthorized")
	return session, response, ok
}


finish_mutation :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
	proof: Account_Proof,
	action, value: string,
) -> server.Response {
	outcome := mutate_account(conn.database, proof, action, value, unix_now())
	if outcome.kind == .Not_Found do return api_error(request, .Unauthorized, "unauthorized")
	if outcome.kind == .Conflict do return api_error(request, .Conflict, "last_login_method")
	if outcome.kind != .Ok do return failed_response(outcome, "Could not update account")
	log.infof("auth event=%s account=%d", action, proof.account_id)
	return respond(
		request,
		.No_Content,
		"",
		"",
		"",
		[]string{session_cookie(request, config, "", true)},
	)
}


Account_Mutation :: mapping.Account_Mutation
