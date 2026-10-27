package auth

import server "shared:saba"
import "core:fmt"
import "core:log"

Account_Mutation :: struct {
	password:     string `json:"password"`,
	new_password: string `json:"new_password"`,
	email:        string `json:"email"`,
	confirmation: string `json:"confirmation"`,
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

handle_current_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	session, response, ok := require_session(conn, request)
	if !ok do return response
	return json_response(request, .OK, session_view(session))
}

account_proof :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	password: string,
	reauthenticate: bool,
) -> (
	proof: Account_Proof,
	response: server.Response,
	ok: bool,
) {
	session, failure, valid := require_session(conn, request)
	if !valid {
		response = failure
		return
	}
	account, found, outcome := find_account_by_id(conn.database, session.account_id)
	if outcome.kind != .Ok {
		response = failed_response(outcome, "Could not read account")
		return
	}
	if !found {
		response = api_error(request, .Unauthorized, "unauthorized")
		return
	}
	if reauthenticate {
		if account.password_hash != "" {
			if !check_password(password, account.password_hash) {
				response = api_error(request, .Unauthorized, "invalid_credentials")
				return
			}
		} else if session.created_at + 300 < unix_now() {
			response = api_error(request, .Unauthorized, "reauthentication_required")
			return
		}
	}
	proof = {
		session_id    = session.id,
		account_id    = account.id,
		token_hash    = token_hash(presented_token(request)),
		password_hash = account.password_hash,
	}
	ok = true
	return
}

handle_end_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	session, response, ok := require_session(conn, request)
	if !ok {
		if response.status == .Unauthorized do return respond(request, .No_Content, "", "", "", []string{session_cookie(request, config, "", true)})
		return response
	}
	outcome := delete_session(
		conn.database,
		session.id,
		unix_now(),
		token_hash(presented_token(request)),
	)
	if outcome.kind != .Ok && outcome.kind != .Not_Found do return failed_response(outcome, "Could not log out")
	return respond(
		request,
		.No_Content,
		"",
		"",
		"",
		[]string{session_cookie(request, config, "", true)},
	)
}

handle_end_all_sessions :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	proof, response, ok := account_proof(conn, request, "", false)
	if !ok do return response
	return finish_mutation(conn, request, config, proof, "logout_all", "")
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

handle_account :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	session, response, ok := require_session(conn, request)
	if !ok do return response
	account, found, outcome := find_account_by_id(conn.database, session.account_id)
	if outcome.kind != .Ok do return failed_response(outcome, "Could not read account")
	if !found do return api_error(request, .Unauthorized, "unauthorized")
	connected: [4]string
	count := 0
	for provider in Provider {
		name, bind := one_text(provider_name(provider))
		if bind.kind != .Ok do return failed_response(bind, "Could not read login methods")
		identities: i64
		_, read := fetch(
			conn.database,
			"SELECT COUNT(*) FROM identities WHERE account_id=? AND provider=?;",
			{account.id, name},
			&identities,
			decode_count,
		)
		if read.kind != .Ok do return failed_response(read, "Could not read login methods")
		if identities > 0 {
			connected[count] = provider_name(provider)
			count += 1
		}
	}
	view := struct {
		id, user_id:                  string,
		email:                        string,
		email_verified, has_password: bool,
		providers:                    []string,
	} {
		fmt.tprintf("%d", account.id),
		fmt.tprintf("%d", account.user_id),
		account.email,
		account.verified_at > 0,
		account.password_hash != "",
		connected[:count],
	}
	return json_response(request, .OK, view)
}

handle_password_change :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Account_Mutation
	if status := server.read_json(request, &input); status != .None do return api_error(request, status, "invalid_request")
	if !password_ok(input.new_password) do return api_error(request, .Bad_Request, "invalid_password")
	proof, response, ok := account_proof(conn, request, input.password, true)
	if !ok do return response
	if proof.password_hash == "" do return api_error(request, .Bad_Request, "use_password_reset")
	hashed, generated := hash_password(input.new_password)
	if !generated do return api_error(request, .Internal_Server_Error, "server_error")
	return finish_mutation(conn, request, config, proof, "password", hashed)
}

handle_account_delete :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Account_Mutation
	if status := server.read_json(request, &input); status != .None do return api_error(request, status, "invalid_request")
	if input.confirmation != "DELETE" do return api_error(request, .Bad_Request, "confirmation_required")
	proof, response, ok := account_proof(conn, request, input.password, true)
	if !ok do return response
	return finish_mutation(conn, request, config, proof, "delete", "")
}

handle_identity_unlink :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	name := server.path_value(request, "provider")
	_, known := provider_from_name(name)
	if !known do return api_error(request, .Not_Found, "not_found")
	input: Account_Mutation
	if status := server.read_json(request, &input); status != .None do return api_error(request, status, "invalid_request")
	proof, response, ok := account_proof(conn, request, input.password, true)
	if !ok do return response
	return finish_mutation(conn, request, config, proof, "unlink", name)
}
