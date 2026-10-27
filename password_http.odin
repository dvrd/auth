package auth

import server "shared:saba"
import log "core:log"

handle_create_account :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Account_Input
	if status := server.read_json(request, &input); status != .None {
		if status == .Bad_Request do return api_error(request, .Bad_Request, "invalid_request")
		return {status = status}
	}
	email, email_ok := normalize_email(input.email)
	if !email_ok || !password_ok(input.password) do return api_error(request, .Bad_Request, "invalid_request")

	if !account_allowed(config, email) do return rate_response(request)
	_, existing, outcome := find_account_by_email(conn.database, email)
	if outcome.kind != .Ok do return failed_response(outcome, "Could not read the account")
	if existing do return api_error(request, .Conflict, "email_exists")

	hashed, hashed_ok := hash_password(input.password)
	if !hashed_ok {
		log.error("Could not hash the password")
		return {status = .Internal_Server_Error}
	}
	account_id, user_id, created := create_password_account(
		conn.database,
		email,
		hashed,
		unix_now(),
	)
	if created.kind == .Conflict do return api_error(request, .Conflict, "email_exists")
	if created.kind != .Ok do return failed_response(created, "Could not create the account")
	verification_sent := false
	if mail_ready(config) {
		token, issued := issue_email_token(conn.database, account_id, email, "verify", unix_now())
		if issued.kind == .Ok && token != "" do verification_sent = send_account_link(config, email, "verify", token)
		else if issued.kind != .Ok do log.error("Could not issue verification link")
	}
	return json_response(
		request,
		.Created,
		Account_View {
			id = account_id,
			user_id = user_id,
			email = email,
			verification_sent = verification_sent,
		},
	)
}

handle_create_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Session_Input
	if status := server.read_json(request, &input); status != .None {
		if status == .Bad_Request do return api_error(request, .Bad_Request, "invalid_request")
		return {status = status}
	}

	email, email_ok := normalize_email(input.email)
	account: Account_Row
	found: bool
	outcome: Outcome
	if email_ok {
		account, found, outcome = find_account_by_email(conn.database, email)
		if outcome.kind != .Ok do return failed_response(outcome, "Could not read the account")
	}
	if !account_allowed(config, email) do return rate_response(request)
	stored := account.password_hash if found && email_ok else ""
	if !check_password(input.password, stored) {
		return api_error(request, .Unauthorized, "invalid_credentials")
	}

	session, token, created := create_session(conn.database, account.id, unix_now(), stored)
	if created.kind == .Not_Found do return api_error(request, .Unauthorized, "invalid_credentials")
	if created.kind != .Ok do return failed_response(created, "Could not create the session")
	return json_response(
		request,
		.Created,
		session_view(session),
		session_cookie(request, config, token, false),
	)
}

handle_get_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	session, response, ok := authenticated_session(conn, request)
	if !ok do return response
	id, id_ok := parse_id(server.path_value(request, "id"))
	if !id_ok || session.id != id do return api_error(request, .Not_Found, "not_found")
	return json_response(request, .OK, session_view(session))
}

handle_delete_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	id, id_ok := parse_id(server.path_value(request, "id"))
	token := presented_token(request)
	if !id_ok || token == "" do return api_error(request, .Not_Found, "not_found")

	outcome := delete_session(conn.database, id, unix_now(), token_hash(token))
	if outcome.kind == .Not_Found do return api_error(request, .Not_Found, "not_found")
	if outcome.kind != .Ok do return failed_response(outcome, "Could not delete the session")
	return respond(
		request,
		.No_Content,
		"",
		"",
		"",
		[]string{session_cookie(request, config, "", true)},
	)
}
