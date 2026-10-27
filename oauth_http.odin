package auth

import db "shared:kakunou"
import server "shared:saba"
import fmt "core:fmt"
import log "core:log"
import strings "core:strings"

handle_authorize :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	if config.public_origin == "" || config.client_id == "" {
		log.error("Authorization origin is not configured")
		return {status = .Internal_Server_Error}
	}

	params, count, parsed := parse_params(request.query)
	if !parsed do return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")

	items := params[:count]
	redirect, _ := param(items, "redirect_uri")
	state, _ := param(items, "state")
	allowed := redirect_allowed(config, redirect)

	provider_text, provider_present := param(items, "provider")
	if provider_present {
		_, ready := provider_ready(config, provider_text)
		if !ready do return server.not_found(request)
	}

	response_type, response_present := param(items, "response_type")
	if response_present && response_type != "code" {
		if allowed do return redirect_error(request, redirect, "unsupported_response_type", "", state)
		return oauth_error(
			request,
			.Bad_Request,
			"unsupported_response_type",
			"unsupported_response_type",
		)
	}
	if !authorize_params_ok(config, items) {
		if allowed do return redirect_error(request, redirect, "invalid_request", "invalid_request", state)
		return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")
	}

	provider, provider_ok := provider_ready(config, provider_text)
	if !provider_ok do return server.not_found(request)
	challenge, _ := param(items, "code_challenge")
	upstream, upstream_ok := random_token()
	verifier, verifier_ok := random_token()
	if !upstream_ok || !verifier_ok {
		log.error("Could not generate an authorization transaction")
		return {status = .Internal_Server_Error}
	}

	outcome := save_transaction(
		conn.database,
		token_hash(upstream),
		state,
		redirect,
		challenge,
		provider_name(provider),
		verifier,
		unix_now() + OAUTH_SECONDS,
	)
	if outcome.kind != .Ok do return failed_response(outcome, "Could not store the authorization request")

	raw_location := authorize_location(config, provider, upstream, code_challenge(verifier))
	location, clone_err := strings.clone(raw_location, request.allocator)
	if clone_err != nil || !header_safe(location) {
		log.error("Could not build an authorization redirect")
		return {status = .Internal_Server_Error}
	}

	return respond(
		request,
		.Found,
		"",
		"",
		location,
		[]string{oauth_cookie(request, upstream, "/api/v1/oauth")},
	)
}

handle_callback :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	provider, ready := provider_ready(config, server.path_value(request, "provider"))
	if !ready do return server.not_found(request)

	encoded := request.query
	if request.method == "POST" {
		if !request.has_content_length || !form_content(request) {
			return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")
		}
		encoded = string(request.body)
	}
	params, count, parsed := parse_params(encoded)
	if !parsed do return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")

	raw_cookie := cookie_value(server.header_value(request, "Cookie"), "oauth_state")
	if raw_cookie == "" do return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")

	row, found, outcome := load_transaction(conn.database, token_hash(raw_cookie))
	if outcome.kind != .Ok do return failed_response(outcome, "Could not load the authorization request")
	if !found do return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")

	echoed, _ := param(params[:count], "state")
	if echoed != raw_cookie {
		return redirect_error(
			request,
			row.redirect_uri,
			"invalid_request",
			"invalid_request",
			row.client_state,
		)
	}
	now := unix_now()
	if row.expires_at <= now {
		removed := delete_transaction(conn.database, token_hash(raw_cookie))
		if removed.kind != .Ok do return failed_response(removed, "Could not delete the authorization request")
		return redirect_error(
			request,
			row.redirect_uri,
			"invalid_request",
			"invalid_request",
			row.client_state,
		)
	}
	if row.provider != provider_name(provider) {
		return redirect_error(
			request,
			row.redirect_uri,
			"invalid_request",
			"invalid_request",
			row.client_state,
		)
	}

	upstream_error, _ := param(params[:count], "error")
	code, _ := param(params[:count], "code")
	if upstream_error != "" || code == "" {
		removed := delete_transaction(conn.database, token_hash(raw_cookie))
		if removed.kind != .Ok do return failed_response(removed, "Could not delete the authorization request")
		error_name := "server_error" if upstream_error != "" else "invalid_request"
		return redirect_error(request, row.redirect_uri, error_name, error_name, row.client_state)
	}

	identity, exchanged := exchange(config, provider, code, row.verifier, token_hash(raw_cookie))
	if !exchanged {
		removed := delete_transaction(conn.database, token_hash(raw_cookie))
		if removed.kind == .Failed do db.log_error(removed.err, "Could not delete the authorization request")
		if removed.kind == .Failed {
			return {status = .Internal_Server_Error}
		}
		return redirect_error(
			request,
			row.redirect_uri,
			"server_error",
			"server_error",
			row.client_state,
		)
	}

	result, completed := complete_provider_login(
		conn.database,
		token_hash(raw_cookie),
		provider_name(provider),
		identity.subject,
		identity.email,
		identity.verified,
		config.client_id,
		token_hash(raw_cookie),
		unix_now(),
	)
	if completed.kind != .Ok do return redirect_failure(request, row, completed, "Could not finish the provider login")
	if result.kind == .Missing {
		return redirect_error(
			request,
			row.redirect_uri,
			"invalid_request",
			"invalid_request",
			row.client_state,
		)
	}
	if result.kind == .Email_Exists {
		query := fmt.tprintf(
			"error=access_denied&error_description=email_exists&state=%s",
			escape_query(result.client_state),
		)
		// Apple and the other providers return to this callback, but linking is
		// POST /api/v1/accounts/:id/identities. Repeat the round-trip cookie for that path.
		return redirect_result(
			request,
			result.redirect_uri,
			query,
			oauth_cookie(request, raw_cookie, "/api/v1/accounts"),
		)
	}

	query := fmt.tprintf(
		"code=%s&state=%s",
		escape_query(result.code),
		escape_query(result.client_state),
	)
	return redirect_result(request, result.redirect_uri, query)
}

handle_token :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	if !request.has_content_length || !form_content(request) {
		return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")
	}
	params, count, parsed := parse_params(string(request.body))
	if !parsed do return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")
	items := params[:count]

	grant, grant_ok := param(items, "grant_type")
	code, code_ok := param(items, "code")
	redirect, redirect_ok := param(items, "redirect_uri")
	client_id, client_ok := param(items, "client_id")
	verifier, verifier_ok := param(items, "code_verifier")
	if grant_ok && grant != "authorization_code" {
		return oauth_error(
			request,
			.Bad_Request,
			"unsupported_grant_type",
			"unsupported_grant_type",
		)
	}
	if !grant_ok ||
	   !code_ok ||
	   !redirect_ok ||
	   !client_ok ||
	   !verifier_ok ||
	   grant == "" ||
	   code == "" ||
	   redirect == "" ||
	   client_id == "" ||
	   verifier == "" {
		return oauth_error(request, .Bad_Request, "invalid_request", "invalid_request")
	}
	if config.client_id == "" || client_id != config.client_id {
		return oauth_error(request, .Bad_Request, "invalid_client", "invalid_client")
	}

	now := unix_now()
	session, token, outcome := redeem_authorization(
		conn.database,
		token_hash(code),
		config.client_id,
		redirect,
		code_challenge(verifier),
		now,
	)
	if outcome.kind == .Not_Found do return oauth_error(request, .Bad_Request, "invalid_grant", "invalid_grant")
	if outcome.kind != .Ok do return failed_response(outcome, "Could not redeem the authorization code")

	view := Token_View {
		access_token = token,
		token_type   = "Bearer",
		expires_in   = session.expires_at - now,
		account_id   = session.account_id,
		user_id      = session.user_id,
		session_id   = session.id,
	}
	return json_response(request, .OK, view, session_cookie(request, config, token, false))
}

handle_link :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	account_id, id_ok := parse_id(server.path_value(request, "id"))
	if !id_ok do return api_error(request, .Bad_Request, "invalid_request")

	input: Link_Input
	if status := server.read_json(request, &input); status != .None {
		if status == .Bad_Request do return api_error(request, .Bad_Request, "invalid_request")
		return {status = status}
	}
	if input.state == "" do return api_error(request, .Bad_Request, "invalid_request")

	raw_cookie := cookie_value(server.header_value(request, "Cookie"), "oauth_state")
	if raw_cookie == "" do return api_error(request, .Not_Found, "not_found")
	now := unix_now()
	open_session := input.password != ""
	proof: Account_Proof

	if open_session {
		account, found, outcome := find_account_by_id(conn.database, account_id)
		if outcome.kind != .Ok do return failed_response(outcome, "Could not read the account")
		if !found do return api_error(request, .Not_Found, "not_found")
		if !check_password(input.password, account.password_hash) {
			return api_error(request, .Unauthorized, "invalid_credentials")
		}
		proof = {
			account_id    = account.id,
			password_hash = account.password_hash,
		}
	} else {
		session, response, ok := authenticated_session(conn, request)
		if !ok {
			if response.status == .Not_Found do return api_error(request, .Unauthorized, "invalid_credentials")
			return response
		}
		if session.account_id != account_id do return api_error(request, .Unauthorized, "invalid_credentials")
		var_response: server.Response
		proof, var_response, ok = account_proof(conn, request, "", false)
		if !ok do return var_response
	}

	result, outcome := attach_identity(
		conn.database,
		account_id,
		"",
		"",
		token_hash(input.state),
		token_hash(raw_cookie),
		now,
		open_session,
		proof,
	)
	if outcome.kind == .Not_Found do return api_error(request, .Not_Found, "not_found")
	if outcome.kind == .Conflict do return api_error(request, .Conflict, "identity_exists")
	if outcome.kind != .Ok do return failed_response(outcome, "Could not link the provider")

	if result.created_session {
		view := Link_Session_View {
			provider   = result.provider,
			account_id = account_id,
			user_id    = result.user_id,
			session    = session_view(result.session),
		}
		return json_response(
			request,
			.Created,
			view,
			session_cookie(request, config, result.token, false),
		)
	}
	return json_response(
		request,
		.Created,
		Link_View{provider = result.provider, account_id = account_id, user_id = result.user_id},
	)
}
