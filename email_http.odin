package auth

import server "shared:saba"
import "core:log"

Email_Input :: struct {
	email:    string `json:"email"`,
	token:    string `json:"token"`,
	password: string `json:"password"`,
}

handle_email_request :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Email_Input
	if status := server.read_json(request, &input); status != .None do return api_error(request, status, "invalid_request")
	email, valid := normalize_email(input.email)
	if !valid do return api_error(request, .Bad_Request, "invalid_email")
	if !account_allowed(config, email) do return rate_response(request)
	if !mail_ready(config) do return api_error(request, .Service_Unavailable, "email_unavailable")
	purpose := "verify"
	if request.path == "/api/v1/magic-links" do purpose = "magic"
	if request.path == "/api/v1/password/resets" do purpose = "reset"
	account, found, outcome := find_account_by_email(conn.database, email)
	if outcome.kind != .Ok do return failed_response(outcome, "Could not request email link")
	if found && !(purpose == "verify" && account.verified_at > 0) {
		token, issued := issue_email_token(conn.database, account.id, email, purpose, unix_now())
		if issued.kind != .Ok do return failed_response(issued, "Could not request email link")
		if token != "" && !send_account_link(config, email, purpose, token) {
			log.error("Could not deliver auth email")
		}
	}
	// Existing, missing, verified, and resend-cooldown accounts share one response.
	return json_response(request, .Accepted, struct {
		message: string,
	}{"If an eligible account exists, an email will arrive shortly."})
}

handle_email_redeem :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Email_Input
	if status := server.read_json(request, &input); status != .None do return api_error(request, status, "invalid_request")
	if !challenge_ok_value(input.token) do return api_error(request, .Bad_Request, "invalid_or_expired_link")
	purpose := "verify"
	switch request.path {
	case "/api/v1/magic-links/redeem":
		purpose = "magic"
	case "/api/v1/password/resets/redeem":
		purpose = "reset"
	case "/api/v1/email/confirm":
		purpose = "email_change"
	}
	hashed := ""
	if purpose == "reset" {
		if !password_ok(input.password) do return api_error(request, .Bad_Request, "invalid_password")
		var_ok: bool
		hashed, var_ok = hash_password(input.password)
		if !var_ok do return api_error(request, .Internal_Server_Error, "server_error")
	}
	session, token, outcome := redeem_email_token(
		conn.database,
		input.token,
		purpose,
		hashed,
		unix_now(),
	)
	if outcome.kind == .Not_Found do return api_error(request, .Bad_Request, "invalid_or_expired_link")
	if outcome.kind == .Conflict do return api_error(request, .Conflict, "email_exists")
	if outcome.kind != .Ok do return failed_response(outcome, "Could not redeem email link")
	log.infof("auth event=email_%s", purpose)
	if purpose == "magic" do return json_response(request, .Created, session_view(session), session_cookie(request, config, token, false))
	if purpose == "reset" || purpose == "email_change" {
		return respond(
			request,
			.No_Content,
			"",
			"",
			"",
			[]string{session_cookie(request, config, "", true)},
		)
	}
	return respond(request, .No_Content, "", "", "", nil)
}

handle_email_change :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	input: Account_Mutation
	if status := server.read_json(request, &input); status != .None do return api_error(request, status, "invalid_request")
	email, valid := normalize_email(input.email)
	if !valid do return api_error(request, .Bad_Request, "invalid_email")
	if !account_allowed(config, email) do return rate_response(request)
	proof, response, ok := account_proof(conn, request, input.password, true)
	if !ok do return response
	if !mail_ready(config) do return api_error(request, .Service_Unavailable, "email_unavailable")
	_, existing, outcome := find_account_by_email(conn.database, email)
	if outcome.kind != .Ok do return failed_response(outcome, "Could not change email")
	if existing do return api_error(request, .Conflict, "email_exists")
	token, issued := issue_email_token(
		conn.database,
		proof.account_id,
		email,
		"email_change",
		unix_now(),
		proof,
	)
	if issued.kind == .Not_Found do return api_error(request, .Unauthorized, "unauthorized")
	if issued.kind != .Ok do return failed_response(issued, "Could not change email")
	if token != "" && !send_account_link(config, email, "email_change", token) do return api_error(request, .Service_Unavailable, "email_unavailable")
	return json_response(request, .Accepted, struct {
		message: string,
	}{"Check your new address to confirm the change."})
}
