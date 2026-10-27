package auth

import db "shared:kakunou"
import server "shared:saba"
import json "core:encoding/json"
import fmt "core:fmt"
import log "core:log"
import strings "core:strings"

failed_response :: proc(outcome: Outcome, operation: string) -> server.Response {
	if outcome.kind == .Failed do db.log_error(outcome.err, operation)
	return {status = .Internal_Server_Error}
}

redirect_failure :: proc(
	request: ^server.Request,
	row: Transaction_Row,
	outcome: Outcome,
	operation: string,
) -> server.Response {
	if outcome.kind == .Failed do db.log_error(outcome.err, operation)
	if outcome.kind == .Failed {
		return redirect_error(
			request,
			row.redirect_uri,
			"server_error",
			"server_error",
			row.client_state,
		)
	}
	return redirect_error(
		request,
		row.redirect_uri,
		"invalid_request",
		"invalid_request",
		row.client_state,
	)
}

json_response :: proc(
	request: ^server.Request,
	status: server.HTTP_Status,
	payload: $T,
	cookies: ..string,
) -> server.Response {
	body, err := json.marshal(payload, allocator = request.allocator)
	if err != nil {
		log.error("Could not encode the authorization response")
		return {status = .Internal_Server_Error}
	}
	return respond(request, status, "application/json", string(body), "", cookies)
}

api_error :: proc(
	request: ^server.Request,
	status: server.HTTP_Status,
	code: string,
) -> server.Response {
	return json_response(request, status, API_Error{error = code})
}

oauth_error :: proc(
	request: ^server.Request,
	status: server.HTTP_Status,
	code, description: string,
) -> server.Response {
	return json_response(
		request,
		status,
		OAuth_Error{error = code, error_description = description},
	)
}

redirect_error :: proc(
	request: ^server.Request,
	uri, code, description, state: string,
) -> server.Response {
	query := fmt.tprintf("error=%s", escape_query(code))
	if description != "" do query = fmt.tprintf("%s&error_description=%s", query, escape_query(description))
	if state != "" && header_safe(state) do query = fmt.tprintf("%s&state=%s", query, escape_query(state))
	return redirect_result(request, uri, query)
}

redirect_result :: proc(
	request: ^server.Request,
	uri, query: string,
	cookies: ..string,
) -> server.Response {
	separator := "&" if strings.contains(uri, "?") else "?"
	location := fmt.aprintf("%s%s%s", uri, separator, query, allocator = request.allocator)
	if location == "" || !header_safe(location) {
		log.error("Could not build an authorization redirect")
		return {status = .Internal_Server_Error}
	}
	return respond(request, .Found, "", "", location, cookies)
}

respond :: proc(
	request: ^server.Request,
	status: server.HTTP_Status,
	content_type, body, location: string,
	cookies: []string,
) -> server.Response {
	headers: [6]server.Header
	headers[0] = {"Cache-Control", "no-store"}
	headers[1] = {"Pragma", "no-cache"}
	count := 2
	if content_type != "" && body != "" {
		headers[count] = {"Content-Type", content_type}
		count += 1
	}
	if location != "" {
		headers[count] = {"Location", location}
		count += 1
	}
	for cookie in cookies {
		if cookie == "" || count == len(headers) do continue
		headers[count] = {"Set-Cookie", cookie}
		count += 1
	}
	payload: []u8
	if body != "" do payload = transmute([]u8)body
	return server.make_response(request, status, headers[:count], payload)
}

session_view :: proc(session: Session_Record) -> Session_View {
	return {
		id = session.id,
		user_id = session.user_id,
		account_id = session.account_id,
		email = session.email,
		expires_at = session.expires_at,
		email_verified = session.verified,
	}
}

session_cookie :: proc(
	request: ^server.Request,
	config: ^Config,
	token: string,
	clear: bool,
) -> string {
	secure := ""
	if !config.development do secure = "; Secure"
	max_age := 0 if clear else int(SESSION_SECONDS)
	return fmt.aprintf(
		"session=%s; HttpOnly; SameSite=Lax; Path=/%s; Max-Age=%d",
		token,
		secure,
		max_age,
		allocator = request.allocator,
	)
}

// SameSite=None lets Apple post the callback from appleid.apple.com. Secure is required with it.

oauth_cookie :: proc(request: ^server.Request, token, path: string) -> string {
	return fmt.aprintf(
		"oauth_state=%s; HttpOnly; Secure; SameSite=None; Path=%s; Max-Age=%d",
		token,
		path,
		int(OAUTH_SECONDS),
		allocator = request.allocator,
	)
}
