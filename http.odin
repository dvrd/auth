package auth

import strings "core:strings"
import server "shared:saba"
import core "core"
import time "core:time"
import db "shared:kakunou"
import json "core:encoding/json"
import fmt "core:fmt"
import log "core:log"
import mapping "http"
import sqlite "sqlite"

Auth_Handler :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response

AUTH_ROUTES :: [?]struct {
	method, pattern: string,
	handler:         Auth_Handler,
} {
	{"GET", "/api/v1/oauth/authorize", handle_authorize},
	{"GET", "/api/v1/oauth/providers/:provider/callback", handle_callback},
	{"POST", "/api/v1/oauth/providers/:provider/callback", handle_callback},
	{"POST", "/api/v1/oauth/token", handle_token},
	{"POST", "/api/v1/accounts/:id/identities", handle_link},
	{"POST", "/api/v1/accounts", handle_create_account},
	{"POST", "/api/v1/sessions", handle_create_session},
	{"GET", "/api/v1/sessions/:id", handle_get_session},
	{"DELETE", "/api/v1/sessions/:id", handle_delete_session},
	{"GET", "/api/v1/sessions", handle_list_sessions},
	{"DELETE", "/api/v1/account/sessions/:id", handle_revoke_session},
	{"GET", "/api/v1/session", handle_current_session},
	{"DELETE", "/api/v1/session", handle_end_session},
	{"DELETE", "/api/v1/sessions", handle_end_all_sessions},
	{"GET", "/api/v1/account", handle_account},
	{"PATCH", "/api/v1/account/password", handle_password_change},
	{"POST", "/api/v1/account/email", handle_email_change},
	{"DELETE", "/api/v1/account", handle_account_delete},
	{"DELETE", "/api/v1/account/identities/:provider", handle_identity_unlink},
	{"POST", "/api/v1/email/verification", handle_email_request},
	{"POST", "/api/v1/email/verify", handle_email_redeem},
	{"POST", "/api/v1/magic-links", handle_email_request},
	{"POST", "/api/v1/magic-links/redeem", handle_email_redeem},
	{"POST", "/api/v1/password/resets", handle_email_request},
	{"POST", "/api/v1/password/resets/redeem", handle_email_redeem},
	{"POST", "/api/v1/email/confirm", handle_email_redeem},
	{"GET", "/api/v1/auth/config", handle_public_config},
}

route_handler :: proc(request: ^server.Request) -> Auth_Handler {
	if request == nil do return nil
	for route in AUTH_ROUTES {
		if server.match_route(request, route.method, route.pattern) do return route.handler
	}
	return nil
}

handles :: proc(request: ^server.Request) -> bool {
	return route_handler(request) != nil
}

handle :: proc(conn: ^server.Connection, request: ^server.Request) -> server.Response {
	response := handle_request(conn, request)
	if request == nil do return response
	for header in response.headers {
		if strings.equal_fold(header.name, "Cache-Control") do return response
	}
	headers := make([]server.Header, len(response.headers) + 2, request.allocator)
	copy(headers, response.headers)
	headers[len(response.headers)] = {"Cache-Control", "no-store"}
	headers[len(response.headers) + 1] = {"Pragma", "no-cache"}
	response.headers = headers
	return response
}

handle_request :: proc(conn: ^server.Connection, request: ^server.Request) -> server.Response {
	config := cast(^Config)context.user_ptr
	if config == nil || conn == nil || conn.database == nil || request == nil {
		return {status = .Internal_Server_Error}
	}
	return legacy_handle(conn, request, config)
}
handle_authorize :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_callback :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_token :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_link :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_create_account :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_create_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_get_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_delete_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_list_sessions :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_revoke_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_current_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_end_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_end_all_sessions :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_account :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_password_change :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_email_change :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_account_delete :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_identity_unlink :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_email_request :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_email_redeem :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}
handle_public_config :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {return legacy_handle(conn, request, config)}

Param :: struct {
	key:   string,
	value: string,
}

authenticated_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
) -> (
	session: Session_Record,
	response: server.Response,
	ok: bool,
) {
	token := presented_token(request)
	if token == "" {
		response = api_error(request, .Not_Found, "not_found")
		return
	}
	found: bool
	outcome: Outcome
	session, found, outcome = find_session(conn.database, token_hash(token), unix_now())
	if outcome.kind != .Ok {
		response = failed_response(outcome, "Could not read the session")
		return
	}
	if !found {
		response = api_error(request, .Not_Found, "not_found")
		return
	}
	ok = true
	return
}

authorize_params_ok :: proc(config: ^Config, params: []Param) -> bool {
	client_id, client_ok := param(params, "client_id")
	redirect, redirect_ok := param(params, "redirect_uri")
	state, state_ok := param(params, "state")
	challenge, challenge_ok := param(params, "code_challenge")
	method, method_ok := param(params, "code_challenge_method")
	_, provider_ok := param(params, "provider")
	response_type, response_ok := param(params, "response_type")
	if !client_ok ||
	   !redirect_ok ||
	   !state_ok ||
	   !challenge_ok ||
	   !method_ok ||
	   !provider_ok ||
	   !response_ok {
		return false
	}
	if response_type != "code" || method != "S256" do return false
	if client_id != config.client_id do return false
	if !redirect_allowed(config, redirect) || !state_ok_value(state) || !challenge_ok_value(challenge) do return false
	for item in params {
		if !authorize_key(item.key) do return false
	}
	return true
}

authorize_key :: core.authorize_key
redirect_allowed :: core.redirect_allowed
provider_ready :: core.provider_ready
state_ok_value :: core.state_ok_value
challenge_ok_value :: core.challenge_ok_value
header_safe :: core.header_safe

form_content :: proc(request: ^server.Request) -> bool {
	return strings.equal_fold(media_type(request), "application/x-www-form-urlencoded")
}

media_type :: proc(request: ^server.Request) -> string {
	value := server.header_value(request, "Content-Type")
	if cut := strings.index_byte(value, ';'); cut >= 0 do value = value[:cut]
	return strings.trim_space(value)
}

presented_token :: proc(request: ^server.Request) -> string {
	authorization := server.header_value(request, "Authorization")
	if authorization != "" {
		if !strings.has_prefix(authorization, "Bearer ") do return ""
		return strings.trim_space(authorization[len("Bearer "):])
	}
	return cookie_value(server.header_value(request, "Cookie"), "session")
}

parse_params :: proc(text: string) -> (params: [16]Param, count: int, ok: bool) {
	ok = true
	rest := text
	for {
		part, more := strings.split_iterator(&rest, "&")
		if !more do break
		if part == "" do continue
		if count == len(params) {
			ok = false
			return
		}
		key_text := part
		value_text := ""
		if cut := strings.index_byte(part, '='); cut >= 0 {
			key_text = part[:cut]
			value_text = part[cut + 1:]
		}
		key, key_ok := decode_component(key_text)
		value, value_ok := decode_component(value_text)
		if !key_ok ||
		   !value_ok ||
		   key == "" ||
		   strings.contains_rune(key, 0) ||
		   strings.contains_rune(value, 0) {
			ok = false
			return
		}
		for previous in params[:count] {
			if previous.key == key {
				ok = false
				return
			}
		}
		params[count] = {key, value}
		count += 1
	}
	return
}

param :: proc(params: []Param, key: string) -> (value: string, ok: bool) {
	for index := len(params) - 1; index >= 0; index -= 1 {
		if params[index].key == key do return params[index].value, true
	}
	return
}

decode_component :: proc(value: string) -> (text: string, ok: bool) {
	buffer, err := make([]byte, len(value), context.temp_allocator)
	if err != nil do return
	used := 0
	index := 0
	for index < len(value) {
		character := value[index]
		if character == '+' {
			buffer[used] = ' '
			used += 1
			index += 1
			continue
		}
		if character != '%' {
			buffer[used] = character
			used += 1
			index += 1
			continue
		}
		if index + 2 >= len(value) do return
		hi, hi_ok := hex_digit(value[index + 1])
		lo, lo_ok := hex_digit(value[index + 2])
		if !hi_ok || !lo_ok do return
		buffer[used] = byte((hi << 4) | lo)
		used += 1
		index += 3
	}
	return string(buffer[:used]), true
}

hex_digit :: proc(character: byte) -> (digit: int, ok: bool) {
	switch character {
	case '0' ..= '9':
		return int(character - '0'), true
	case 'a' ..= 'f':
		return int(character - 'a' + 10), true
	case 'A' ..= 'F':
		return int(character - 'A' + 10), true
	}
	return
}

cookie_value :: proc(header, name: string) -> string {
	found := ""
	rest := header
	for {
		part, more := strings.split_iterator(&rest, ";")
		if !more do break
		part = strings.trim_space(part)
		cut := strings.index_byte(part, '=')
		if cut <= 0 do continue
		if part[:cut] == name do found = strings.trim_space(part[cut + 1:])
	}
	return found
}

parse_id :: proc(value: string) -> (id: i64, ok: bool) {
	if value == "" do return
	for character in value {
		if character < '0' || character > '9' do return
		digit := i64(character - '0')
		if id > (max(i64) - digit) / 10 do return
		id = id * 10 + digit
	}
	ok = id > 0
	return
}

unix_now :: proc() -> i64 {
	return time.to_unix_seconds(time.now())
}

provider_env :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "GOOGLE"
	case .Apple:
		return "APPLE"
	case .GitHub:
		return "GITHUB"
	case .Twitter:
		return "TWITTER"
	}
	return ""
}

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

Email_Input :: mapping.Email_Input
