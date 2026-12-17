package auth_http

import core "../core"
import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:strings"
import "shared:async"

Config :: core.Config
Provider :: core.Provider
Session_Record :: core.Session_Record
Credentials :: core.Credentials
Link_Input :: core.Link_Input
Session_View :: core.Session_View
Token_View :: core.Token_View
Link_View :: core.Link_View
Link_Session_View :: core.Link_Session_View
API_Error :: core.API_Error
OAuth_Error :: core.OAuth_Error
SESSION_SECONDS :: core.SESSION_SECONDS
OAUTH_SECONDS :: core.OAUTH_SECONDS
header_safe :: core.header_safe

Account_Mutation :: struct {
	password:     string `json:"password"`,
	new_password: string `json:"new_password"`,
	email:        string `json:"email"`,
	confirmation: string `json:"confirmation"`,
}
Email_Input :: struct {
	email:    string `json:"email"`,
	token:    string `json:"token"`,
	password: string `json:"password"`,
}
dispatch :: proc(s: ^core.Service, c: core.Call, r: ^Routed_Request) -> async.HTTP_Response {
	cfg := s.config
	token := presented_token(r)
	#partial switch r.route.id {
	case .handle_public_config:
		p: [4]string
		n := 0
		callback := fmt.aprintf("%s/oauth/callback", cfg.public_origin, allocator = r.allocator)
		if core.redirect_allowed(cfg, callback) {
			for provider in Provider {
				if cfg.providers[provider].client_id != "" {
					p[n] = core.PROVIDERS[provider].name
					n += 1
				}
			}
		}
		return json_response(r, .OK, struct {
			client_id, redirect_uri: string,
			providers:               []string,
			email_enabled:           bool,
		}{cfg.client_id, callback, p[:n], s.mail.send != nil})
	case .handle_create_account:
		input: Credentials
		if status := read_json(r, &input); status != .None {
			return input_failure(r, status)
		}
		view, e := core.create_account(s, c, input)
		if e.kind != .None {
			return failure_response(r, e)
		}
		return json_response(r, .Created, view)
	case .handle_create_session:
		input: Credentials
		if status := read_json(r, &input); status != .None {
			return input_failure(r, status)
		}
		result, e := core.create_session(s, c, input)
		if e.kind != .None {
			return failure_response(r, e)
		}
		return json_response(r, .Created, session_view(result.session), session_cookie(r, cfg, result.token, false))
	case .handle_current_session, .handle_get_session:
		row, e := core.restore_session(s, c, token)
		if e.kind != .None {
			if r.route.id == .handle_get_session && e.kind == .Unauthorized {
				return api_error(r, .Not_Found, "not_found")
			}

			return failure_response(r, e)
		}
		if r.route.id == .handle_get_session {
			if id, ok := parse_id(r.route.value); !ok || row.id != id {
				return api_error(r, .Not_Found, "not_found")
			}
		}
		return json_response(r, .OK, session_view(row))
	case .handle_end_session, .handle_delete_session:
		e: core.Failure
		if r.route.id == .handle_delete_session {
			id, _ := parse_id(r.route.value)
			e = core.end_session_id(s, c, token, id)
		} else {
			e = core.end_session(s, c, token)
		}
		if e.kind != .None {
			return failure_response(r, e)
		}
		return no_content(r, cfg, true)
	case .handle_list_sessions:
		rows, e := core.list_sessions(s, c, token)
		if e.kind != .None {
			return failure_response(r, e)
		}
		return json_response(r, .OK, rows)
	case .handle_revoke_session:
		id, _ := parse_id(r.route.value)
		current, e := core.revoke_session(s, c, token, id)
		if e.kind != .None {
			return failure_response(r, e)
		}
		return no_content(r, cfg, current)
	case .handle_account:
		result, e := core.account(s, c, token)
		if e.kind != .None {
			return failure_response(r, e)
		}
		p: [4]string
		n := 0
		for provider in Provider {
			if result.providers[provider] {
				p[n] = core.PROVIDERS[provider].name
				n += 1
			}
		}
		a := result.account
		return json_response(r, .OK, struct {
			id, user_id, email:           string,
			email_verified, has_password: bool,
			providers:                    []string,
		} {
			fmt.aprintf("%d", a.id, allocator = r.allocator),
			fmt.aprintf("%d", a.user_id, allocator = r.allocator),
			a.email,
			a.verified_at > 0,
			a.password_hash != "",
			p[:n],
		})
	case .handle_end_all_sessions, .handle_password_change, .handle_account_delete, .handle_identity_unlink:
		input: Account_Mutation
		action: core.Account_Action = .Logout_All
		value := ""
		if r.route.id != .handle_end_all_sessions {
			if r.route.id == .handle_identity_unlink {
				if _, known := core.provider_from_name(r.route.value); !known {
					return api_error(r, .Not_Found, "not_found")
				}
			}

			if status := read_json(r, &input); status != .None {
				return api_error(r, status, "invalid_request")
			}

			#partial switch r.route.id {
			case .handle_password_change:
				action, value = .Password, input.new_password
			case .handle_account_delete:
				action, value = .Delete, input.confirmation
			case .handle_identity_unlink:
				action, value = .Unlink, r.route.value
			case:
			}
		}
		if e := core.mutate_account(s, c, token, input.password, action, value); e.kind != .None {
			return failure_response(r, e)
		}
		return no_content(r, cfg, true)
	case .handle_email_request:
		input: Email_Input
		if status := read_json(r, &input); status != .None {
			return api_error(r, status, "invalid_request")
		}
		p: core.Token_Purpose = .Verify
		if r.path == "/api/v1/magic-links" {
			p = .Magic
		}
		if r.path == "/api/v1/password/resets" {
			p = .Reset
		}
		if e := core.request_email(s, c, input.email, p); e.kind != .None {
			return failure_response(r, e)
		}
		return json_response(r, .Accepted, struct {
			message: string,
		}{"If an eligible account exists, an email will arrive shortly."})
	case .handle_email_redeem:
		input: Email_Input
		if status := read_json(r, &input); status != .None {
			return api_error(r, status, "invalid_request")
		}
		p: core.Token_Purpose = .Verify
		switch r.path {
		case "/api/v1/magic-links/redeem":
			p = .Magic
		case "/api/v1/password/resets/redeem":
			p = .Reset
		case "/api/v1/email/confirm":
			p = .Email_Change
		case:
		}
		result, e := core.redeem_email(s, c, input.token, input.password, p)
		if e.kind != .None {
			return failure_response(r, e)
		}
		if p == .Magic {
			return json_response(
				r,
				.Created,
				session_view(result.session),
				session_cookie(r, cfg, result.token, false),
			)
		}
		return no_content(r, cfg, p == .Reset || p == .Email_Change)
	case .handle_email_change:
		input: Account_Mutation
		if status := read_json(r, &input); status != .None {
			return api_error(r, status, "invalid_request")
		}
		if e := core.change_email(s, c, token, input.password, input.email); e.kind != .None {
			return failure_response(r, e)
		}
		return json_response(r, .Accepted, struct {
				message: string,
			}{"Check your new address to confirm the change."})
	case .handle_authorize:
		return authorize(s, c, r)
	case .handle_callback:
		return callback(s, c, r)
	case .handle_token:
		return authorization_token(s, c, r)
	case .handle_link:
		id, valid := parse_id(r.route.value)
		if !valid {
			return api_error(r, .Bad_Request, "invalid_request")
		}
		input: Link_Input
		if status := read_json(r, &input); status != .None {
			return input_failure(r, status)
		}
		result, e := core.link_identity(
			s,
			c,
			{
				account_id = id,
				state = input.state,
				cookie = cookie_value(header_value(r, "Cookie"), "oauth_state"),
				session_token = token,
				password = input.password,
			},
		)
		if e.kind != .None {
			return failure_response(r, e)
		}
		if result.created_session {
			return json_response(
				r,
				.Created,
				Link_Session_View {
					provider = result.provider,
					account_id = id,
					user_id = result.user_id,
					session = session_view(result.session),
				},
				session_cookie(r, cfg, result.token, false),
			)
		}
		return json_response(
			r,
			.Created,
			Link_View{provider = result.provider, account_id = id, user_id = result.user_id},
		)
	case:
		return {status = .Not_Found}
	}
}
// 204, expiring the session cookie when the request ended that session.
no_content :: proc(r: ^Routed_Request, cfg: ^Config, clear_session: bool) -> async.HTTP_Response {
	if !clear_session {
		return respond(r, .No_Content, "", "", "", nil)
	}

	return respond(r, .No_Content, "", "", "", {session_cookie(r, cfg, "", true)})
}

input_failure :: proc(r: ^Routed_Request, status: async.HTTP_Status) -> async.HTTP_Response {
	if status == .Bad_Request {
		return api_error(r, status, "invalid_request")
	}

	return {status = status}
}

invalid_oauth_request :: proc(r: ^Routed_Request) -> async.HTTP_Response {
	return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
}

// A received request with the route it matched and the allocator of its Call.
Routed_Request :: struct {
	using http: ^async.HTTP_Received_Request,
	allocator:  mem.Allocator,
	route:      Route,
}
Route_ID :: enum {
	None,
	handle_authorize,
	handle_callback,
	handle_token,
	handle_link,
	handle_create_account,
	handle_create_session,
	handle_get_session,
	handle_delete_session,
	handle_list_sessions,
	handle_revoke_session,
	handle_current_session,
	handle_end_session,
	handle_end_all_sessions,
	handle_account,
	handle_password_change,
	handle_email_change,
	handle_account_delete,
	handle_identity_unlink,
	handle_email_request,
	handle_email_redeem,
	handle_public_config,
}
Route :: struct {
	id:                   Route_ID,
	pattern, name, value: string,
}
ROUTES :: [?]struct {
	method:  async.HTTP_Method,
	pattern: string,
	id:      Route_ID,
} {
	{.GET, "/api/v1/oauth/authorize", .handle_authorize},
	{.GET, "/api/v1/oauth/providers/:provider/callback", .handle_callback},
	{.POST, "/api/v1/oauth/providers/:provider/callback", .handle_callback},
	{.POST, "/api/v1/oauth/token", .handle_token},
	{.POST, "/api/v1/accounts/:id/identities", .handle_link},
	{.POST, "/api/v1/accounts", .handle_create_account},
	{.POST, "/api/v1/sessions", .handle_create_session},
	{.GET, "/api/v1/sessions/:id", .handle_get_session},
	{.DELETE, "/api/v1/sessions/:id", .handle_delete_session},
	{.GET, "/api/v1/sessions", .handle_list_sessions},
	{.DELETE, "/api/v1/account/sessions/:id", .handle_revoke_session},
	{.GET, "/api/v1/session", .handle_current_session},
	{.DELETE, "/api/v1/session", .handle_end_session},
	{.DELETE, "/api/v1/sessions", .handle_end_all_sessions},
	{.GET, "/api/v1/account", .handle_account},
	{.PATCH, "/api/v1/account/password", .handle_password_change},
	{.POST, "/api/v1/account/email", .handle_email_change},
	{.DELETE, "/api/v1/account", .handle_account_delete},
	{.DELETE, "/api/v1/account/identities/:provider", .handle_identity_unlink},
	{.POST, "/api/v1/email/verification", .handle_email_request},
	{.POST, "/api/v1/email/verify", .handle_email_redeem},
	{.POST, "/api/v1/magic-links", .handle_email_request},
	{.POST, "/api/v1/magic-links/redeem", .handle_email_redeem},
	{.POST, "/api/v1/password/resets", .handle_email_request},
	{.POST, "/api/v1/password/resets/redeem", .handle_email_redeem},
	{.POST, "/api/v1/email/confirm", .handle_email_redeem},
	{.GET, "/api/v1/auth/config", .handle_public_config},
}
match :: proc(method: async.HTTP_Method, path: string) -> (Route, bool) {
	for r in ROUTES {
		if method != r.method {
			continue
		}

		colon := strings.index_byte(r.pattern, ':')

		if colon < 0 {
			if path == r.pattern {
				return {id = r.id, pattern = r.pattern}, true
			}

			continue
		}

		prefix := r.pattern[:colon]

		if !strings.has_prefix(path, prefix) {
			continue
		}

		rest := r.pattern[colon + 1:]
		end := strings.index_byte(rest, '/')
		name, suffix := rest, ""

		if end >= 0 {
			name, suffix = rest[:end], rest[end:]
		}

		v := path[len(prefix):]

		if !strings.has_suffix(v, suffix) || len(v) <= len(suffix) {
			continue
		}

		v = v[:len(v) - len(suffix)]

		if strings.contains(v, "/") {
			continue
		}

		return {id = r.id, pattern = r.pattern, name = name, value = v}, true
	}

	return {}, false
}
header_value :: proc(r: ^Routed_Request, name: string) -> string {
	for h in r.headers {
		if strings.equal_fold(h.name, name) {
			return h.value
		}
	}

	return ""
}
// HTTP/1.1 announces a body in a field; HTTP/2 and HTTP/3 may just send one.
body_sent :: proc(r: ^Routed_Request) -> bool {
	return(
		len(r.body) > 0 ||
		header_value(r, "Content-Length") != "" ||
		header_value(r, "Transfer-Encoding") != "" \
	)
}
read_json :: proc(r: ^Routed_Request, input: ^$T) -> async.HTTP_Status {
	if !strings.equal_fold(media_type(r), "application/json") {
		return .Unsupported_Media_Type
	}

	if !body_sent(r) {
		return .Length_Required
	}

	if e := json.unmarshal(r.body, input, allocator = r.allocator); e != nil {
		return .Internal_Server_Error if e == .Out_Of_Memory else .Bad_Request
	}

	return .None
}
// Answers one request of auth's API. The route it matched is returned for the
// host's metrics; an unmatched request is a 404 with an empty route.
handle :: proc(
	s: ^core.Service,
	c: core.Call,
	request: ^async.HTTP_Received_Request,
) -> (
	response: async.HTTP_Response,
	route: Route,
) {
	if request == nil {
		return {status = .Internal_Server_Error}, {}
	}

	matched: bool
	route, matched = match(request.method, request.path)

	if !matched {
		return {status = .Not_Found}, {}
	}

	routed := Routed_Request{request, c.allocator, route}

	return answer(s, c, &routed), route
}

answer :: proc(s: ^core.Service, c: core.Call, r: ^Routed_Request) -> async.HTTP_Response {
	admitted, e := core.admit_request(s, c, r.method != .GET || strings.has_prefix(r.path, "/api/v1/oauth/"))

	if e.kind != .None {
		return failure_response(r, e)
	}

	response := dispatch(s, admitted, r)

	for h in response.headers {
		if strings.equal_fold(h.name, "Cache-Control") {
			return response
		}
	}

	fields, error := make([]async.HTTP_Header, len(response.headers) + 2, r.allocator)

	if error != nil {
		return {status = .Internal_Server_Error}
	}

	copy(fields, response.headers)
	fields[len(response.headers)] = {"Cache-Control", "no-store"}
	fields[len(response.headers) + 1] = {"Pragma", "no-cache"}
	response.headers = fields

	return response
}
failure_response :: proc(r: ^Routed_Request, e: core.Failure) -> async.HTTP_Response {
	status: async.HTTP_Status
	#partial switch e.kind {
	case .None:
		return {status = .No_Content}
	case .Invalid_Input:
		status = .Bad_Request
	case .Unauthorized:
		status = .Unauthorized
	case .Not_Found:
		status = .Not_Found
	case .Conflict:
		status = .Conflict
	case .Rate_Limited:
		status = .Too_Many_Requests
	case .Mail_Unavailable:
		status = .Service_Unavailable
	case:
		status = .Internal_Server_Error
	}

	response := api_error(r, status, e.code)

	if e.kind == .Rate_Limited {
		fields, err := make([]async.HTTP_Header, len(response.headers) + 1, r.allocator)

		if err != nil {
			return {status = .Internal_Server_Error}
		}

		copy(fields, response.headers)
		fields[len(response.headers)] = {"Retry-After", "60"}
		response.headers = fields
	}

	return response
}

authorize :: proc(s: ^core.Service, c: core.Call, r: ^Routed_Request) -> async.HTTP_Response {
	params, count, ok := parse_params(r.query, r.allocator)

	if !ok {
		return invalid_oauth_request(r)
	}

	for p in params[:count] {
		if !core.authorize_key(p.key) {
			return invalid_oauth_request(r)
		}
	}

	i: core.Authorize_Input
	i.response_type, _ = param(params[:count], "response_type")
	i.client_id, _ = param(params[:count], "client_id")
	i.redirect_uri, _ = param(params[:count], "redirect_uri")
	i.state, _ = param(params[:count], "state")
	i.code_challenge, _ = param(params[:count], "code_challenge")
	i.code_challenge_method, _ = param(params[:count], "code_challenge_method")
	i.provider, _ = param(params[:count], "provider")
	result, e := core.begin_authorization(s, c, i)

	if e.kind != .None {
		if e.kind == .Not_Found {
			return async.HTTP_Response{status = .Not_Found}
		}

		if e.kind != .Invalid_Input {
			return failure_response(r, e)
		}

		if result.redirect_uri != "" {
			return redirect_error(r, result.redirect_uri, e.code, e.code, result.state)
		}

		return oauth_error(r, .Bad_Request, e.code, e.code)
	}

	return respond(r, .Found, "", "", result.location, {oauth_cookie(r, result.cookie, "/api/v1/oauth")})
}
callback :: proc(s: ^core.Service, c: core.Call, r: ^Routed_Request) -> async.HTTP_Response {
	text := r.query

	if r.method == .POST {
		if !body_sent(r) || !form_content(r) {
			return invalid_oauth_request(r)
		}

		text = string(r.body)
	}

	params, count, ok := parse_params(text, r.allocator)

	if !ok {
		return invalid_oauth_request(r)
	}

	i := core.Callback_Input {
		provider = r.route.value,
		cookie   = cookie_value(header_value(r, "Cookie"), "oauth_state"),
	}

	i.state, _ = param(params[:count], "state")
	i.code, _ = param(params[:count], "code")
	i.upstream_error, _ = param(params[:count], "error")
	result, e := core.complete_authorization(s, c, i)

	if e.kind != .None {
		if e.kind == .Not_Found {
			return async.HTTP_Response{status = .Not_Found}
		}

		if e.kind == .Store_Failed || e.kind == .Missing_Dependency {
			return failure_response(r, e)
		}

		if result.transaction.redirect_uri != "" {
			return redirect_error(r, result.transaction.redirect_uri, e.code, e.code, result.transaction.client_state)
		}

		return oauth_error(r, .Bad_Request, e.code, e.code)
	}

	login := result.login

	if login.kind == .Email_Exists {
		query := fmt.aprintf(
			"error=access_denied&error_description=email_exists&state=%s",
			core.escape_query(login.client_state, r.allocator),
			allocator = r.allocator,
		)
		return redirect_result(r, login.redirect_uri, query, oauth_cookie(r, result.cookie, "/api/v1/accounts"))
	}

	query := fmt.aprintf(
		"code=%s&state=%s",
		core.escape_query(login.code, r.allocator),
		core.escape_query(login.client_state, r.allocator),
		allocator = r.allocator,
	)

	return redirect_result(r, login.redirect_uri, query)
}
authorization_token :: proc(s: ^core.Service, c: core.Call, r: ^Routed_Request) -> async.HTTP_Response {
	if !body_sent(r) || !form_content(r) {
		return invalid_oauth_request(r)
	}

	params, count, ok := parse_params(string(r.body), r.allocator)

	if !ok {
		return invalid_oauth_request(r)
	}

	i: core.Authorization_Input
	i.grant_type, _ = param(params[:count], "grant_type")
	i.code, _ = param(params[:count], "code")
	i.redirect_uri, _ = param(params[:count], "redirect_uri")
	i.client_id, _ = param(params[:count], "client_id")
	i.verifier, _ = param(params[:count], "code_verifier")
	result, e := core.redeem_authorization(s, c, i)

	if e.kind != .None {
		if e.kind == .Invalid_Input {
			return oauth_error(r, .Bad_Request, e.code, e.code)
		}

		return failure_response(r, e)
	}

	now := s.clock.now_unix(s.clock.data)

	return json_response(
		r,
		.OK,
		Token_View {
			access_token = result.token,
			token_type = "Bearer",
			expires_in = result.session.expires_at - now,
			account_id = result.session.account_id,
			user_id = result.session.user_id,
			session_id = result.session.id,
		},
		session_cookie(r, s.config, result.token, false),
	)
}

Param :: struct {
	key, value: string,
}
form_content :: proc(request: ^Routed_Request) -> bool {
	return strings.equal_fold(media_type(request), "application/x-www-form-urlencoded")
}

media_type :: proc(request: ^Routed_Request) -> string {
	value := header_value(request, "Content-Type")
	if cut := strings.index_byte(value, ';'); cut >= 0 {
		value = value[:cut]
	}

	return strings.trim_space(value)
}

presented_token :: proc(request: ^Routed_Request) -> string {
	authorization := header_value(request, "Authorization")

	if authorization != "" {
		if !strings.has_prefix(authorization, "Bearer ") {
			return ""
		}
		return strings.trim_space(authorization[len("Bearer "):])
	}

	return cookie_value(header_value(request, "Cookie"), "session")
}

parse_params :: proc(text: string, allocator: mem.Allocator) -> (params: [16]Param, count: int, ok: bool) {
	ok = true
	rest := text

	for {
		part, more := strings.split_iterator(&rest, "&")
		if !more {
			break
		}
		if part == "" {
			continue
		}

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

		key, key_ok := decode_component(key_text, allocator)
		value, value_ok := decode_component(value_text, allocator)

		if !key_ok || !value_ok || key == "" || strings.contains_rune(key, 0) || strings.contains_rune(value, 0) {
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
		if params[index].key == key {
			return params[index].value, true
		}
	}

	return
}

decode_component :: proc(value: string, allocator: mem.Allocator) -> (text: string, ok: bool) {
	buffer, err := make([]byte, len(value), allocator)
	if err != nil {
		return
	}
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

		if index + 2 >= len(value) {
			return
		}
		hi, hi_ok := hex_digit(value[index + 1])
		lo, lo_ok := hex_digit(value[index + 2])
		if !hi_ok || !lo_ok {
			return
		}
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
		if !more {
			break
		}
		part = strings.trim_space(part)
		cut := strings.index_byte(part, '=')
		if cut <= 0 {
			continue
		}
		if part[:cut] == name {
			found = strings.trim_space(part[cut + 1:])
		}
	}

	return found
}

parse_id :: proc(value: string) -> (id: i64, ok: bool) {
	id, ok = core.parse_i64(value)

	return id, ok && id > 0
}

json_response :: proc(request: ^Routed_Request, status: async.HTTP_Status, payload: $T, cookies: ..string) -> async.HTTP_Response {
	body, err := json.marshal(payload, allocator = request.allocator)

	if err != nil {
		log.error("Could not encode the authorization response")
		return {status = .Internal_Server_Error}
	}

	return respond(request, status, "application/json", string(body), "", cookies)
}

api_error :: proc(request: ^Routed_Request, status: async.HTTP_Status, code: string) -> async.HTTP_Response {
	return json_response(request, status, API_Error{error = code})
}

oauth_error :: proc(request: ^Routed_Request, status: async.HTTP_Status, code, description: string) -> async.HTTP_Response {
	return json_response(request, status, OAuth_Error{error = code, error_description = description})
}

redirect_error :: proc(request: ^Routed_Request, uri, code, description, state: string) -> async.HTTP_Response {
	query := fmt.aprintf("error=%s", core.escape_query(code, request.allocator), allocator = request.allocator)
	if description != "" {
		query = fmt.aprintf("%s&error_description=%s", query, core.escape_query(description, request.allocator), allocator = request.allocator)
	}
	if state != "" && header_safe(state) {
		query = fmt.aprintf("%s&state=%s", query, core.escape_query(state, request.allocator), allocator = request.allocator)
	}

	return redirect_result(request, uri, query)
}

redirect_result :: proc(request: ^Routed_Request, uri, query: string, cookies: ..string) -> async.HTTP_Response {
	separator := "&" if strings.contains(uri, "?") else "?"
	location := fmt.aprintf("%s%s%s", uri, separator, query, allocator = request.allocator)

	if location == "" || !header_safe(location) {
		log.error("Could not build an authorization redirect")
		return {status = .Internal_Server_Error}
	}

	return respond(request, .Found, "", "", location, cookies)
}

respond :: proc(
	request: ^Routed_Request,
	status: async.HTTP_Status,
	content_type, body, location: string,
	cookies: []string,
) -> async.HTTP_Response {
	headers: [6]async.HTTP_Header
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
		if cookie == "" || count == len(headers) {
			continue
		}
		headers[count] = {"Set-Cookie", cookie}
		count += 1
	}
	payload: []u8
	if body != "" {
		payload = transmute([]u8)body
	}
	owned, error := make([]async.HTTP_Header, count, request.allocator)
	if error != nil {
		return {status = .Internal_Server_Error}
	}

	copy(owned, headers[:count])
	return {status = status, headers = owned, body = payload}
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

session_cookie :: proc(request: ^Routed_Request, config: ^Config, token: string, clear: bool) -> string {
	secure := ""
	if !config.development {
		secure = "; Secure"
	}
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
oauth_cookie :: proc(request: ^Routed_Request, token, path: string) -> string {
	return fmt.aprintf(
		"oauth_state=%s; HttpOnly; Secure; SameSite=None; Path=%s; Max-Age=%d",
		token,
		path,
		int(OAUTH_SECONDS),
		allocator = request.allocator,
	)
}
