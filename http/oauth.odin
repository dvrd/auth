package auth_http
import core "../core"
import "core:fmt"

authorize :: proc(s: ^core.Service, c: core.Call, r: ^Request) -> Response {
	params, count, ok := parse_params(r.query, r.allocator)
	if !ok {
		return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
	}
	for p in params[:count] {
		if !core.authorize_key(p.key) {
			return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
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
			return Response{status = .Not_Found}
		}
		if e.kind != .Invalid_Input {
			return failure_response(r, e)
		}
		if result.redirect_uri != "" {
			return redirect_error(r, result.redirect_uri, e.code, e.code, result.state)
		}
		return oauth_error(r, .Bad_Request, e.code, e.code)
	}
	return respond(
		r,
		.Found,
		"",
		"",
		result.location,
		{oauth_cookie(r, result.cookie, "/api/v1/oauth")},
	)
}
callback :: proc(s: ^core.Service, c: core.Call, r: ^Request) -> Response {
	text := r.query
	if r.method == "POST" {
		if !r.has_content_length || !form_content(r) {
			return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
		}; text = string(r.body)
	}
	params, count, ok := parse_params(text, r.allocator); if !ok {
		return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
	}
	i := core.Callback_Input {
		provider = r.route.value,
		cookie   = cookie_value(header_value(r, "Cookie"), "oauth_state"),
	}
	i.state, _ = param(params[:count], "state"); i.code, _ = param(params[:count], "code")
	i.upstream_error, _ = param(params[:count], "error")
	result, e := core.complete_authorization(s, c, i)
	if e.kind != .None {
		if e.kind == .Not_Found {
			return Response{status = .Not_Found}
		}
		if e.kind == .Store_Failed || e.kind == .Missing_Dependency {
			return failure_response(r, e)
		}
		if result.transaction.redirect_uri != "" {
			return redirect_error(
				r,
				result.transaction.redirect_uri,
				e.code,
				e.code,
				result.transaction.client_state,
			)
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
		return redirect_result(
			r,
			login.redirect_uri,
			query,
			oauth_cookie(r, result.cookie, "/api/v1/accounts"),
		)
	}
	query := fmt.aprintf(
		"code=%s&state=%s",
		core.escape_query(login.code, r.allocator),
		core.escape_query(login.client_state, r.allocator),
		allocator = r.allocator,
	)
	return redirect_result(r, login.redirect_uri, query)
}
authorization_token :: proc(s: ^core.Service, c: core.Call, r: ^Request) -> Response {
	if !r.has_content_length || !form_content(r) {
		return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
	}
	params, count, ok := parse_params(string(r.body), r.allocator); if !ok {
		return oauth_error(r, .Bad_Request, "invalid_request", "invalid_request")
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
		}; return failure_response(r, e)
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
