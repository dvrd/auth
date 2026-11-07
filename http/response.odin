package auth_http
import core "../core"
import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:strings"
import http "shared:http"
json_response :: proc(
	request: ^Request,
	status: http.HTTP_Status,
	payload: $T,
	cookies: ..string,
) -> Response {
	body, err := json.marshal(payload, allocator = request.allocator)
	if err != nil {
		log.error("Could not encode the authorization response")
		return {status = .Internal_Server_Error}
	}
	return respond(request, status, "application/json", string(body), "", cookies)
}

api_error :: proc(request: ^Request, status: http.HTTP_Status, code: string) -> Response {
	return json_response(request, status, API_Error{error = code})
}

oauth_error :: proc(
	request: ^Request,
	status: http.HTTP_Status,
	code, description: string,
) -> Response {
	return json_response(
		request,
		status,
		OAuth_Error{error = code, error_description = description},
	)
}

redirect_error :: proc(request: ^Request, uri, code, description, state: string) -> Response {
	query := fmt.aprintf(
		"error=%s",
		core.escape_query(code, request.allocator),
		allocator = request.allocator,
	)
	if description != "" do query = fmt.aprintf("%s&error_description=%s", query, core.escape_query(description, request.allocator), allocator = request.allocator)
	if state != "" && header_safe(state) do query = fmt.aprintf("%s&state=%s", query, core.escape_query(state, request.allocator), allocator = request.allocator)
	return redirect_result(request, uri, query)
}

redirect_result :: proc(request: ^Request, uri, query: string, cookies: ..string) -> Response {
	separator := "&" if strings.contains(uri, "?") else "?"
	location := fmt.aprintf("%s%s%s", uri, separator, query, allocator = request.allocator)
	if location == "" || !header_safe(location) {
		log.error("Could not build an authorization redirect")
		return {status = .Internal_Server_Error}
	}
	return respond(request, .Found, "", "", location, cookies)
}

respond :: proc(
	request: ^Request,
	status: http.HTTP_Status,
	content_type, body, location: string,
	cookies: []string,
) -> Response {
	headers: [6]http.Header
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
	return make_response(request, status, headers[:count], payload)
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

session_cookie :: proc(request: ^Request, config: ^Config, token: string, clear: bool) -> string {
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

oauth_cookie :: proc(request: ^Request, token, path: string) -> string {
	return fmt.aprintf(
		"oauth_state=%s; HttpOnly; Secure; SameSite=None; Path=%s; Max-Age=%d",
		token,
		path,
		int(OAUTH_SECONDS),
		allocator = request.allocator,
	)
}
