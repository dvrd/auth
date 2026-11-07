package auth_http
import core "../core"
import "core:encoding/json"
import "core:mem"
import "core:strings"
import http "shared:http"
Request :: struct {
	allocator:           mem.Allocator,
	method, path, query: string,
	headers:             []http.Header,
	body:                []u8,
	has_content_length:  bool,
	route:               Route,
}
Response :: struct {
	status:  http.HTTP_Status,
	headers: []http.Header,
	body:    []u8,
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
	method, pattern: string,
	id:              Route_ID,
} {
	{"GET", "/api/v1/oauth/authorize", .handle_authorize},
	{"GET", "/api/v1/oauth/providers/:provider/callback", .handle_callback},
	{"POST", "/api/v1/oauth/providers/:provider/callback", .handle_callback},
	{"POST", "/api/v1/oauth/token", .handle_token},
	{"POST", "/api/v1/accounts/:id/identities", .handle_link},
	{"POST", "/api/v1/accounts", .handle_create_account},
	{"POST", "/api/v1/sessions", .handle_create_session},
	{"GET", "/api/v1/sessions/:id", .handle_get_session},
	{"DELETE", "/api/v1/sessions/:id", .handle_delete_session},
	{"GET", "/api/v1/sessions", .handle_list_sessions},
	{"DELETE", "/api/v1/account/sessions/:id", .handle_revoke_session},
	{"GET", "/api/v1/session", .handle_current_session},
	{"DELETE", "/api/v1/session", .handle_end_session},
	{"DELETE", "/api/v1/sessions", .handle_end_all_sessions},
	{"GET", "/api/v1/account", .handle_account},
	{"PATCH", "/api/v1/account/password", .handle_password_change},
	{"POST", "/api/v1/account/email", .handle_email_change},
	{"DELETE", "/api/v1/account", .handle_account_delete},
	{"DELETE", "/api/v1/account/identities/:provider", .handle_identity_unlink},
	{"POST", "/api/v1/email/verification", .handle_email_request},
	{"POST", "/api/v1/email/verify", .handle_email_redeem},
	{"POST", "/api/v1/magic-links", .handle_email_request},
	{"POST", "/api/v1/magic-links/redeem", .handle_email_redeem},
	{"POST", "/api/v1/password/resets", .handle_email_request},
	{"POST", "/api/v1/password/resets/redeem", .handle_email_redeem},
	{"POST", "/api/v1/email/confirm", .handle_email_redeem},
	{"GET", "/api/v1/auth/config", .handle_public_config},
}
match :: proc(method, path: string) -> (Route, bool) {
	for r in ROUTES {
		if method != r.method {
			continue
		}; colon := strings.index_byte(r.pattern, ':'); if colon < 0 {
			if path == r.pattern {
				return {id = r.id, pattern = r.pattern}, true
			}; continue
		}; prefix := r.pattern[:colon]; if !strings.has_prefix(path, prefix) {
			continue
		}; rest := r.pattern[colon + 1:]; end := strings.index_byte(rest, '/')
		name, suffix := rest, ""; if end >= 0 {
			name, suffix = rest[:end], rest[end:]
		}; v := path[len(prefix):]; if !strings.has_suffix(v, suffix) || len(v) <= len(suffix) {
			continue
		}; v = v[:len(v) - len(suffix)]; if strings.contains(v, "/") {
			continue
		}; return {id = r.id, pattern = r.pattern, name = name, value = v}, true
	}; return {}, false
}
header_value :: proc(r: ^Request, name: string) -> string {
	for h in r.headers {
		if strings.equal_fold(h.name, name) {
			return h.value
		}
	}; return ""
}
make_response :: proc(
	r: ^Request,
	status: http.HTTP_Status,
	headers: []http.Header,
	body: []u8,
) -> Response {
	owned, e := make([]http.Header, len(headers), r.allocator); if e != nil {
		return {status = .Internal_Server_Error}
	}; copy(owned, headers); return {status = status, headers = owned, body = body}
}
read_json :: proc(r: ^Request, input: ^$T) -> http.HTTP_Status {
	if !strings.equal_fold(media_type(r), "application/json") {
		return .Unsupported_Media_Type
	}; if !r.has_content_length {
		return .Length_Required
	}; if e := json.unmarshal(r.body, input, allocator = r.allocator); e != nil {
		return .Internal_Server_Error if e == .Out_Of_Memory else .Bad_Request
	}; return .None
}
handle :: proc(s: ^core.Service, c: core.Call, r: ^Request) -> Response {
	if r == nil {
		return {status = .Internal_Server_Error}
	}; route, matched := match(r.method, r.path); if !matched {
		return {status = .Not_Found}
	}; r.route = route
	if r.allocator.procedure != c.allocator.procedure || r.allocator.data != c.allocator.data {
		return {status = .Internal_Server_Error}
	}
	admitted, e := core.admit_request(
		s,
		c,
		r.method != "GET" || strings.has_prefix(r.path, "/api/v1/oauth/"),
	); if e.kind != .None {
		return failure_response(r, e)
	}
	response := dispatch(s, admitted, r); for h in response.headers {
		if strings.equal_fold(h.name, "Cache-Control") {
			return response
		}
	}
	fields, error := make([]http.Header, len(response.headers) + 2, r.allocator); if error != nil {
		return {status = .Internal_Server_Error}
	}; copy(fields, response.headers)
	fields[len(response.headers)] = {"Cache-Control", "no-store"}
	fields[len(response.headers) + 1] = {"Pragma", "no-cache"}; response.headers = fields
	return response
}
failure_response :: proc(r: ^Request, e: core.Failure) -> Response {
	status: http.HTTP_Status
	#partial switch e.kind {case .None:
		return {status = .No_Content}; case .Invalid_Input:
		status = .Bad_Request; case .Unauthorized:
		status = .Unauthorized; case .Not_Found:
		status = .Not_Found; case .Conflict:
		status = .Conflict; case .Rate_Limited:
		status = .Too_Many_Requests; case .Mail_Unavailable:
		status = .Service_Unavailable; case:
		status = .Internal_Server_Error
	}
	response := api_error(r, status, e.code); if e.kind == .Rate_Limited {
		fields, err := make([]http.Header, len(response.headers) + 1, r.allocator); if err != nil {
			return {status = .Internal_Server_Error}
		}; copy(fields, response.headers); fields[len(response.headers)] = {"Retry-After", "60"}
		response.headers = fields
	}; return response
}
