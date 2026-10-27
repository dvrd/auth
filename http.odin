package auth

import server "shared:saba"
import log "core:log"
import strings "core:strings"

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
		log.error("Authorization configuration is missing")
		return {status = .Internal_Server_Error}
	}

	handler := route_handler(request)
	if handler == nil do return server.not_found(request)
	if (request.method != "GET" || strings.has_prefix(request.path, "/api/v1/oauth/")) && !request_allowed(config, conn) do return rate_response(request)
	return handler(conn, request, config)
}
