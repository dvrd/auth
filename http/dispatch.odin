package auth_http
import core "../core"
import "core:fmt"
import http "shared:http"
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
dispatch :: proc(s: ^core.Service, c: core.Call, r: ^Request) -> Response {
	cfg := s.config; token := presented_token(r)
	#partial switch r.route.id {
	case .handle_public_config:
		p: [4]string; n := 0
		callback := fmt.aprintf("%s/oauth/callback", cfg.public_origin, allocator = r.allocator)
		if core.redirect_allowed(cfg, callback) {
			for provider in Provider {
				if cfg.providers[provider].client_id != "" {
					p[n] = core.provider_name(provider); n += 1
				}
			}
		}; return json_response(r, .OK, struct {
			client_id, redirect_uri: string,
			providers:               []string,
			email_enabled:           bool,
		}{cfg.client_id, callback, p[:n], s.mail.send != nil})
	case .handle_create_account:
		input: Account_Input; if status := read_json(r, &input); status != .None {
			return input_failure(r, status)
		}; view, e := core.create_account(s, c, input); if e.kind != .None {
			return failure_response(r, e)
		}; return json_response(r, .Created, view)
	case .handle_create_session:
		input: Session_Input; if status := read_json(r, &input); status != .None {
			return input_failure(r, status)
		}; result, e := core.create_session(s, c, input); if e.kind != .None {
			return failure_response(r, e)
		}
		return json_response(
			r,
			.Created,
			session_view(result.session),
			session_cookie(r, cfg, result.token, false),
		)
	case .handle_current_session, .handle_get_session:
		row, e := core.restore_session(s, c, token); if e.kind != .None {
			if r.route.id == .handle_get_session && e.kind == .Unauthorized {
				return api_error(r, .Not_Found, "not_found")
			}; return failure_response(r, e)
		}; if r.route.id == .handle_get_session {
			if id, ok := parse_id(r.route.value); !ok || row.id != id {
				return api_error(r, .Not_Found, "not_found")
			}
		}; return json_response(r, .OK, session_view(row))
	case .handle_end_session, .handle_delete_session:
		e: core.Failure; if r.route.id == .handle_delete_session {
			id, _ := parse_id(r.route.value); e = core.end_session_id(s, c, token, id)
		} else {
			e = core.end_session(s, c, token)
		}; if e.kind != .None {
			return failure_response(r, e)
		}; return respond(r, .No_Content, "", "", "", {session_cookie(r, cfg, "", true)})
	case .handle_list_sessions:
		rows, e := core.list_sessions(s, c, token); if e.kind != .None {
			return failure_response(r, e)
		}; return json_response(r, .OK, rows)
	case .handle_revoke_session:
		id, _ := parse_id(r.route.value); current, e := core.revoke_session(s, c, token, id)
		if e.kind != .None {
			return failure_response(r, e)
		}; if current {
			return respond(r, .No_Content, "", "", "", {session_cookie(r, cfg, "", true)})
		}; return respond(r, .No_Content, "", "", "", nil)
	case .handle_account:
		result, e := core.account(s, c, token); if e.kind != .None {
			return failure_response(r, e)
		}; p: [4]string; n := 0; for provider in Provider {
			if result.providers[provider] {
				p[n] = core.provider_name(provider); n += 1
			}
		}; a := result.account; return json_response(r, .OK, struct {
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
	case .handle_end_all_sessions,
	     .handle_password_change,
	     .handle_account_delete,
	     .handle_identity_unlink:
		input: Account_Mutation; action: core.Account_Action = .Logout_All; value := ""
		if r.route.id != .handle_end_all_sessions {
			if r.route.id == .handle_identity_unlink {
				if _, known := core.provider_from_name(r.route.value); !known {
					return api_error(r, .Not_Found, "not_found")
				}
			}; if status := read_json(r, &input); status != .None {
				return api_error(r, status, "invalid_request")
			}; #partial switch r.route.id {case .handle_password_change:
				action, value = .Password, input.new_password; case .handle_account_delete:
				action, value = .Delete, input.confirmation; case .handle_identity_unlink:
				action, value = .Unlink, r.route.value; case:
			}
		}
		if e := core.mutate_account(s, c, token, input.password, action, value); e.kind != .None {
			return failure_response(r, e)
		}; return respond(r, .No_Content, "", "", "", {session_cookie(r, cfg, "", true)})
	case .handle_email_request:
		input: Email_Input; if status := read_json(r, &input); status != .None {
			return api_error(r, status, "invalid_request")
		}; p: core.Token_Purpose = .Verify; if r.path == "/api/v1/magic-links" {
			p = .Magic
		}; if r.path == "/api/v1/password/resets" {
			p = .Reset
		}; if e := core.request_email(s, c, input.email, p); e.kind != .None {
			return failure_response(r, e)
		}; return json_response(r, .Accepted, struct {
				message: string,
			}{"If an eligible account exists, an email will arrive shortly."})
	case .handle_email_redeem:
		input: Email_Input; if status := read_json(r, &input); status != .None {
			return api_error(r, status, "invalid_request")
		}; p: core.Token_Purpose = .Verify; switch r.path {case "/api/v1/magic-links/redeem":
			p = .Magic; case "/api/v1/password/resets/redeem":
			p = .Reset; case "/api/v1/email/confirm":
			p = .Email_Change; case:
		}; result, e := core.redeem_email(s, c, input.token, input.password, p)
		if e.kind != .None {
			return failure_response(r, e)
		}; if p == .Magic {
			return json_response(
				r,
				.Created,
				session_view(result.session),
				session_cookie(r, cfg, result.token, false),
			)
		}; if p == .Reset || p == .Email_Change {
			return respond(r, .No_Content, "", "", "", {session_cookie(r, cfg, "", true)})
		}; return respond(r, .No_Content, "", "", "", nil)
	case .handle_email_change:
		input: Account_Mutation; if status := read_json(r, &input); status != .None {
			return api_error(r, status, "invalid_request")
		}; if e := core.change_email(s, c, token, input.password, input.email); e.kind != .None {
			return failure_response(r, e)
		}; return json_response(r, .Accepted, struct {
				message: string,
			}{"Check your new address to confirm the change."})
	case .handle_authorize:
		return authorize(s, c, r)
	case .handle_callback:
		return callback(s, c, r)
	case .handle_token:
		return authorization_token(s, c, r)
	case .handle_link:
		id, valid := parse_id(r.route.value); if !valid {
			return api_error(r, .Bad_Request, "invalid_request")
		}; input: Link_Input; if status := read_json(r, &input); status != .None {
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
		); if e.kind != .None {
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
input_failure :: proc(r: ^Request, status: http.HTTP_Status) -> Response {
	if status == .Bad_Request {
		return api_error(r, status, "invalid_request")
	}; return {status = status}
}
