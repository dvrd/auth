package auth_core
import "core:fmt"
send_account_link :: proc(
	s: ^Service,
	c: Call,
	email: string,
	p: Token_Purpose,
	token: string,
) -> bool {
	if s.mail.send == nil {
		return false
	}; path, action: string
	switch p {case .Verify:
		path, action = "/verifyEmail", "Verify your email"; case .Magic:
		path, action = "/magicLink", "Log in"; case .Reset:
		path, action = "/resetPassword", "Reset your password"; case .Email_Change:
		path, action = "/confirmEmail", "Confirm your new email"; case:
		return false
	}
	body := fmt.aprintf(
		"%s\n\n%s%s#token=%s\n\nThis link can be used once. If you didn't request it, you can ignore this email.\n",
		action,
		s.config.public_origin,
		path,
		token,
		allocator = c.allocator,
	)
	return s.mail.send(s.mail.data, email, action, body)
}
request_email :: proc(s: ^Service, c: Call, email_text: string, p: Token_Purpose) -> Failure {
	if e := admit(s, c, true); e.kind != .None {
		return e
	}; if p == .Email_Change || token_purpose_text(p) == "" {
		return {kind = .Invalid_Input, code = "invalid_request"}
	}
	email, valid := normalize_email(email_text, c.allocator); if !valid {
		return {kind = .Invalid_Input, code = "invalid_email"}
	}; if !account_limit(s, c, email) {
		return {kind = .Rate_Limited, code = "rate_limited"}
	}; if s.mail.send == nil {
		return {kind = .Mail_Unavailable, code = "email_unavailable"}
	}
	a, found, o := s.store.ops.find_account_by_email(s.store.data, store_context(s, c), email)
	if o.kind != .Ok {
		return store_failure(o)
	}
	if found && !(p == .Verify && a.verified_at > 0) {
		token, issued := s.store.ops.issue_email_token(
			s.store.data,
			store_context(s, c),
			{account_id = a.id, email = email, purpose = p, now = current_time(s)},
		); if issued.kind != .Ok {
			return store_failure(issued)
		}; if token != "" {
			_ = send_account_link(s, c, email, p, token)
		}
	}; return {}
}
redeem_email :: proc(
	s: ^Service,
	c: Call,
	token, password: string,
	p: Token_Purpose,
) -> (
	Session_Result,
	Failure,
) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}; if token_purpose_text(p) == "" || !challenge_ok_value(token) {
		return {}, {kind = .Invalid_Input, code = "invalid_or_expired_link"}
	}
	hash := ""; if p == .Reset {
		if !password_ok(password) {
			return {}, {kind = .Invalid_Input, code = "invalid_password"}
		}; ok: bool; hash, ok = hash_password(password, c.allocator); if !ok {
			return {}, {kind = .Store_Failed, code = "server_error"}
		}
	}
	row, result, o := s.store.ops.redeem_email_token(
		s.store.data,
		store_context(s, c),
		{raw = token, purpose = p, password_hash = hash, now = current_time(s)},
	)
	if o.kind == .Not_Found {
		return {}, {kind = .Invalid_Input, code = "invalid_or_expired_link"}
	}; if o.kind == .Conflict {
		return {}, {kind = .Conflict, code = "email_exists"}
	}; if o.kind != .Ok {
		return {}, store_failure(o)
	}; return {session = row, token = result}, {}
}
change_email :: proc(s: ^Service, c: Call, token, password, email_text: string) -> Failure {
	if e := admit(s, c, true); e.kind != .None {
		return e
	}; email, valid := normalize_email(email_text, c.allocator); if !valid {
		return {kind = .Invalid_Input, code = "invalid_email"}
	}; if !account_limit(s, c, email) {
		return {kind = .Rate_Limited, code = "rate_limited"}
	}
	p, e := proof_for(s, c, token, password, true); if e.kind != .None {
		return e
	}; if s.mail.send == nil {
		return {kind = .Mail_Unavailable, code = "email_unavailable"}
	}
	_, exists, o := s.store.ops.find_account_by_email(s.store.data, store_context(s, c), email)
	if o.kind != .Ok {
		return store_failure(o)
	}; if exists {
		return {kind = .Conflict, code = "email_exists"}
	}
	raw, issued := s.store.ops.issue_email_token(
		s.store.data,
		store_context(s, c),
		{
			account_id = p.account_id,
			email = email,
			purpose = .Email_Change,
			now = current_time(s),
			proof = p,
		},
	)
	if issued.kind == .Not_Found {
		return {kind = .Unauthorized, code = "unauthorized"}
	}; if issued.kind != .Ok {
		return store_failure(issued)
	}; if raw != "" && !send_account_link(s, c, email, .Email_Change, raw) {
		return {kind = .Mail_Unavailable, code = "email_unavailable"}
	}; return {}
}
