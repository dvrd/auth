package auth_core
Authorize_Input :: struct {
	response_type,
	client_id,
	redirect_uri,
	state,
	code_challenge,
	code_challenge_method,
	provider: string,
}
Authorize_Result :: struct {
	location, cookie, redirect_uri, state: string,
}
Callback_Input :: struct {
	provider, cookie, state, code, upstream_error: string,
}
Callback_Result :: struct {
	transaction: Transaction_Row,
	login:       Login_Result,
	cookie:      string,
}
Authorization_Input :: struct {
	grant_type, code, redirect_uri, client_id, verifier: string,
}
Identity_Link_Input :: struct {
	account_id:                             i64,
	state, cookie, session_token, password: string,
}
begin_authorization :: proc(
	s: ^Service,
	c: Call,
	i: Authorize_Input,
) -> (
	r: Authorize_Result,
	e: Failure,
) {
	if f := admit(s, c, true); f.kind != .None {
		return {}, f
	}; cfg := s.config
	if cfg.public_origin == "" || cfg.client_id == "" {
		return {}, {kind = .Missing_Dependency, code = "server_error"}
	}
	if redirect_allowed(cfg, i.redirect_uri) {
		r.redirect_uri = i.redirect_uri; r.state = i.state
	}
	p, ready := provider_ready(cfg, i.provider); if i.provider != "" && !ready {
		return r, {kind = .Not_Found, code = "not_found"}
	}
	if i.response_type != "" && i.response_type != "code" {
		return r, {kind = .Invalid_Input, code = "unsupported_response_type"}
	}
	if i.response_type != "code" ||
	   !ready ||
	   i.client_id != cfg.client_id ||
	   i.code_challenge_method != "S256" ||
	   !redirect_allowed(cfg, i.redirect_uri) ||
	   !state_ok_value(i.state) ||
	   !challenge_ok_value(i.code_challenge) {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}
	raw, ok := random_token(c.allocator); verifier, vok := random_token(c.allocator)
	if !ok || !vok {
		return r, {kind = .Store_Failed, code = "server_error"}
	}
	o := s.store.ops.save_transaction(
		s.store.data,
		store_context(s, c),
		{
			state_hash = token_hash(raw, c.allocator),
			client_state = i.state,
			redirect_uri = i.redirect_uri,
			code_challenge = i.code_challenge,
			provider = provider_name(p),
			verifier = verifier,
			expires_at = current_time(s) + OAUTH_SECONDS,
		},
	); if o.kind != .Ok {
		return r, store_failure(o)
	}
	r.location = authorize_location(
		cfg,
		p,
		raw,
		code_challenge(verifier, c.allocator),
		c.allocator,
	); if !header_safe(r.location) {
		return r, {kind = .Store_Failed, code = "server_error"}
	}; r.cookie = raw; return r, {}
}
complete_authorization :: proc(
	s: ^Service,
	c: Call,
	i: Callback_Input,
) -> (
	r: Callback_Result,
	e: Failure,
) {
	if f := admit(s, c, true); f.kind != .None {
		return {}, f
	}; p, ready := provider_ready(s.config, i.provider); if !ready {
		return {}, {kind = .Not_Found, code = "not_found"}
	}; if i.cookie == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}
	hash := token_hash(i.cookie, c.allocator)
	row, found, o := s.store.ops.load_transaction(s.store.data, store_context(s, c), hash)
	if o.kind != .Ok {
		return {}, store_failure(o)
	}; if !found {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}; r.transaction = row; r.cookie = i.cookie
	if i.state != i.cookie {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}
	if row.expires_at <= current_time(s) {
		removed := s.store.ops.delete_transaction(s.store.data, store_context(s, c), hash)
		if removed.kind != .Ok {
			return {}, store_failure(removed)
		}; return r, {kind = .Invalid_Input, code = "invalid_request"}
	}
	if row.provider != provider_name(p) {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}
	if i.upstream_error != "" || i.code == "" {
		removed := s.store.ops.delete_transaction(s.store.data, store_context(s, c), hash)
		if removed.kind != .Ok {
			return {}, store_failure(removed)
		}
		return r,
			Failure{kind = .Provider_Failed, code = "server_error"} if \
				i.upstream_error != "" else \
				Failure{kind = .Invalid_Input, code = "invalid_request"}
	}
	identity, ok := exchange(s, c, p, i.code, row.verifier, hash); if !ok {
		removed := s.store.ops.delete_transaction(s.store.data, store_context(s, c), hash)
		if removed.kind == .Failed {
			return {}, store_failure(removed)
		}; return r, {kind = .Provider_Failed, code = "server_error"}
	}
	result, done := s.store.ops.complete_provider_login(
		s.store.data,
		store_context(s, c),
		{
			state_hash = hash,
			provider = provider_name(p),
			subject = identity.subject,
			email = identity.email,
			verified = identity.verified,
			client_id = s.config.client_id,
			cookie_hash = hash,
			now = current_time(s),
		},
	)
	if done.kind == .Failed {
		return r, store_failure(done)
	}; if done.kind != .Ok || result.kind == .Missing {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}; r.login = result; return r, {}
}
redeem_authorization :: proc(
	s: ^Service,
	c: Call,
	i: Authorization_Input,
) -> (
	Session_Result,
	Failure,
) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}; if i.grant_type != "authorization_code" {
		return {}, {kind = .Invalid_Input, code = "unsupported_grant_type"}
	}; if i.code == "" || i.redirect_uri == "" || i.client_id == "" || i.verifier == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}; if i.client_id != s.config.client_id || s.config.client_id == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_client"}
	}
	row, token, o := s.store.ops.redeem_authorization(
		s.store.data,
		store_context(s, c),
		{
			code_hash = token_hash(i.code, c.allocator),
			client_id = s.config.client_id,
			redirect_uri = i.redirect_uri,
			challenge = code_challenge(i.verifier, c.allocator),
			now = current_time(s),
		},
	)
	if o.kind == .Not_Found {
		return {}, {kind = .Invalid_Input, code = "invalid_grant"}
	}; if o.kind != .Ok {
		return {}, store_failure(o)
	}; return {session = row, token = token}, {}
}
link_identity :: proc(s: ^Service, c: Call, i: Identity_Link_Input) -> (Attach_Result, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}; if i.account_id <= 0 || i.state == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}; if i.cookie == "" {
		return {}, {kind = .Not_Found, code = "not_found"}
	}
	open := i.password != ""; p: Account_Proof
	if open {
		a, found, o := s.store.ops.find_account_by_id(
			s.store.data,
			store_context(s, c),
			i.account_id,
		); if o.kind != .Ok {
			return {}, store_failure(o)
		}; if !found {
			return {}, {kind = .Not_Found, code = "not_found"}
		}; if !check_password(i.password, a.password_hash, c.allocator) {
			return {}, {kind = .Unauthorized, code = "invalid_credentials"}
		}; p = {
			account_id    = a.id,
			password_hash = a.password_hash,
		}
	} else {
		e: Failure; p, e = proof_for(s, c, i.session_token, "", false); if e.kind != .None {
			return {}, e
		}; if p.account_id != i.account_id {
			return {}, {kind = .Unauthorized, code = "invalid_credentials"}
		}
	}
	r, o := s.store.ops.attach_identity(
		s.store.data,
		store_context(s, c),
		{
			account_id = i.account_id,
			state_hash = token_hash(i.state, c.allocator),
			cookie_hash = token_hash(i.cookie, c.allocator),
			now = current_time(s),
			open_session = open,
			proof = p,
		},
	); if o.kind == .Not_Found {
		return {}, {kind = .Not_Found, code = "not_found"}
	}; if o.kind == .Conflict {
		return {}, {kind = .Conflict, code = "identity_exists"}
	}; if o.kind != .Ok {
		return {}, store_failure(o)
	}; return r, {}
}
