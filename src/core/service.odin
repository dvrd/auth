package auth_core

import "core:fmt"
import "core:strings"
import "core:time"
import "shared:surf"

Mail :: struct {
	data: rawptr,
	send: Mail_Client,
}
// Host-owned dependencies remain stable until all synchronous calls return.
// Core never reads context.user_ptr, environment or connection fields. Config
// contains limiter/cache mutexes: never copy it after use; keep Service stable
// for one-request admission markers. Mail borrows its inputs during calls only.
// Mail and provider requests run outside store transactions. Callback
// thread-safety belongs to the host.
// A Service is validated once by service_init after the host finished wiring
// it. Every use case fails closed (Missing_Dependency) until then, and the
// config, store operations, surf_config and clock callback must not change afterwards:
// re-run service_init after any change.
Service :: struct {
	config: ^Config,
	store:  Store,
	mail:   Mail,
	// How requests to the sign-in providers are sent: timeouts, trust roots,
	// address policy. A zero value is usable. These requests block the calling
	// thread, refuse redirects and take at most MAX_PROVIDER_BODY_BYTES back.
	surf_config: surf.Config,
	// For tests: an https origin that gets every provider request, path kept,
	// instead of the provider itself. Leave it empty in production.
	provider_test_origin: string,
	clock:  Clock,
	_valid: bool,
}
Failure_Kind :: enum {
	None,
	Invalid_Input,
	Unauthorized,
	Not_Found,
	Conflict,
	Rate_Limited,
	Store_Failed,
	Missing_Dependency,
	Mail_Unavailable,
	Provider_Failed,
}
Failure :: struct {
	kind:  Failure_Kind,
	code:  string,
	store: Store_Outcome,
}
Session_Result :: struct {
	session: Session_Record,
	token:   string,
}
Account_Result :: struct {
	account:   Account_Row,
	providers: [Provider]bool,
}
MAX_PEER_IDENTITY_BYTES :: 255
// Runs the full validation (config, store operations, clock, provider/exchange
// cross-check) and memoises the verdict for admit_request. A false result leaves
// the service rejecting every request.
service_init :: proc(s: ^Service) -> bool {
	if s == nil {
		return false
	}

	s._valid = service_check(s)

	return s._valid
}
// The memoised verdict of service_init: false for a hand-built Service.
service_valid :: proc(s: ^Service) -> bool {
	return s != nil && s._valid
}
service_check :: proc(s: ^Service) -> bool {
	if s == nil ||
	   s.config == nil ||
	   config_error(s.config) != "" ||
	   s.clock.now_unix == nil ||
	   !store_valid(s.store) {
		return false
	}

	return s.provider_test_origin == "" || strings.has_prefix(s.provider_test_origin, "https://")
}
call_valid :: proc(c: Call) -> bool {
	return(
		c.allocator.procedure != nil &&
		c.peer_identity != "" &&
		len(c.peer_identity) <= MAX_PEER_IDENTITY_BYTES &&
		c.now_unix > 0 &&
		c.now_tick != time.Tick{} \
	)
}
current_time :: proc(s: ^Service) -> i64 {
	return s.clock.now_unix(s.clock.data)
}
store_context :: proc(s: ^Service, c: Call) -> Store_Context {
	return {allocator = c.allocator, clock = s.clock}
}
// One-request accounting marker, bound to Service, peer/time and strength. Never
// decode it from HTTP input, retain it or reuse it for another request.
admit_request :: proc(s: ^Service, c: Call, mutation: bool) -> (Call, Failure) {
	if !service_valid(s) || !call_valid(c) {
		return c, {kind = .Missing_Dependency, code = "server_error"}
	}

	if current_time(s) <= 0 {
		return c, {kind = .Missing_Dependency, code = "server_error"}
	}

	same :=
		c._admitted &&
		c._admitted_service == s &&
		c._admitted_peer == c.peer_identity &&
		c._admitted_unix == c.now_unix &&
		c._admitted_tick == c.now_tick

	if same && (!mutation || c._admitted_mutation) {
		return c, {}
	}

	if mutation {
		if !rate_allow(&s.config.limiter, "global", 200, c.now_tick) ||
		   !rate_allow(
				   &s.config.limiter,
				   fmt.aprintf("ip:%s", c.peer_identity, allocator = c.allocator),
				   30,
				   c.now_tick,
			   ) {
			return c, {kind = .Rate_Limited, code = "rate_limited"}
		}
	}

	result := c
	result._admitted = true
	result._admitted_mutation = mutation
	result._admitted_service = s
	result._admitted_peer = c.peer_identity
	result._admitted_unix = c.now_unix
	result._admitted_tick = c.now_tick

	return result, {}
}
admit :: proc(s: ^Service, c: Call, m: bool) -> Failure {
	_, e := admit_request(s, c, m)

	return e
}
account_limit :: proc(s: ^Service, c: Call, email: string) -> bool {
	return rate_allow(&s.config.limiter, fmt.aprintf("account:%s", email, allocator = c.allocator), 10, c.now_tick)
}
store_failure :: proc(o: Store_Outcome) -> Failure {
	return {kind = .Store_Failed, code = "server_error", store = o}
}
// Also returns the token hash so callers that need it do not hash the token again.
find_authenticated :: proc(s: ^Service, c: Call, token: string) -> (Session_Record, string, Failure) {
	if token == "" {
		return {}, "", {kind = .Unauthorized, code = "unauthorized"}
	}

	hash := token_hash(token, c.allocator)

	if hash == "" {
		return {}, "", {kind = .Store_Failed, code = "server_error"}
	}

	row, found, o := s.store.ops.find_session(
		s.store.data,
		store_context(s, c),
		{token_hash = hash, now = current_time(s)},
	)

	if o.kind != .Ok {
		return {}, "", store_failure(o)
	}

	if !found {
		return {}, "", {kind = .Unauthorized, code = "unauthorized"}
	}

	return row, hash, {}
}
proof_for :: proc(s: ^Service, c: Call, token, password: string, reauthenticate: bool) -> (Account_Proof, Failure) {
	session, hash, e := find_authenticated(s, c, token)

	if e.kind != .None {
		return {}, e
	}

	a, found, o := s.store.ops.find_account_by_id(s.store.data, store_context(s, c), session.account_id)

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	if !found {
		return {}, {kind = .Unauthorized, code = "unauthorized"}
	}

	until: i64

	if reauthenticate {
		if a.password_hash != "" {
			if !check_password(password, a.password_hash, c.allocator) {
				return {}, {kind = .Unauthorized, code = "invalid_credentials"}
			}
		} else {
			until = session.created_at + 300

			if until < current_time(s) {
				return {}, {kind = .Unauthorized, code = "reauthentication_required"}
			}
		}
	}

	return {
		session_id = session.id,
		account_id = a.id,
		token_hash = hash,
		password_hash = a.password_hash,
		reauth_until = until,
	}, {}
}
create_account :: proc(s: ^Service, c: Call, input: Credentials) -> (Account_View, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}

	email, valid := normalize_email(input.email, c.allocator)

	if !valid || !password_ok(input.password) {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}

	if !account_limit(s, c, email) {
		return {}, {kind = .Rate_Limited, code = "rate_limited"}
	}

	_, exists, o := s.store.ops.find_account_by_email(s.store.data, store_context(s, c), email)

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	if exists {
		return {}, {kind = .Conflict, code = "email_exists"}
	}

	hash, ok := hash_password(input.password, c.allocator)

	if !ok {
		return {}, {kind = .Store_Failed, code = "server_error"}
	}

	id, user, created := s.store.ops.create_password_account(
		s.store.data,
		store_context(s, c),
		{email = email, password_hash = hash, now = current_time(s)},
	)

	if created.kind == .Conflict {
		return {}, {kind = .Conflict, code = "email_exists"}
	}

	if created.kind != .Ok {
		return {}, store_failure(created)
	}

	sent := false

	if s.mail.send != nil {
		token, issued := s.store.ops.issue_email_token(
			s.store.data,
			store_context(s, c),
			{account_id = id, email = email, purpose = .Verify, now = current_time(s)},
		)

		if issued.kind == .Ok && token != "" {
			sent = send_account_link(s, c, email, .Verify, token)
		}
	}

	return {id = id, user_id = user, email = email, verification_sent = sent}, {}
}
create_session :: proc(s: ^Service, c: Call, input: Credentials) -> (Session_Result, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}

	email, valid := normalize_email(input.email, c.allocator)
	a: Account_Row
	found: bool

	if valid {
		o: Store_Outcome
		a, found, o = s.store.ops.find_account_by_email(s.store.data, store_context(s, c), email)

		if o.kind != .Ok {
			return {}, store_failure(o)
		}
	}

	if !account_limit(s, c, email) {
		return {}, {kind = .Rate_Limited, code = "rate_limited"}
	}

	stored := a.password_hash if found && valid else ""

	if !check_password(input.password, stored, c.allocator) {
		return {}, {kind = .Unauthorized, code = "invalid_credentials"}
	}

	row, token, o := s.store.ops.create_session(
		s.store.data,
		store_context(s, c),
		{account_id = a.id, now = current_time(s), password_snapshot = stored},
	)

	if o.kind == .Not_Found {
		return {}, {kind = .Unauthorized, code = "invalid_credentials"}
	}

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	return {session = row, token = token}, {}
}
restore_session :: proc(s: ^Service, c: Call, token: string) -> (Session_Record, Failure) {
	if e := admit(s, c, false); e.kind != .None {
		return {}, e
	}

	row, _, failure := find_authenticated(s, c, token)

	return row, failure
}
end_session :: proc(s: ^Service, c: Call, token: string) -> Failure {
	if e := admit(s, c, true); e.kind != .None {
		return e
	}

	row, hash, e := find_authenticated(s, c, token)

	if e.kind == .Unauthorized {
		return {}
	}

	if e.kind != .None {
		return e
	}

	o := s.store.ops.delete_session(
		s.store.data,
		store_context(s, c),
		{id = row.id, now = current_time(s), token_hash = hash},
	)

	if o.kind != .Ok && o.kind != .Not_Found {
		return store_failure(o)
	}

	return {}
}
end_session_id :: proc(s: ^Service, c: Call, token: string, id: i64) -> Failure {
	if e := admit(s, c, true); e.kind != .None {
		return e
	}

	if id <= 0 || token == "" {
		return {kind = .Not_Found, code = "not_found"}
	}

	o := s.store.ops.delete_session(
		s.store.data,
		store_context(s, c),
		{id = id, now = current_time(s), token_hash = token_hash(token, c.allocator)},
	)

	if o.kind == .Not_Found {
		return {kind = .Not_Found, code = "not_found"}
	}

	if o.kind != .Ok {
		return store_failure(o)
	}

	return {}
}
list_sessions :: proc(s: ^Service, c: Call, token: string) -> ([]Active_Session, Failure) {
	if e := admit(s, c, false); e.kind != .None {
		return nil, e
	}

	row, _, e := find_authenticated(s, c, token)

	if e.kind != .None {
		return nil, e
	}

	rows, o := s.store.ops.list_sessions(
		s.store.data,
		store_context(s, c),
		{account_id = row.account_id, current_id = row.id, now = current_time(s)},
	)

	if o.kind != .Ok {
		return nil, store_failure(o)
	}

	return rows, {}
}
revoke_session :: proc(s: ^Service, c: Call, token: string, id: i64) -> (bool, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return false, e
	}

	if id <= 0 {
		return false, {kind = .Not_Found, code = "not_found"}
	}

	p, e := proof_for(s, c, token, "", false)

	if e.kind != .None {
		return false, e
	}

	o := s.store.ops.revoke_owned_session(
		s.store.data,
		store_context(s, c),
		{proof = p, id = id, now = current_time(s)},
	)

	if o.kind == .Not_Found {
		return false, {kind = .Not_Found, code = "not_found"}
	}

	if o.kind != .Ok {
		return false, store_failure(o)
	}

	return p.session_id == id, {}
}
account :: proc(s: ^Service, c: Call, token: string) -> (Account_Result, Failure) {
	if e := admit(s, c, false); e.kind != .None {
		return {}, e
	}

	row, _, e := find_authenticated(s, c, token)

	if e.kind != .None {
		return {}, e
	}

	a, found, o := s.store.ops.find_account_by_id(s.store.data, store_context(s, c), row.account_id)

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	if !found {
		return {}, {kind = .Unauthorized, code = "unauthorized"}
	}

	providers, read := s.store.ops.account_providers(s.store.data, store_context(s, c), a.id)

	if read.kind != .Ok {
		return {}, store_failure(read)
	}

	return {account = a, providers = providers}, {}
}
mutate_account :: proc(
	s: ^Service,
	c: Call,
	token, password: string,
	action: Account_Action,
	value: string,
) -> Failure {
	if e := admit(s, c, true); e.kind != .None {
		return e
	}
	if account_action_text(action) == "" {
		return {kind = .Invalid_Input, code = "invalid_request"}
	}
	if action == .Password && !password_ok(value) {
		return {kind = .Invalid_Input, code = "invalid_password"}
	}
	if action == .Delete && value != "DELETE" {
		return {kind = .Invalid_Input, code = "confirmation_required"}
	}
	if action == .Unlink {
		if _, known := provider_from_name(value); !known {
			return {kind = .Not_Found, code = "not_found"}
		}
	}
	p, e := proof_for(s, c, token, password, action != .Logout_All)
	if e.kind != .None {
		return e
	}
	stored := value
	if action == .Password {
		if p.password_hash == "" {
			return {kind = .Invalid_Input, code = "use_password_reset"}
		}

		ok: bool
		stored, ok = hash_password(value, c.allocator)

		if !ok {
			return {kind = .Store_Failed, code = "server_error"}
		}
	}
	o := s.store.ops.mutate_account(
		s.store.data,
		store_context(s, c),
		{proof = p, action = action, value = stored, now = current_time(s)},
	)
	if o.kind == .Not_Found {
		return {kind = .Unauthorized, code = "unauthorized"}
	}
	if o.kind == .Conflict {
		return {kind = .Conflict, code = "last_login_method"}
	}
	if o.kind != .Ok {
		return store_failure(o)
	}
	return {}
}

send_account_link :: proc(s: ^Service, c: Call, email: string, p: Token_Purpose, token: string) -> bool {
	if s.mail.send == nil {
		return false
	}

	path, action: string

	switch p {
	case .Verify:
		path, action = "/verifyEmail", "Verify your email"
	case .Magic:
		path, action = "/magicLink", "Log in"
	case .Reset:
		path, action = "/resetPassword", "Reset your password"
	case .Email_Change:
		path, action = "/confirmEmail", "Confirm your new email"
	case:
		return false
	}

	// The token rides in the fragment: fragments are never sent to the web server
	// or included in HTTP Referer.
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
	}

	if p == .Email_Change || token_purpose_text(p) == "" {
		return {kind = .Invalid_Input, code = "invalid_request"}
	}

	email, valid := normalize_email(email_text, c.allocator)

	if !valid {
		return {kind = .Invalid_Input, code = "invalid_email"}
	}

	if !account_limit(s, c, email) {
		return {kind = .Rate_Limited, code = "rate_limited"}
	}

	if s.mail.send == nil {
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
		)

		if issued.kind != .Ok {
			return store_failure(issued)
		}

		if token != "" {
			_ = send_account_link(s, c, email, p, token)
		}
	}

	return {}
}
redeem_email :: proc(s: ^Service, c: Call, token, password: string, p: Token_Purpose) -> (Session_Result, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}

	if token_purpose_text(p) == "" || !challenge_ok_value(token) {
		return {}, {kind = .Invalid_Input, code = "invalid_or_expired_link"}
	}

	hash := ""

	if p == .Reset {
		if !password_ok(password) {
			return {}, {kind = .Invalid_Input, code = "invalid_password"}
		}

		ok: bool
		hash, ok = hash_password(password, c.allocator)

		if !ok {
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
	}

	if o.kind == .Conflict {
		return {}, {kind = .Conflict, code = "email_exists"}
	}

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	return {session = row, token = result}, {}
}
change_email :: proc(s: ^Service, c: Call, token, password, email_text: string) -> Failure {
	if e := admit(s, c, true); e.kind != .None {
		return e
	}

	email, valid := normalize_email(email_text, c.allocator)

	if !valid {
		return {kind = .Invalid_Input, code = "invalid_email"}
	}

	if !account_limit(s, c, email) {
		return {kind = .Rate_Limited, code = "rate_limited"}
	}

	p, e := proof_for(s, c, token, password, true)

	if e.kind != .None {
		return e
	}

	if s.mail.send == nil {
		return {kind = .Mail_Unavailable, code = "email_unavailable"}
	}

	_, exists, o := s.store.ops.find_account_by_email(s.store.data, store_context(s, c), email)

	if o.kind != .Ok {
		return store_failure(o)
	}

	if exists {
		return {kind = .Conflict, code = "email_exists"}
	}

	raw, issued := s.store.ops.issue_email_token(
		s.store.data,
		store_context(s, c),
		{account_id = p.account_id, email = email, purpose = .Email_Change, now = current_time(s), proof = p},
	)

	if issued.kind == .Not_Found {
		return {kind = .Unauthorized, code = "unauthorized"}
	}

	if issued.kind != .Ok {
		return store_failure(issued)
	}

	if raw != "" && !send_account_link(s, c, email, .Email_Change, raw) {
		return {kind = .Mail_Unavailable, code = "email_unavailable"}
	}

	return {}
}
