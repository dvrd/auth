package auth_core

import "core:encoding/base64"
import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:strings"
import "shared:async"
import "shared:surf"

Upstream_Identity :: struct {
	subject:  string,
	email:    string,
	verified: bool,
}

callback_url :: proc(config: ^Config, provider: Provider, allocator: mem.Allocator) -> string {
	return fmt.aprintf(
		"%s/api/v1/oauth/providers/%s/callback",
		config.public_origin,
		PROVIDERS[provider].name,
		allocator = allocator,
	)
}

authorize_location :: proc(
	config: ^Config,
	provider: Provider,
	state, challenge: string,
	allocator: mem.Allocator,
) -> string {
	client := config.providers[provider]
	location := fmt.aprintf(
		"https://%s?client_id=%s&redirect_uri=%s&response_type=code&scope=%s&state=%s&code_challenge=%s&code_challenge_method=S256",
		PROVIDERS[provider].authorize_host,
		escape_query(client.client_id, allocator),
		escape_query(callback_url(config, provider, allocator), allocator),
		escape_query(PROVIDERS[provider].scope, allocator),
		escape_query(state, allocator),
		escape_query(challenge, allocator),
		allocator = allocator,
	)
	if provider == .Apple {
		location = fmt.aprintf("%s&response_mode=form_post&nonce=%s", location, token_hash(state, allocator), allocator = allocator)
	}
	return location
}

exchange :: proc(
	service: ^Service,
	call: Call,
	provider: Provider,
	code, verifier, nonce: string,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	config := service.config
	allocator := call.allocator

	client := config.providers[provider]
	if client.client_id == "" {
		return
	}

	body := token_form(config, provider, code, verifier, allocator)
	authorization := ""
	if provider == .Twitter && client.client_secret != "" {
		authorization = basic_authorization(client.client_id, client.client_secret, allocator)
	}
	accept := ""
	if provider == .GitHub || provider == .Twitter {
		accept = "application/json"
	}
	status, response, called := provider_request(
		service,
		call,
		.POST,
		PROVIDERS[provider].token_url,
		"application/x-www-form-urlencoded",
		accept,
		authorization,
		transmute([]byte)body,
	)
	if !called || status != .OK {
		return
	}

	switch provider {
	case .Apple:
		identity, ok = apple_identity(service, call, response, nonce)
	case .Google:
		identity, ok = bearer_identity(
			service,
			call,
			response,
			"https://www.googleapis.com/oauth2/v3/userinfo",
			google_identity,
		)
	case .GitHub:
		identity, ok = github_identity(service, call, response)
	case .Twitter:
		identity, ok = bearer_identity(service, call, response, "https://api.twitter.com/2/users/me", twitter_identity)
	}
	return
}

token_form :: proc(config: ^Config, provider: Provider, code, verifier: string, allocator: mem.Allocator) -> string {
	client := config.providers[provider]
	secret := ""
	if provider != .Twitter {
		secret = fmt.aprintf("&client_secret=%s", escape_query(client.client_secret, allocator), allocator = allocator)
	}

	return fmt.aprintf(
		"grant_type=authorization_code&code=%s&redirect_uri=%s&client_id=%s%s&code_verifier=%s",
		escape_query(code, allocator),
		escape_query(callback_url(config, provider, allocator), allocator),
		escape_query(client.client_id, allocator),
		secret,
		escape_query(verifier, allocator),
		allocator = allocator,
	)
}

basic_authorization :: proc(client_id, client_secret: string, allocator: mem.Allocator) -> string {
	raw := fmt.aprintf("%s:%s", client_id, client_secret, allocator = allocator)
	encoded, err := base64.encode(transmute([]byte)raw, base64.ENC_TABLE, allocator)
	if err != nil {
		return ""
	}

	return fmt.aprintf("Basic %s", encoded, allocator = allocator)
}

bearer_identity :: proc(
	service: ^Service,
	call: Call,
	token_response: []byte,
	url: string,
	read: proc(data: []byte, allocator: mem.Allocator) -> (Upstream_Identity, bool),
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	allocator := call.allocator

	access, found := json_string_field(token_response, "access_token", allocator)
	if !found {
		return
	}
	status, response, called := provider_request(
		service,
		call,
		.GET,
		url,
		"",
		"application/json",
		fmt.aprintf("Bearer %s", access, allocator = allocator),
		nil,
	)
	if !called || status != .OK {
		return
	}
	return read(response, allocator)
}

google_identity :: proc(data: []byte, allocator: mem.Allocator) -> (identity: Upstream_Identity, ok: bool) {
	object, parsed := json_object(data, allocator)
	if !parsed {
		return
	}
	identity.subject, ok = json_string(object["sub"])
	if !ok {
		return
	}
	email, _ := json_string(object["email"])
	verified, _ := json_bool(object["email_verified"])

	if verified {
		identity.email, identity.verified = normalize_email(email, allocator)
	}

	return
}

twitter_identity :: proc(data: []byte, allocator: mem.Allocator) -> (identity: Upstream_Identity, ok: bool) {
	object, parsed := json_object(data, allocator)
	if !parsed {
		return
	}
	user, is_object := object["data"].(json.Object)
	if !is_object {
		return
	}
	identity.subject, ok = json_string(user["id"])

	return
}

github_identity :: proc(
	service: ^Service,
	call: Call,
	token_response: []byte,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	allocator := call.allocator

	access, found := json_string_field(token_response, "access_token", allocator)
	if !found {
		return
	}
	authorization := fmt.aprintf("Bearer %s", access, allocator = allocator)
	status, response, called := provider_request(
		service,
		call,
		.GET,
		"https://api.github.com/user",
		"",
		"application/json",
		authorization,
		nil,
	)
	if !called || status != .OK {
		return
	}
	object, parsed := json_object(response, allocator)
	if !parsed {
		return
	}
	id, id_ok := json_i64(object["id"])
	if !id_ok {
		return
	}
	identity.subject = fmt.aprintf("%d", id, allocator = allocator)
	ok = true

	email_status, emails, email_called := provider_request(
		service,
		call,
		.GET,
		"https://api.github.com/user/emails",
		"",
		"application/json",
		authorization,
		nil,
	)
	if !email_called || email_status != .OK {
		return
	}
	identity.email, identity.verified = github_primary_email(emails, allocator)
	return
}

github_primary_email :: proc(data: []byte, allocator: mem.Allocator) -> (email: string, verified: bool) {
	value, err := json.parse(data, .JSON, true, allocator)
	if err != nil {
		return
	}
	list, is_array := value.(json.Array)
	if !is_array {
		return
	}

	for item in list {
		object, is_object := item.(json.Object)
		if !is_object {
			continue
		}
		primary, _ := json_bool(object["primary"])
		verified_email, _ := json_bool(object["verified"])
		if !primary || !verified_email {
			continue
		}
		candidate, found := json_string(object["email"])
		if !found {
			continue
		}
		normalized, email_ok := normalize_email(candidate, allocator)
		if !email_ok {
			continue
		}
		return normalized, true
	}

	return
}

json_string_field :: proc(data: []byte, key: string, allocator: mem.Allocator) -> (string, bool) {
	object, ok := json_object(data, allocator)
	if !ok {
		return "", false
	}

	return json_string(object[key])
}

json_object :: proc(data: []byte, allocator: mem.Allocator) -> (json.Object, bool) {
	value, err := json.parse(data, .JSON, true, allocator)
	if err != .None {
		return {}, false
	}
	object, ok := value.(json.Object)

	return object, ok
}

json_string :: proc(value: json.Value) -> (string, bool) {
	text, ok := value.(json.String)
	if !ok || text == "" {
		return "", false
	}

	return string(text), true
}

json_bool :: proc(value: json.Value) -> (bool, bool) {
	switch parsed in value {
	case json.Boolean:
		return bool(parsed), true
	case json.String:
		return parsed == "true", true
	case json.Null, json.Integer, json.Float, json.Array, json.Object:
		return false, false
	}

	return false, false
}

json_i64 :: proc(value: json.Value) -> (i64, bool) {
	switch parsed in value {
	case json.Integer:
		return i64(parsed), true
	case json.Float:
		whole := i64(parsed)
		return whole, parsed == f64(whole)
	case json.Null, json.Boolean, json.String, json.Array, json.Object:
		return 0, false
	}

	return 0, false
}

// RFC 3986 unreserved characters pass through percent-encoding untouched.
is_unreserved :: proc(character: rune) -> bool {
	switch character {
	case '-', '.', '_', '~':
		return true
	}

	return is_alphanumeric(character)
}

escape_query :: proc(value: string, allocator: mem.Allocator) -> string {
	if strings.contains_rune(value, 0) {
		return ""
	}
	encoded, err := make([]byte, len(value) * 3, allocator)
	if err != nil {
		return ""
	}
	digits := "0123456789ABCDEF"
	used := 0

	for i in 0 ..< len(value) {
		character := value[i]

		if is_unreserved(rune(character)) {
			encoded[used] = character
			used += 1
			continue
		}

		encoded[used] = '%'
		encoded[used + 1] = digits[character >> 4]
		encoded[used + 2] = digits[character & 0xf]
		used += 3
	}

	return string(encoded[:used])
}

MAX_PROVIDER_BODY_BYTES :: 64 * 1024
// Sends one request to a sign-in provider and returns its whole answer, copied
// into the Call's allocator. False when no usable answer arrived.
provider_request :: proc(
	s: ^Service,
	c: Call,
	method: async.HTTP_Method,
	url, content_type, accept, authorization: string,
	body: []byte,
) -> (
	async.HTTP_Status,
	[]byte,
	bool,
) {
	if s == nil ||
	   c.allocator.procedure == nil ||
	   (method != .GET && method != .POST) ||
	   !strings.has_prefix(url, "https://") ||
	   !header_safe(url) ||
	   len(body) > MAX_PROVIDER_BODY_BYTES {
		return .None, nil, false
	}

	headers: [4]async.HTTP_Header
	// GitHub's API refuses a request without one.
	headers[0] = {"User-Agent", "auth"}
	count := 1

	for field in ([]async.HTTP_Header {
			{"Content-Type", content_type},
			{"Accept", accept},
			{"Authorization", authorization},
		}) {
		if field.value == "" {
			continue
		}
		if !header_safe(field.value) {
			return .None, nil, false
		}
		headers[count] = field
		count += 1
	}

	config := s.surf_config

	// What the request holds is charged to the Call's budget, when it has one.
	if scope, covered := allocator_scope(c.allocator); covered {
		if async.budget_managed(config.scope) && !async.budget_covers(scope, config.scope) {
			return .None, nil, false
		}

		config.scope, config.allocator_scope = scope, scope
	}

	config.max_body_size = min(MAX_PROVIDER_BODY_BYTES, config.max_body_size) if config.max_body_size > 0 else MAX_PROVIDER_BODY_BYTES
	config.max_redirects = 0
	config.allow_http = false
	target := url

	if s.provider_test_origin != "" {
		rest := url[len("https://"):]
		target = fmt.aprintf(
			"%s%s",
			s.provider_test_origin,
			rest[strings.index_byte(rest, '/'):],
			allocator = c.allocator,
		)
	}

	response, error := surf.execute(
		{method = method, url = target, headers = headers[:count], body = body},
		config,
		c.allocator,
	)
	defer surf.response_destroy(&response)

	if error.cause != nil {
		return .None, nil, false
	}

	copied, allocation := make([]byte, len(response.body), c.allocator)

	if allocation != nil {
		return .None, nil, false
	}

	copy(copied, response.body)

	return response.status, copied, true
}

// The budget scope that everything allocated from allocator is charged to. An
// arena has one only when all of its backing allocators charge the same scope.
// The arena and its Binding must live until the Call returns.
allocator_scope :: proc(allocator: mem.Allocator) -> (async.Budget_Scope, bool) {
	if scope, managed := async.budget_allocator_scope(allocator); managed {
		return scope, true
	}

	if allocator.procedure != mem.dynamic_arena_allocator_proc || allocator.data == nil {
		return {}, false
	}

	arena := cast(^mem.Dynamic_Arena)allocator.data
	scope, managed := async.budget_allocator_scope(arena.block_allocator)

	if !managed {
		return {}, false
	}

	for source in ([]mem.Allocator {
			arena.used_blocks.allocator,
			arena.unused_blocks.allocator,
			arena.out_band_allocations.allocator,
		}) {
		other, tracked := async.budget_allocator_scope(source)

		if !tracked || !async.budget_same_scope(scope, other) {
			return {}, false
		}
	}

	return scope, true
}

Authorize_Input :: struct {
	response_type, client_id, redirect_uri, state, code_challenge, code_challenge_method, provider: string,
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
begin_authorization :: proc(s: ^Service, c: Call, i: Authorize_Input) -> (r: Authorize_Result, e: Failure) {
	if f := admit(s, c, true); f.kind != .None {
		return {}, f
	}

	cfg := s.config

	if cfg.public_origin == "" || cfg.client_id == "" {
		return {}, {kind = .Missing_Dependency, code = "server_error"}
	}

	redirect_ok := redirect_allowed(cfg, i.redirect_uri)

	if redirect_ok {
		r.redirect_uri = i.redirect_uri
		r.state = i.state
	}

	p, ready := provider_ready(cfg, i.provider)

	if i.provider != "" && !ready {
		return r, {kind = .Not_Found, code = "not_found"}
	}

	if i.response_type != "" && i.response_type != "code" {
		return r, {kind = .Invalid_Input, code = "unsupported_response_type"}
	}

	if i.response_type != "code" ||
	   !ready ||
	   i.client_id != cfg.client_id ||
	   i.code_challenge_method != "S256" ||
	   !redirect_ok ||
	   !state_ok_value(i.state) ||
	   !challenge_ok_value(i.code_challenge) {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}

	raw, ok := random_token(c.allocator)
	verifier, vok := random_token(c.allocator)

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
			provider = PROVIDERS[p].name,
			verifier = verifier,
			expires_at = current_time(s) + OAUTH_SECONDS,
		},
	)

	if o.kind != .Ok {
		return r, store_failure(o)
	}

	r.location = authorize_location(cfg, p, raw, code_challenge(verifier, c.allocator), c.allocator)

	if !header_safe(r.location) {
		return r, {kind = .Store_Failed, code = "server_error"}
	}

	r.cookie = raw

	return r, {}
}
complete_authorization :: proc(s: ^Service, c: Call, i: Callback_Input) -> (r: Callback_Result, e: Failure) {
	if f := admit(s, c, true); f.kind != .None {
		return {}, f
	}

	p, ready := provider_ready(s.config, i.provider)

	if !ready {
		return {}, {kind = .Not_Found, code = "not_found"}
	}

	if i.cookie == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}

	hash := token_hash(i.cookie, c.allocator)
	row, found, o := s.store.ops.load_transaction(s.store.data, store_context(s, c), hash)

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	if !found {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}

	r.transaction = row
	r.cookie = i.cookie

	if i.state != i.cookie {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}

	if row.expires_at <= current_time(s) {
		removed := s.store.ops.delete_transaction(s.store.data, store_context(s, c), hash)

		if removed.kind != .Ok {
			return {}, store_failure(removed)
		}

		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}

	if row.provider != PROVIDERS[p].name {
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

	identity, ok := exchange(s, c, p, i.code, row.verifier, hash)

	if !ok {
		removed := s.store.ops.delete_transaction(s.store.data, store_context(s, c), hash)

		if removed.kind == .Failed {
			return {}, store_failure(removed)
		}

		return r, {kind = .Provider_Failed, code = "server_error"}
	}

	result, done := s.store.ops.complete_provider_login(
		s.store.data,
		store_context(s, c),
		{
			state_hash = hash,
			provider = PROVIDERS[p].name,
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
	}

	if done.kind != .Ok || result.kind == .Missing {
		return r, {kind = .Invalid_Input, code = "invalid_request"}
	}

	r.login = result

	return r, {}
}
redeem_authorization :: proc(s: ^Service, c: Call, i: Authorization_Input) -> (Session_Result, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}

	if i.grant_type != "authorization_code" {
		return {}, {kind = .Invalid_Input, code = "unsupported_grant_type"}
	}

	if i.code == "" || i.redirect_uri == "" || i.client_id == "" || i.verifier == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}

	if i.client_id != s.config.client_id || s.config.client_id == "" {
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
	}

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	return {session = row, token = token}, {}
}
link_identity :: proc(s: ^Service, c: Call, i: Identity_Link_Input) -> (Attach_Result, Failure) {
	if e := admit(s, c, true); e.kind != .None {
		return {}, e
	}

	if i.account_id <= 0 || i.state == "" {
		return {}, {kind = .Invalid_Input, code = "invalid_request"}
	}

	if i.cookie == "" {
		return {}, {kind = .Not_Found, code = "not_found"}
	}

	open := i.password != ""
	p: Account_Proof

	if open {
		a, found, o := s.store.ops.find_account_by_id(s.store.data, store_context(s, c), i.account_id)

		if o.kind != .Ok {
			return {}, store_failure(o)
		}

		if !found {
			return {}, {kind = .Not_Found, code = "not_found"}
		}

		if !check_password(i.password, a.password_hash, c.allocator) {
			return {}, {kind = .Unauthorized, code = "invalid_credentials"}
		}

		p = {
			account_id    = a.id,
			password_hash = a.password_hash,
		}
	} else {
		e: Failure
		p, e = proof_for(s, c, i.session_token, "", false)

		if e.kind != .None {
			return {}, e
		}

		if p.account_id != i.account_id {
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
	)

	if o.kind == .Not_Found {
		return {}, {kind = .Not_Found, code = "not_found"}
	}

	if o.kind == .Conflict {
		return {}, {kind = .Conflict, code = "identity_exists"}
	}

	if o.kind != .Ok {
		return {}, store_failure(o)
	}

	return r, {}
}
