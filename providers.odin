package auth

import "core:encoding/base64"
import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:strings"

Upstream_Identity :: struct {
	subject:  string,
	email:    string,
	verified: bool,
}

callback_url :: proc(config: ^Config, provider: Provider) -> string {
	return fmt.tprintf(
		"%s/api/v1/oauth/providers/%s/callback",
		config.public_origin,
		provider_name(provider),
	)
}

authorize_location :: proc(
	config: ^Config,
	provider: Provider,
	state, challenge: string,
) -> string {
	client := config.providers[provider]
	location := fmt.tprintf(
		"https://%s?client_id=%s&redirect_uri=%s&response_type=code&scope=%s&state=%s&code_challenge=%s&code_challenge_method=S256",
		authorize_host(provider),
		escape_query(client.client_id),
		escape_query(callback_url(config, provider)),
		escape_query(provider_scope(provider)),
		escape_query(state),
		escape_query(challenge),
	)
	if provider == .Apple do location = fmt.tprintf("%s&response_mode=form_post&nonce=%s", location, token_hash(state))
	return location
}

exchange :: proc(
	config: ^Config,
	provider: Provider,
	code, verifier, nonce: string,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	if config.client == nil {
		log.error("Authorization provider client is missing")
		return
	}
	client := config.providers[provider]
	if client.client_id == "" {
		log.error("Authorization provider is not configured")
		return
	}

	body := token_form(config, provider, code, verifier)
	authorization := ""
	if provider == .Twitter && client.client_secret != "" do authorization = basic_authorization(client.client_id, client.client_secret)
	accept := ""
	if provider == .GitHub || provider == .Twitter do accept = "application/json"
	status, response, called := config.client(
		config.client_data,
		"POST",
		token_url(provider),
		"application/x-www-form-urlencoded",
		accept,
		authorization,
		transmute([]byte)body,
	)
	if !called || status != 200 {
		log.error("Could not exchange the authorization code")
		return
	}

	switch provider {
	case .Apple:
		identity, ok = apple_identity(config, response, nonce)
	case .Google:
		identity, ok = bearer_identity(
			config,
			response,
			"https://www.googleapis.com/oauth2/v3/userinfo",
			google_identity,
		)
	case .GitHub:
		identity, ok = github_identity(config, response)
	case .Twitter:
		identity, ok = bearer_identity(
			config,
			response,
			"https://api.twitter.com/2/users/me",
			twitter_identity,
		)
	}
	if !ok do log.error("Could not read the provider identity")
	return
}

token_form :: proc(config: ^Config, provider: Provider, code, verifier: string) -> string {
	client := config.providers[provider]
	secret := ""
	if provider != .Twitter do secret = fmt.tprintf("&client_secret=%s", escape_query(client.client_secret))
	return fmt.tprintf(
		"grant_type=authorization_code&code=%s&redirect_uri=%s&client_id=%s%s&code_verifier=%s",
		escape_query(code),
		escape_query(callback_url(config, provider)),
		escape_query(client.client_id),
		secret,
		escape_query(verifier),
	)
}

basic_authorization :: proc(client_id, client_secret: string) -> string {
	raw := fmt.tprintf("%s:%s", client_id, client_secret)
	encoded, err := base64.encode(transmute([]byte)raw, base64.ENC_TABLE, context.temp_allocator)
	if err != nil do return ""
	return fmt.tprintf("Basic %s", encoded)
}

bearer_identity :: proc(
	config: ^Config,
	token_response: []byte,
	url: string,
	read: proc(data: []byte) -> (Upstream_Identity, bool),
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	access, found := json_string_field(token_response, "access_token")
	if !found do return
	status, response, called := config.client(
		config.client_data,
		"GET",
		url,
		"",
		"application/json",
		fmt.tprintf("Bearer %s", access),
		nil,
	)
	if !called || status != 200 do return
	return read(response)
}

google_identity :: proc(data: []byte) -> (identity: Upstream_Identity, ok: bool) {
	object, parsed := json_object(data)
	if !parsed do return
	identity.subject, ok = json_string(object["sub"])
	if !ok do return
	identity.email, _ = json_string(object["email"])
	identity.verified, _ = json_bool(object["email_verified"])
	if !identity.verified do identity.email = ""
	email, normalized := normalize_email(identity.email)
	if normalized do identity.email = email
	else do identity.email = ""
	if identity.email == "" do identity.verified = false
	return
}

twitter_identity :: proc(data: []byte) -> (identity: Upstream_Identity, ok: bool) {
	object, parsed := json_object(data)
	if !parsed do return
	user, is_object := object["data"].(json.Object)
	if !is_object do return
	identity.subject, ok = json_string(user["id"])
	return
}

github_identity :: proc(
	config: ^Config,
	token_response: []byte,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	access, found := json_string_field(token_response, "access_token")
	if !found do return
	authorization := fmt.tprintf("Bearer %s", access)
	status, response, called := config.client(
		config.client_data,
		"GET",
		"https://api.github.com/user",
		"",
		"application/json",
		authorization,
		nil,
	)
	if !called || status != 200 do return
	object, parsed := json_object(response)
	if !parsed do return
	id, id_ok := json_i64(object["id"])
	if !id_ok do return
	identity.subject = fmt.tprintf("%d", id)
	ok = true

	email_status, emails, email_called := config.client(
		config.client_data,
		"GET",
		"https://api.github.com/user/emails",
		"",
		"application/json",
		authorization,
		nil,
	)
	if !email_called || email_status != 200 do return
	identity.email, identity.verified = github_primary_email(emails)
	return
}

github_primary_email :: proc(data: []byte) -> (email: string, verified: bool) {
	value, err := json.parse(data, .JSON, true, context.temp_allocator)
	if err != nil do return
	list, is_array := value.(json.Array)
	if !is_array do return
	for item in list {
		object, is_object := item.(json.Object)
		if !is_object do continue
		primary, _ := json_bool(object["primary"])
		verified_email, _ := json_bool(object["verified"])
		if !primary || !verified_email do continue
		candidate, found := json_string(object["email"])
		if !found do continue
		normalized, email_ok := normalize_email(candidate)
		if !email_ok do continue
		return normalized, true
	}
	return
}


json_string_field :: proc(data: []byte, key: string) -> (string, bool) {
	object, ok := json_object(data)
	if !ok do return "", false
	return json_string(object[key])
}

json_object :: proc(data: []byte) -> (json.Object, bool) {
	value, err := json.parse(data, .JSON, true, context.temp_allocator)
	if err != .None do return {}, false
	object, ok := value.(json.Object)
	return object, ok
}

json_string :: proc(value: json.Value) -> (string, bool) {
	text, ok := value.(json.String)
	if !ok || text == "" do return "", false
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

authorize_host :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "accounts.google.com/o/oauth2/v2/auth"
	case .Apple:
		return "appleid.apple.com/auth/authorize"
	case .GitHub:
		return "github.com/login/oauth/authorize"
	case .Twitter:
		return "twitter.com/i/oauth2/authorize"
	}
	return ""
}

token_url :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "https://oauth2.googleapis.com/token"
	case .Apple:
		return "https://appleid.apple.com/auth/token"
	case .GitHub:
		return "https://github.com/login/oauth/access_token"
	case .Twitter:
		return "https://api.twitter.com/2/oauth2/token"
	}
	return ""
}

escape_query :: proc(value: string) -> string {
	if strings.contains_rune(value, 0) do return ""
	encoded, err := make([]byte, len(value) * 3, context.temp_allocator)
	if err != nil do return ""
	digits := "0123456789ABCDEF"
	used := 0
	for i in 0 ..< len(value) {
		character := value[i]
		unreserved :=
			(character >= 'A' && character <= 'Z') ||
			(character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '.' ||
			character == '_' ||
			character == '~'
		if unreserved {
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

provider_scope :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "openid email profile"
	case .Apple:
		return "name email"
	case .GitHub:
		return "read:user user:email"
	case .Twitter:
		return "users.read"
	}
	return ""
}
