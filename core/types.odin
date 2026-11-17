package auth_core

import "core:crypto/hash"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"

config_error :: proc(config: ^Config) -> string {
	if config.redirect_count < 0 || config.redirect_count > len(config.redirect_uris) do return "Invalid redirect URI count"
	if config.invalid do return "Too many redirect URIs"
	if !public_url_ok(config.public_origin, config.development, true) do return "AUTH_PUBLIC_ORIGIN must be an absolute HTTPS origin (HTTP loopback in development)"
	for uri in config.redirect_uris[:config.redirect_count] {
		if !public_url_ok(uri, config.development, false) do return "AUTH_REDIRECT_URIS contains an invalid or insecure URL"
	}
	for provider in Provider {
		if config.providers[provider].client_id == "" do continue
		if config.client_id == "" || config.redirect_count == 0 do return "OAuth requires AUTH_CLIENT_ID and AUTH_REDIRECT_URIS"
		if provider != .Twitter && config.providers[provider].client_secret == "" do return "An enabled OAuth provider is missing its client secret"
	}
	return ""
}

public_url_ok :: proc(value: string, development, origin_only: bool) -> bool {
	if !header_safe(value) || strings.contains(value, " ") || strings.contains(value, "#") || strings.contains(value, "\\") do return false
	rest := value
	secure := strings.has_prefix(value, "https://")
	if secure do rest = value[8:]
	else if development && strings.has_prefix(value, "http://") do rest = value[7:]
	else do return false
	end := len(rest)
	for index in 0 ..< len(rest) {
		if rest[index] == '/' || rest[index] == '?' {
			end = index
			break
		}
	}
	authority := rest[:end]
	if origin_only && end != len(rest) && rest[end:] != "/" do return false
	if authority == "" || strings.contains(authority, "@") || strings.contains(authority, "%") do return false
	host := authority
	port_text := ""
	if strings.has_prefix(host, "[") {
		close := strings.index_byte(host, ']')
		if close < 1 do return false
		if close + 1 < len(host) {
			if host[close + 1] != ':' do return false
			port_text = host[close + 2:]
			if port_text == "" do return false
		}
		host = host[1:close]
		if net.parse_address(host) == nil do return false
	} else {
		if colon := strings.index_byte(host, ':'); colon >= 0 {
			port_text = host[colon + 1:]
			host = host[:colon]
			if port_text == "" do return false
		}
		storage: [258]u8
		if len(host) > 254 {
			return false
		}
		used := copy(storage[:], "url@")
		used += copy(storage[used:], host)
		if !valid_email(string(storage[:used])) {
			return false
		}
	}
	if port_text != "" {
		port, valid := strconv.parse_int(port_text)
		if !valid || port < 1 || port > 65535 do return false
	}
	return secure || host == "localhost" || host == "127.0.0.1" || host == "::1"
}

Account_Row :: struct {
	id:            i64,
	user_id:       i64,
	email:         string,
	password_hash: string,
	verified_at:   i64,
}

Session_Record :: struct {
	id:           i64,
	account_id:   i64,
	user_id:      i64,
	email:        string,
	expires_at:   i64,
	created_at:   i64,
	last_seen_at: i64,
	verified:     bool,
}

Transaction_Row :: struct {
	id:             i64,
	client_state:   string,
	redirect_uri:   string,
	code_challenge: string,
	provider:       string,
	verifier:       string,
	expires_at:     i64,
}

Login_Kind :: enum {
	Missing,
	Code,
	Email_Exists,
}

Login_Result :: struct {
	kind:         Login_Kind,
	code:         string,
	account_id:   i64,
	user_id:      i64,
	redirect_uri: string,
	client_state: string,
}

Attach_Result :: struct {
	user_id:         i64,
	email:           string,
	session:         Session_Record,
	token:           string,
	created_session: bool,
	provider:        string,
}

Code_Row :: struct {
	client_id:      string,
	id:             i64,
	redirect_uri:   string,
	code_challenge: string,
	account_id:     i64,
	expires_at:     i64,
}

Pending_Row :: struct {
	account_id: i64,
	provider:   string,
	subject:    string,
	expires_at: i64,
}

Identity_Account :: struct {
	account_id: i64,
	user_id:    i64,
}

// User is the person. Account is that person's one login.
// Identity is one provider subject on the account. Session is a logged-in account.
Provider :: enum {
	Google,
	Apple,
	GitHub,
	Twitter,
}

Provider_Client :: struct {
	client_id:     string,
	client_secret: string,
}

// Tests pass a fake. Production passes https_exchange. data is client_data.
Client :: proc(
	data: rawptr,
	method, url, content_type, accept, authorization: string,
	body: []byte,
) -> (
	status: int,
	response: []byte,
	ok: bool,
)

Config :: struct {
	client_id:      string,
	redirect_uris:  [8]string,
	redirect_count: int,
	public_origin:  string,
	providers:      [Provider]Provider_Client,
	development:    bool,
	invalid:        bool,
	client:         Client,
	client_data:    rawptr,
	apple_keys:     Apple_Keys,
	limiter:        Rate_Limiter,
	mailer:         Mail_Client,
	mail_data:      rawptr,
}

provider_from_name :: proc(name: string) -> (provider: Provider, ok: bool) {
	switch name {
	case "google":
		return .Google, true
	case "apple":
		return .Apple, true
	case "github":
		return .GitHub, true
	case "twitter":
		return .Twitter, true
	}
	return
}

provider_name :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "google"
	case .Apple:
		return "apple"
	case .GitHub:
		return "github"
	case .Twitter:
		return "twitter"
	}
	return ""
}

Mail_Client :: proc(data: rawptr, recipient, subject, body: string) -> bool

Account_Proof :: struct {
	session_id, account_id:    i64,
	token_hash, password_hash: string,
	reauth_until:              i64,
}

Account_Input :: struct {
	email:    string `json:"email"`,
	password: string `json:"password"`,
}

Session_Input :: struct {
	email:    string `json:"email"`,
	password: string `json:"password"`,
}

Link_Input :: struct {
	state:    string `json:"state"`,
	password: string `json:"password"`,
}

Account_View :: struct {
	id:                i64 `json:"id"`,
	user_id:           i64 `json:"user_id"`,
	email:             string `json:"email"`,
	verification_sent: bool `json:"verification_sent"`,
}

Session_View :: struct {
	id:             i64 `json:"id"`,
	user_id:        i64 `json:"user_id"`,
	account_id:     i64 `json:"account_id"`,
	email:          string `json:"email"`,
	expires_at:     i64 `json:"expires_at"`,
	email_verified: bool `json:"email_verified"`,
}

Token_View :: struct {
	access_token: string `json:"access_token"`,
	token_type:   string `json:"token_type"`,
	expires_in:   i64 `json:"expires_in"`,
	account_id:   i64 `json:"account_id"`,
	user_id:      i64 `json:"user_id"`,
	session_id:   i64 `json:"session_id"`,
}

Link_View :: struct {
	provider:   string `json:"provider"`,
	account_id: i64 `json:"account_id"`,
	user_id:    i64 `json:"user_id"`,
}

Link_Session_View :: struct {
	provider:   string `json:"provider"`,
	account_id: i64 `json:"account_id"`,
	user_id:    i64 `json:"user_id"`,
	session:    Session_View `json:"session"`,
}

API_Error :: struct {
	error: string `json:"error"`,
}

OAuth_Error :: struct {
	error:             string `json:"error"`,
	error_description: string `json:"error_description,omitempty"`,
}

RATE_WINDOW :: time.Minute

Rate_Bucket :: struct {
	key:     [32]byte,
	started: time.Tick,
	count:   int,
}

Rate_Limiter :: struct {
	mutex:   sync.Mutex,
	buckets: [1024]Rate_Bucket,
}

// Active buckets are never evicted. Filling the bounded table fails closed
// instead of letting a stream of new identities reset existing account limits.
rate_allow :: proc(limiter: ^Rate_Limiter, key: string, limit: int, now: time.Tick) -> bool {
	digest: [32]byte
	hash.hash_string_to_buffer(.SHA256, key, digest[:])
	sync.mutex_lock(&limiter.mutex)
	defer sync.mutex_unlock(&limiter.mutex)
	free_slot := -1
	for &bucket, index in limiter.buckets {
		if bucket.count == 0 || time.tick_diff(bucket.started, now) >= RATE_WINDOW {
			if free_slot < 0 do free_slot = index
			continue
		}
		if bucket.key == digest {
			if bucket.count >= limit do return false
			bucket.count += 1
			return true
		}
	}
	if free_slot < 0 do return false
	limiter.buckets[free_slot] = {
		key     = digest,
		started = now,
		count   = 1,
	}
	return true
}

authorize_key :: proc(key: string) -> bool {
	switch key {
	case "response_type",
	     "client_id",
	     "redirect_uri",
	     "state",
	     "code_challenge",
	     "code_challenge_method",
	     "provider",
	     "scope":
		return true
	}
	return false
}

redirect_allowed :: proc(config: ^Config, uri: string) -> bool {
	if !header_safe(uri) do return false
	for index in 0 ..< config.redirect_count {
		if config.redirect_uris[index] == uri do return true
	}
	return false
}

provider_ready :: proc(config: ^Config, name: string) -> (provider: Provider, ok: bool) {
	found, known := provider_from_name(name)
	if !known || config.providers[found].client_id == "" do return
	provider = found
	ok = true
	return
}

state_ok_value :: proc(value: string) -> bool {
	return len(value) >= 1 && len(value) <= 512 && header_safe(value)
}

challenge_ok_value :: proc(value: string) -> bool {
	if len(value) != 43 do return false
	for index in 0 ..< len(value) {
		character := rune(value[index])
		if !is_alphanumeric(character) && character != '-' && character != '_' do return false
	}
	return true
}

header_safe :: proc(value: string) -> bool {
	if value == "" do return false
	for character in value {
		if character < ' ' || character >= 127 do return false
	}
	return true
}

@(private)
is_digit :: proc(character: rune) -> bool {
	return character >= '0' && character <= '9'
}

@(private)
is_alphanumeric :: proc(character: rune) -> bool {
	return(
		is_digit(character) ||
		(character >= 'a' && character <= 'z') ||
		(character >= 'A' && character <= 'Z') \
	)
}

// The unquoted local-part punctuation of RFC 5322 atext, plus the dot.
@(private)
is_email_local_symbol :: proc(character: rune) -> bool {
	switch character {
	case '.',
	     '!',
	     '#',
	     '$',
	     '%',
	     '&',
	     '\'',
	     '*',
	     '+',
	     '-',
	     '/',
	     '=',
	     '?',
	     '^',
	     '_',
	     '`',
	     '{',
	     '|',
	     '}',
	     '~':
		return true
	}
	return false
}

// Account identifiers use bare ASCII addresses without display names or quoted local parts.
valid_email :: proc(value: string) -> bool {
	if len(value) > 254 || strings.count(value, "@") != 1 do return false
	at := strings.index_byte(value, '@')
	if at < 1 || at > 64 || at == len(value) - 1 do return false
	local := value[:at]
	if local[0] == '.' || local[len(local) - 1] == '.' || strings.contains(local, "..") do return false
	for character in local {
		if !is_alphanumeric(character) && !is_email_local_symbol(character) do return false
	}
	rest := value[at + 1:]
	for {
		label, more := strings.split_iterator(&rest, ".")
		if !more do break
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label) - 1] == '-' do return false
		for character in label {
			if !is_alphanumeric(character) && character != '-' do return false
		}
	}
	return true
}

normalize_email :: proc(value: string, allocator: mem.Allocator) -> (string, bool) {
	trimmed := strings.trim_space(value)
	if !valid_email(trimmed) do return "", false
	buffer, err := make([]byte, len(trimmed), allocator)
	if err != nil do return "", false
	for character, index in trimmed {
		lower := character
		if lower >= 'A' && lower <= 'Z' do lower += 32
		buffer[index] = byte(lower)
	}
	return string(buffer), true
}
