package auth

import core "core"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import server "shared:saba"
import sqlite "sqlite"
import "core:crypto/rsa"
import "core:time"
import "core:encoding/json"

load_config :: proc(development: bool, port := 8080) -> Config {
	config := Config {
		development = development,
		client      = https_exchange,
	}
	config.client_id = os.get_env("AUTH_CLIENT_ID", context.allocator)
	origin := os.get_env("AUTH_PUBLIC_ORIGIN", context.allocator)
	for len(origin) > 0 && origin[len(origin) - 1] == '/' {
		origin = origin[:len(origin) - 1]
	}
	if development && origin == "" {
		origin_port := port
		if origin_port == 0 do origin_port = 8080
		origin = fmt.aprintf("http://localhost:%d", origin_port, allocator = context.allocator)
	}
	config.public_origin = origin

	uris := os.get_env("AUTH_REDIRECT_URIS", context.allocator)
	rest := uris
	for {
		part, more := strings.split_iterator(&rest, ",")
		if !more do break

		part = strings.trim_space(part)
		if part == "" do continue

		if config.redirect_count == len(config.redirect_uris) {
			config.invalid = true
			break
		}
		config.redirect_uris[config.redirect_count] = part
		config.redirect_count += 1
	}

	for provider in Provider {
		name := provider_env(provider)

		config.providers[provider].client_id = os.get_env(
			fmt.tprintf("AUTH_%s_CLIENT_ID", name),
			context.allocator,
		)

		config.providers[provider].client_secret = os.get_env(
			fmt.tprintf("AUTH_%s_CLIENT_SECRET", name),
			context.allocator,
		)
	}
	if config.client_id == "" && development do config.client_id = "web"
	if config.redirect_count == 0 && development {
		config.redirect_uris[0] = fmt.aprintf(
			"%s/oauth/callback",
			origin,
			allocator = context.allocator,
		)
		config.redirect_count = 1
	}
	return config
}


config_error :: core.config_error
public_url_ok :: core.public_url_ok

Account_Row :: core.Account_Row
Session_Record :: core.Session_Record
Transaction_Row :: core.Transaction_Row
Login_Kind :: core.Login_Kind
Login_Result :: core.Login_Result
Attach_Result :: core.Attach_Result
Code_Row :: core.Code_Row
Pending_Row :: core.Pending_Row
Identity_Account :: core.Identity_Account

Provider :: core.Provider
Provider_Client :: core.Provider_Client
Client :: core.Client
Config :: core.Config
provider_from_name :: core.provider_from_name
provider_name :: core.provider_name

Account_Input :: core.Account_Input
Session_Input :: core.Session_Input
Link_Input :: core.Link_Input
Account_View :: core.Account_View
Session_View :: core.Session_View
Token_View :: core.Token_View
Link_View :: core.Link_View
Link_Session_View :: core.Link_Session_View
API_Error :: core.API_Error
OAuth_Error :: core.OAuth_Error

Store_Kind :: sqlite.Store_Kind
Outcome :: sqlite.Outcome
begin :: sqlite.begin
commit :: sqlite.commit
rollback :: sqlite.rollback
write_row :: sqlite.write_row
fetch :: sqlite.fetch
one_text :: sqlite.one_text
two_text :: sqlite.two_text
two_text_values :: sqlite.two_text_values
optional_texts :: sqlite.optional_texts
texts :: sqlite.texts
constraint_text :: sqlite.constraint_text
Account_Proof :: sqlite.Account_Proof
check_proof :: sqlite.check_proof
mutate_account :: sqlite.mutate_account
decode_count :: sqlite.decode_count
create_password_account :: sqlite.create_password_account
find_account_by_email :: sqlite.find_account_by_email
find_account_by_id :: sqlite.find_account_by_id
insert_user :: sqlite.insert_user
insert_account :: sqlite.insert_account
fetch_account_email :: sqlite.fetch_account_email
decode_account :: sqlite.decode_account
create_session :: sqlite.create_session
find_session :: sqlite.find_session
delete_session :: sqlite.delete_session
insert_session :: sqlite.insert_session
fetch_session :: sqlite.fetch_session
decode_session :: sqlite.decode_session
Email_Token_Row :: sqlite.Email_Token_Row
issue_email_token :: sqlite.issue_email_token
revoke_account_credentials :: sqlite.revoke_account_credentials
redeem_email_token :: sqlite.redeem_email_token
decode_email_token :: sqlite.decode_email_token
save_transaction :: sqlite.save_transaction
load_transaction :: sqlite.load_transaction
delete_transaction :: sqlite.delete_transaction
complete_provider_login :: sqlite.complete_provider_login
redeem_authorization :: sqlite.redeem_authorization
attach_identity :: sqlite.attach_identity
insert_identity :: sqlite.insert_identity
insert_code :: sqlite.insert_code
insert_pending :: sqlite.insert_pending
find_identity :: sqlite.find_identity
decode_transaction :: sqlite.decode_transaction
decode_code :: sqlite.decode_code
decode_pending :: sqlite.decode_pending
decode_identity_account :: sqlite.decode_identity_account
init_schema :: sqlite.init_schema
AUTH_MIGRATION_1 :: sqlite.AUTH_MIGRATION_1
migrate :: sqlite.migrate
revoke_owned_session :: sqlite.revoke_owned_session
cleanup_expired :: sqlite.cleanup_expired

Active_Session :: sqlite.Active_Session
decode_active_session :: sqlite.decode_active_session

valid_email :: core.valid_email
normalize_email :: proc(value: string) -> (string, bool) {
	return core.normalize_email(value, context.temp_allocator)
}

random_token :: proc() -> (string, bool) {return core.random_token(context.temp_allocator)}
token_hash :: proc(token: string) -> string {return core.token_hash(token, context.temp_allocator)}
code_challenge :: proc(verifier: string) -> string {
	return core.code_challenge(verifier, context.temp_allocator)
}
base64_url :: proc(data: []byte) -> string {return core.base64_url(data, context.temp_allocator)}
base64_url_decode :: proc(value: string) -> ([]byte, bool) {
	return core.base64_url_decode(value, context.temp_allocator)
}
hash_password :: proc(password: string) -> (string, bool) {
	return core.hash_password(password, context.temp_allocator)
}
check_password :: proc(password, encoded: string) -> bool {
	return core.check_password(password, encoded, context.temp_allocator)
}
parse_password_hash :: proc(encoded: string) -> ([]byte, []byte, bool) {
	return core.parse_password_hash(encoded, context.temp_allocator)
}
hex_encode :: proc(data: []byte) -> string {return core.hex_encode(data, context.temp_allocator)}
PASSWORD_ITERATIONS :: core.PASSWORD_ITERATIONS
PASSWORD_MIN :: core.PASSWORD_MIN
PASSWORD_MAX :: core.PASSWORD_MAX
OAUTH_SECONDS :: core.OAUTH_SECONDS
SESSION_SECONDS :: core.SESSION_SECONDS
SESSION_IDLE_SECONDS :: core.SESSION_IDLE_SECONDS
password_ok :: core.password_ok
derive_dummy :: core.derive_dummy
parse_i64 :: core.parse_i64
bytes_equal :: core.bytes_equal

DUMMY_SALT := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

DUMMY_DIGEST := [32]byte {
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
	0xa5,
}

APPLE_KEYS_URL :: core.APPLE_KEYS_URL
Apple_Key :: core.Apple_Key
Apple_Keys :: core.Apple_Keys
apple_key :: proc(config: ^Config, id: string, now: i64) -> (rsa.Public_Key, bool) {
	service := legacy_service(nil, config)
	return core.apple_key(&service, legacy_call(context.temp_allocator), id, now)
}
apple_identity :: proc(
	config: ^Config,
	data: []byte,
	expected_nonce: string,
) -> (
	Upstream_Identity,
	bool,
) {
	service := legacy_service(nil, config)
	return core.apple_identity(&service, legacy_call(context.temp_allocator), data, expected_nonce)
}

Rate_Bucket :: core.Rate_Bucket
Rate_Limiter :: core.Rate_Limiter
rate_allow :: core.rate_allow
request_allowed :: proc(config: ^Config, conn: ^server.Connection) -> bool {
	now := time.tick_now()
	if !rate_allow(&config.limiter, "global", 200, now) do return false
	peer := "unknown"
	endpoint, err := net.peer_endpoint(conn.socket)
	if err == nil do peer = net.address_to_string(endpoint.address)
	// Forwarded headers are intentionally ignored: only the socket peer is trusted.
	return rate_allow(&config.limiter, fmt.tprintf("ip:%s", peer), 30, now)
}

account_allowed :: proc(config: ^Config, email: string) -> bool {
	return rate_allow(&config.limiter, fmt.tprintf("account:%s", email), 10, time.tick_now())
}

rate_response :: proc(request: ^server.Request) -> server.Response {
	response := api_error(request, .Too_Many_Requests, "rate_limited")
	headers := make([]server.Header, len(response.headers) + 1, request.allocator)
	copy(headers, response.headers)
	headers[len(response.headers)] = {"Retry-After", "60"}
	response.headers = headers
	return response
}

RATE_WINDOW :: core.RATE_WINDOW

Upstream_Identity :: core.Upstream_Identity
callback_url :: proc(config: ^Config, provider: Provider) -> string {
	return core.callback_url(config, provider, context.temp_allocator)
}
authorize_location :: proc(
	config: ^Config,
	provider: Provider,
	state, challenge: string,
) -> string {
	return core.authorize_location(config, provider, state, challenge, context.temp_allocator)
}
exchange :: proc(
	config: ^Config,
	provider: Provider,
	code, verifier, nonce: string,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	service := legacy_service(nil, config)
	return core.exchange(
		&service,
		legacy_call(context.temp_allocator),
		provider,
		code,
		verifier,
		nonce,
	)
}
token_form :: proc(config: ^Config, provider: Provider, code, verifier: string) -> string {
	return core.token_form(config, provider, code, verifier, context.temp_allocator)
}
basic_authorization :: proc(client_id, client_secret: string) -> string {
	return core.basic_authorization(client_id, client_secret, context.temp_allocator)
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
	return core.google_identity(data, context.temp_allocator)
}
twitter_identity :: proc(data: []byte) -> (identity: Upstream_Identity, ok: bool) {
	return core.twitter_identity(data, context.temp_allocator)
}
github_identity :: proc(
	config: ^Config,
	token_response: []byte,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	service := legacy_service(nil, config)
	return core.github_identity(&service, legacy_call(context.temp_allocator), token_response)
}
github_primary_email :: proc(data: []byte) -> (email: string, verified: bool) {
	return core.github_primary_email(data, context.temp_allocator)
}
json_string_field :: proc(data: []byte, key: string) -> (string, bool) {
	return core.json_string_field(data, key, context.temp_allocator)
}
json_object :: proc(data: []byte) -> (json.Object, bool) {
	return core.json_object(data, context.temp_allocator)
}
json_string :: core.json_string
json_bool :: core.json_bool
json_i64 :: core.json_i64
authorize_host :: core.authorize_host
token_url :: core.token_url
escape_query :: proc(value: string) -> string {
	return core.escape_query(value, context.temp_allocator)
}
provider_scope :: core.provider_scope

// The application supplies delivery through a future external service.
// A nil adapter disables email requests without blocking other auth flows.
Mail_Client :: proc(data: rawptr, recipient, subject, body: string) -> bool

mail_ready :: proc(config: ^Config) -> bool {
	return config != nil && config.mailer != nil
}

deliver_mail :: proc(config: ^Config, recipient, subject, body: string) -> bool {
	if !mail_ready(config) do return false
	return config.mailer(config.mail_data, recipient, subject, body)
}

send_account_link :: proc(config: ^Config, email, purpose, token: string) -> bool {
	path, action := "", ""
	switch purpose {
	case "verify":
		path, action = "/verifyEmail", "Verify your email"
	case "magic":
		path, action = "/magicLink", "Log in"
	case "reset":
		path, action = "/resetPassword", "Reset your password"
	case "email_change":
		path, action = "/confirmEmail", "Confirm your new email"
	case:
		return false
	}
	// Fragments are never sent to the web server or included in HTTP Referer.
	link := fmt.tprintf("%s%s#token=%s", config.public_origin, path, token)
	body := fmt.tprintf(
		"%s\n\n%s\n\nThis link can be used once. If you didn't request it, you can ignore this email.\n",
		action,
		link,
	)
	return deliver_mail(config, email, action, body)
}
