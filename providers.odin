package auth
import core "core"
import "core:encoding/json"
import "core:fmt"
import "core:log"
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
