// Legacy convenience facade: one Saba connection, one Kakunou database and a
// Config found through context.user_ptr. New hosts compose auth/core with the
// auth/http, auth/sqlite, auth/saba and auth/surf adapters directly.
package auth

import core "core"
import "core:fmt"
import "core:os"
import "core:strings"
import mapping "http"
import server "shared:saba"
import sqlite "sqlite"

Config :: core.Config
Provider :: core.Provider
Store_Kind :: core.Store_Kind
config_error :: core.config_error
password_ok :: core.password_ok

init_schema :: sqlite.init_schema
decode_count :: sqlite.decode_count
unix_now :: sqlite.unix_now
create_password_account :: sqlite.create_password_account
create_session :: sqlite.create_session
find_session :: sqlite.find_session
delete_session :: sqlite.delete_session
issue_email_token :: sqlite.issue_email_token
redeem_email_token :: sqlite.redeem_email_token
cleanup_expired :: sqlite.cleanup_expired

// These helpers borrow context.temp_allocator for their results.
normalize_email :: proc(value: string) -> (string, bool) {
	return core.normalize_email(value, context.temp_allocator)
}

token_hash :: proc(token: string) -> string {
	return core.token_hash(token, context.temp_allocator)
}

code_challenge :: proc(verifier: string) -> string {
	return core.code_challenge(verifier, context.temp_allocator)
}

base64_url_decode :: proc(value: string) -> ([]byte, bool) {
	return core.base64_url_decode(value, context.temp_allocator)
}

hash_password :: proc(password: string) -> (string, bool) {
	return core.hash_password(password, context.temp_allocator)
}

check_password :: proc(password, encoded: string) -> bool {
	return core.check_password(password, encoded, context.temp_allocator)
}

PROVIDER_ENV :: [Provider]string {
	.Google  = "GOOGLE",
	.Apple   = "APPLE",
	.GitHub  = "GITHUB",
	.Twitter = "TWITTER",
}

load_config :: proc(development: bool, port := 8080) -> Config {
	config := Config {
		development = development,
		client      = https_exchange,
	}
	config.client_id = os.get_env("AUTH_CLIENT_ID", context.allocator)
	origin := strings.trim_right(os.get_env("AUTH_PUBLIC_ORIGIN", context.allocator), "/")
	if development && origin == "" {
		origin = fmt.aprintf("http://localhost:%d", port if port != 0 else 8080)
	}
	config.public_origin = origin

	rest := os.get_env("AUTH_REDIRECT_URIS", context.allocator)
	for part in strings.split_iterator(&rest, ",") {
		uri := strings.trim_space(part)
		if uri == "" do continue
		if config.redirect_count == len(config.redirect_uris) {
			config.invalid = true
			break
		}
		config.redirect_uris[config.redirect_count] = uri
		config.redirect_count += 1
	}

	for name, provider in PROVIDER_ENV {
		config.providers[provider] = {
			client_id     = os.get_env(fmt.tprintf("AUTH_%s_CLIENT_ID", name), context.allocator),
			client_secret = os.get_env(
				fmt.tprintf("AUTH_%s_CLIENT_SECRET", name),
				context.allocator,
			),
		}
	}
	if development {
		if config.client_id == "" do config.client_id = "web"
		if config.redirect_count == 0 {
			config.redirect_uris[0] = fmt.aprintf("%s/oauth/callback", origin)
			config.redirect_count = 1
		}
	}
	return config
}

// The application supplies delivery through Config.mailer. A nil mailer
// disables email requests without blocking other auth flows.
mail_ready :: proc(config: ^Config) -> bool {
	return config != nil && config.mailer != nil
}

send_account_link :: proc(config: ^Config, email, purpose, token: string) -> bool {
	for kind in core.Token_Purpose {
		if core.token_purpose_text(kind) != purpose do continue
		service := core.Service {
			config = config,
			mail = {data = config.mail_data, send = config.mailer},
		}
		return core.send_account_link(
			&service,
			legacy_call(context.temp_allocator),
			email,
			kind,
			token,
		)
	}
	return false
}

// Proves the presented session, and the password when reauthenticate is set.
// It needs only the connection's database and a fresh clock: no routing or
// provider configuration.
account_proof :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	password: string,
	reauthenticate: bool,
) -> (
	core.Account_Proof,
	server.Response,
	bool,
) {
	if conn == nil || conn.database == nil || request == nil {
		return {}, {status = .Internal_Server_Error}, false
	}
	service := core.Service {
		store = sqlite.store(conn.database),
		clock = {now_unix = legacy_clock},
	}
	mapped := mapping.Request {
		allocator = request.allocator,
		headers   = request.headers,
	}
	proof, failure := core.proof_for(
		&service,
		legacy_call(request.allocator),
		mapping.presented_token(&mapped),
		password,
		reauthenticate,
	)
	if failure.kind != .None {
		response := mapping.failure_response(&mapped, failure)
		return {},
			{status = response.status, headers = response.headers, body = response.body},
			false
	}
	return proof, {}, true
}
