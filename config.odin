package auth

import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import server "shared:saba"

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
		if !valid_email(fmt.tprintf("url@%s", host)) do return false
	}
	if port_text != "" {
		port, valid := strconv.parse_int(port_text)
		if !valid || port < 1 || port > 65535 do return false
	}
	return secure || host == "localhost" || host == "127.0.0.1" || host == "::1"
}

handle_public_config :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	providers: [4]string
	count := 0
	callback := fmt.tprintf("%s/oauth/callback", config.public_origin)
	if redirect_allowed(config, callback) {
		for provider in Provider {
			if config.providers[provider].client_id == "" do continue
			providers[count] = provider_name(provider)
			count += 1
		}
	}
	view := struct {
		client_id, redirect_uri: string,
		providers:               []string,
		email_enabled:           bool,
	}{config.client_id, callback, providers[:count], mail_ready(config)}
	return json_response(request, .OK, view)
}
