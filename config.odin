package auth
import core "core"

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


config_error :: core.config_error
public_url_ok :: core.public_url_ok
