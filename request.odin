package auth

import server "shared:saba"
import strings "core:strings"
import time "core:time"

Param :: struct {
	key:   string,
	value: string,
}

authenticated_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
) -> (
	session: Session_Record,
	response: server.Response,
	ok: bool,
) {
	token := presented_token(request)
	if token == "" {
		response = api_error(request, .Not_Found, "not_found")
		return
	}
	found: bool
	outcome: Outcome
	session, found, outcome = find_session(conn.database, token_hash(token), unix_now())
	if outcome.kind != .Ok {
		response = failed_response(outcome, "Could not read the session")
		return
	}
	if !found {
		response = api_error(request, .Not_Found, "not_found")
		return
	}
	ok = true
	return
}

authorize_params_ok :: proc(config: ^Config, params: []Param) -> bool {
	client_id, client_ok := param(params, "client_id")
	redirect, redirect_ok := param(params, "redirect_uri")
	state, state_ok := param(params, "state")
	challenge, challenge_ok := param(params, "code_challenge")
	method, method_ok := param(params, "code_challenge_method")
	_, provider_ok := param(params, "provider")
	response_type, response_ok := param(params, "response_type")
	if !client_ok ||
	   !redirect_ok ||
	   !state_ok ||
	   !challenge_ok ||
	   !method_ok ||
	   !provider_ok ||
	   !response_ok {
		return false
	}
	if response_type != "code" || method != "S256" do return false
	if client_id != config.client_id do return false
	if !redirect_allowed(config, redirect) || !state_ok_value(state) || !challenge_ok_value(challenge) do return false
	for item in params {
		if !authorize_key(item.key) do return false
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
		character := value[index]
		valid :=
			(character >= 'A' && character <= 'Z') ||
			(character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '_'
		if !valid do return false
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

form_content :: proc(request: ^server.Request) -> bool {
	return strings.equal_fold(media_type(request), "application/x-www-form-urlencoded")
}

media_type :: proc(request: ^server.Request) -> string {
	value := server.header_value(request, "Content-Type")
	if cut := strings.index_byte(value, ';'); cut >= 0 do value = value[:cut]
	return strings.trim_space(value)
}

presented_token :: proc(request: ^server.Request) -> string {
	authorization := server.header_value(request, "Authorization")
	if authorization != "" {
		if !strings.has_prefix(authorization, "Bearer ") do return ""
		return strings.trim_space(authorization[len("Bearer "):])
	}
	return cookie_value(server.header_value(request, "Cookie"), "session")
}

parse_params :: proc(text: string) -> (params: [16]Param, count: int, ok: bool) {
	ok = true
	rest := text
	for {
		part, more := strings.split_iterator(&rest, "&")
		if !more do break
		if part == "" do continue
		if count == len(params) {
			ok = false
			return
		}
		key_text := part
		value_text := ""
		if cut := strings.index_byte(part, '='); cut >= 0 {
			key_text = part[:cut]
			value_text = part[cut + 1:]
		}
		key, key_ok := decode_component(key_text)
		value, value_ok := decode_component(value_text)
		if !key_ok ||
		   !value_ok ||
		   key == "" ||
		   strings.contains_rune(key, 0) ||
		   strings.contains_rune(value, 0) {
			ok = false
			return
		}
		for previous in params[:count] {
			if previous.key == key {
				ok = false
				return
			}
		}
		params[count] = {key, value}
		count += 1
	}
	return
}

param :: proc(params: []Param, key: string) -> (value: string, ok: bool) {
	for index := len(params) - 1; index >= 0; index -= 1 {
		if params[index].key == key do return params[index].value, true
	}
	return
}

decode_component :: proc(value: string) -> (text: string, ok: bool) {
	buffer, err := make([]byte, len(value), context.temp_allocator)
	if err != nil do return
	used := 0
	index := 0
	for index < len(value) {
		character := value[index]
		if character == '+' {
			buffer[used] = ' '
			used += 1
			index += 1
			continue
		}
		if character != '%' {
			buffer[used] = character
			used += 1
			index += 1
			continue
		}
		if index + 2 >= len(value) do return
		hi, hi_ok := hex_digit(value[index + 1])
		lo, lo_ok := hex_digit(value[index + 2])
		if !hi_ok || !lo_ok do return
		buffer[used] = byte((hi << 4) | lo)
		used += 1
		index += 3
	}
	return string(buffer[:used]), true
}

hex_digit :: proc(character: byte) -> (digit: int, ok: bool) {
	switch character {
	case '0' ..= '9':
		return int(character - '0'), true
	case 'a' ..= 'f':
		return int(character - 'a' + 10), true
	case 'A' ..= 'F':
		return int(character - 'A' + 10), true
	}
	return
}

cookie_value :: proc(header, name: string) -> string {
	found := ""
	rest := header
	for {
		part, more := strings.split_iterator(&rest, ";")
		if !more do break
		part = strings.trim_space(part)
		cut := strings.index_byte(part, '=')
		if cut <= 0 do continue
		if part[:cut] == name do found = strings.trim_space(part[cut + 1:])
	}
	return found
}

parse_id :: proc(value: string) -> (id: i64, ok: bool) {
	if value == "" do return
	for character in value {
		if character < '0' || character > '9' do return
		digit := i64(character - '0')
		if id > (max(i64) - digit) / 10 do return
		id = id * 10 + digit
	}
	ok = id > 0
	return
}

unix_now :: proc() -> i64 {
	return time.to_unix_seconds(time.now())
}

provider_env :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "GOOGLE"
	case .Apple:
		return "APPLE"
	case .GitHub:
		return "GITHUB"
	case .Twitter:
		return "TWITTER"
	}
	return ""
}
