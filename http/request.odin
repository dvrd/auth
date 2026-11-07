package auth_http
import "core:mem"
import "core:strings"
Param :: struct {
	key, value: string,
}
form_content :: proc(request: ^Request) -> bool {
	return strings.equal_fold(media_type(request), "application/x-www-form-urlencoded")
}

media_type :: proc(request: ^Request) -> string {
	value := header_value(request, "Content-Type")
	if cut := strings.index_byte(value, ';'); cut >= 0 do value = value[:cut]
	return strings.trim_space(value)
}

presented_token :: proc(request: ^Request) -> string {
	authorization := header_value(request, "Authorization")
	if authorization != "" {
		if !strings.has_prefix(authorization, "Bearer ") do return ""
		return strings.trim_space(authorization[len("Bearer "):])
	}
	return cookie_value(header_value(request, "Cookie"), "session")
}

parse_params :: proc(
	text: string,
	allocator: mem.Allocator,
) -> (
	params: [16]Param,
	count: int,
	ok: bool,
) {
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
		key, key_ok := decode_component(key_text, allocator)
		value, value_ok := decode_component(value_text, allocator)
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

decode_component :: proc(value: string, allocator: mem.Allocator) -> (text: string, ok: bool) {
	buffer, err := make([]byte, len(value), allocator)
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
