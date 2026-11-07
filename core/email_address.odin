package auth_core

import "core:mem"
import "core:strings"

// Account identifiers use bare ASCII addresses without display names or quoted local parts.
valid_email :: proc(value: string) -> bool {
	if len(value) > 254 || strings.count(value, "@") != 1 do return false
	at := strings.index_byte(value, '@')
	if at < 1 || at > 64 || at == len(value) - 1 do return false
	local := value[:at]
	if local[0] == '.' || local[len(local) - 1] == '.' || strings.contains(local, "..") do return false
	for character in local {
		if (character >= 'a' && character <= 'z') ||
		   (character >= 'A' && character <= 'Z') ||
		   (character >= '0' && character <= '9') ||
		   strings.contains_rune(".!#$%&'*+-/=?^_`{|}~", character) {
			continue
		}
		return false
	}
	rest := value[at + 1:]
	for {
		label, more := strings.split_iterator(&rest, ".")
		if !more do break
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label) - 1] == '-' do return false
		for character in label {
			if (character >= 'a' && character <= 'z') ||
			   (character >= 'A' && character <= 'Z') ||
			   (character >= '0' && character <= '9') ||
			   character == '-' {
				continue
			}
			return false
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
