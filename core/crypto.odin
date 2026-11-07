package auth_core

import "core:crypto"
import "core:crypto/hash"
import "core:crypto/pbkdf2"
import "core:encoding/base64"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:unicode/utf8"

PASSWORD_ITERATIONS :: u32(600_000)
PASSWORD_MIN :: 12
PASSWORD_MAX :: 1024
OAUTH_SECONDS :: i64(600)
SESSION_SECONDS :: i64(30 * 24 * 60 * 60)
SESSION_IDLE_SECONDS :: i64(7 * 24 * 60 * 60)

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

random_token :: proc(allocator: mem.Allocator) -> (token: string, ok: bool) {
	raw: [32]byte
	crypto.rand_bytes(raw[:])
	token = base64_url(raw[:], allocator)
	ok = token != ""
	return
}

token_hash :: proc(token: string, allocator: mem.Allocator) -> string {
	digest: [32]byte
	hashed := hash.hash_string_to_buffer(.SHA256, token, digest[:])
	return hex_encode(hashed, allocator)
}

code_challenge :: proc(verifier: string, allocator: mem.Allocator) -> string {
	digest: [32]byte
	hashed := hash.hash_string_to_buffer(.SHA256, verifier, digest[:])
	return base64_url(hashed, allocator)
}

base64_url :: proc(data: []byte, allocator: mem.Allocator) -> string {
	encoded, err := base64.encode(data, base64.ENC_URL_TABLE, allocator)
	if err != nil do return ""
	for len(encoded) > 0 && encoded[len(encoded) - 1] == '=' {
		encoded = encoded[:len(encoded) - 1]
	}
	return encoded
}

base64_url_decode :: proc(value: string, allocator: mem.Allocator) -> (decoded: []byte, ok: bool) {
	if value == "" do return
	padded := value
	switch len(value) % 4 {
	case 1:
		return
	case 2:
		padded = fmt.aprintf("%s==", value, allocator = allocator)
	case 3:
		padded = fmt.aprintf("%s=", value, allocator = allocator)
	}
	bytes, err := base64.decode(padded, base64.DEC_URL_TABLE, nil, allocator)
	if err != nil do return
	return bytes, true
}

password_ok :: proc(password: string) -> bool {
	if strings.contains_rune(password, 0) do return false
	return(
		len(password) <= PASSWORD_MAX &&
		utf8.valid_string(password) &&
		utf8.rune_count(password) >= PASSWORD_MIN \
	)
}

hash_password :: proc(password: string, allocator: mem.Allocator) -> (encoded: string, ok: bool) {
	if !password_ok(password) do return
	salt: [16]byte
	crypto.rand_bytes(salt[:])
	digest: [32]byte
	pbkdf2.derive(.SHA256, transmute([]byte)password, salt[:], PASSWORD_ITERATIONS, digest[:])
	salt_text := base64_url(salt[:], allocator)
	hash_text := base64_url(digest[:], allocator)
	if salt_text == "" || hash_text == "" do return
	encoded = fmt.aprintf(
		"pbkdf2-sha256$%d$%s$%s",
		PASSWORD_ITERATIONS,
		salt_text,
		hash_text,
		allocator = allocator,
	)
	ok = true
	return
}

check_password :: proc(password, encoded: string, allocator: mem.Allocator) -> bool {
	if len(password) == 0 ||
	   len(password) > PASSWORD_MAX ||
	   !utf8.valid_string(password) ||
	   strings.contains_rune(password, 0) {
		derive_dummy("placeholder-ok")
		return false
	}
	salt, expected, parsed := parse_password_hash(encoded, allocator)
	if !parsed {
		derive_dummy(password)
		return false
	}
	digest: [32]byte
	pbkdf2.derive(.SHA256, transmute([]byte)password, salt, PASSWORD_ITERATIONS, digest[:])
	return crypto.compare_constant_time(digest[:], expected) == 1
}

derive_dummy :: proc(password: string) {
	digest: [32]byte
	pbkdf2.derive(
		.SHA256,
		transmute([]byte)password,
		DUMMY_SALT[:],
		PASSWORD_ITERATIONS,
		digest[:],
	)
	_ = crypto.compare_constant_time(digest[:], DUMMY_DIGEST[:])
}

parse_password_hash :: proc(
	encoded: string,
	allocator: mem.Allocator,
) -> (
	salt, digest: []byte,
	ok: bool,
) {
	parts: [4]string
	rest := encoded
	for index in 0 ..< 4 {
		if index == 3 {
			parts[index] = rest
			break
		}
		cut := strings.index_byte(rest, '$')
		if cut <= 0 do return
		parts[index] = rest[:cut]
		rest = rest[cut + 1:]
	}
	if parts[0] != "pbkdf2-sha256" || parts[3] == "" do return
	iterations, iterations_ok := parse_i64(parts[1])
	if !iterations_ok || iterations != i64(PASSWORD_ITERATIONS) do return
	salt_bytes, salt_ok := base64_url_decode(parts[2], allocator)
	digest_bytes, digest_ok := base64_url_decode(parts[3], allocator)
	if !salt_ok || !digest_ok || len(salt_bytes) != 16 || len(digest_bytes) != 32 do return
	salt = salt_bytes
	digest = digest_bytes
	ok = true
	return
}

parse_i64 :: proc(value: string) -> (parsed: i64, ok: bool) {
	if value == "" do return
	for character in value {
		if character < '0' || character > '9' do return
		digit := i64(character - '0')
		if parsed > (max(i64) - digit) / 10 do return
		parsed = parsed * 10 + digit
	}
	ok = true
	return
}

hex_encode :: proc(data: []byte, allocator: mem.Allocator) -> string {
	digits := "0123456789abcdef"
	out, err := make([]byte, len(data) * 2, allocator)
	if err != nil do return ""
	for byte, index in data {
		out[index * 2] = digits[byte >> 4]
		out[index * 2 + 1] = digits[byte & 0xf]
	}
	return string(out)
}

bytes_equal :: proc(left, right: string) -> bool {
	return crypto.compare_constant_time(transmute([]byte)left, transmute([]byte)right) == 1
}
