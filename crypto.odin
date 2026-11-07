package auth
import core "core"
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
