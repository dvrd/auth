package auth_sqlite
import core "../core"
import "core:time"
Legacy_Account_Proof :: struct {
	session_id, account_id:    i64,
	token_hash, password_hash: string,
}
Account_Proof :: Legacy_Account_Proof
legacy_proof :: proc(p: Legacy_Account_Proof) -> core.Account_Proof {
	return {
		session_id = p.session_id,
		account_id = p.account_id,
		token_hash = p.token_hash,
		password_hash = p.password_hash,
	}
}
Provider :: core.Provider
Account_Row :: core.Account_Row
Session_Record :: core.Session_Record
Transaction_Row :: core.Transaction_Row
Login_Kind :: core.Login_Kind
Login_Result :: core.Login_Result
Attach_Result :: core.Attach_Result
Code_Row :: core.Code_Row
Pending_Row :: core.Pending_Row
Identity_Account :: core.Identity_Account
Active_Session :: core.Active_Session
Store_Kind :: core.Store_Kind
PASSWORD_ITERATIONS :: core.PASSWORD_ITERATIONS
PASSWORD_MIN :: core.PASSWORD_MIN
PASSWORD_MAX :: core.PASSWORD_MAX
OAUTH_SECONDS :: core.OAUTH_SECONDS
SESSION_SECONDS :: core.SESSION_SECONDS
SESSION_IDLE_SECONDS :: core.SESSION_IDLE_SECONDS
bytes_equal :: core.bytes_equal
parse_i64 :: core.parse_i64
valid_email :: core.valid_email
password_ok :: core.password_ok
provider_name :: core.provider_name
provider_from_name :: core.provider_from_name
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
normalize_email :: proc(value: string) -> (string, bool) {
	return core.normalize_email(value, context.temp_allocator)
}
unix_now :: proc() -> i64 {return time.to_unix_seconds(time.now())}
