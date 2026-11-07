package auth_core
Account_Proof :: struct {
	session_id, account_id:    i64,
	token_hash, password_hash: string,
	reauth_until:              i64,
}
