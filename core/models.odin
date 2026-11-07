package auth_core

Account_Row :: struct {
	id:            i64,
	user_id:       i64,
	email:         string,
	password_hash: string,
	verified_at:   i64,
}

Session_Record :: struct {
	id:           i64,
	account_id:   i64,
	user_id:      i64,
	email:        string,
	expires_at:   i64,
	created_at:   i64,
	last_seen_at: i64,
	verified:     bool,
}

Transaction_Row :: struct {
	id:             i64,
	client_state:   string,
	redirect_uri:   string,
	code_challenge: string,
	provider:       string,
	verifier:       string,
	expires_at:     i64,
}

Login_Kind :: enum {
	Missing,
	Code,
	Email_Exists,
}

Login_Result :: struct {
	kind:         Login_Kind,
	code:         string,
	account_id:   i64,
	user_id:      i64,
	redirect_uri: string,
	client_state: string,
}

Attach_Result :: struct {
	user_id:         i64,
	email:           string,
	session:         Session_Record,
	token:           string,
	created_session: bool,
	provider:        string,
}

Code_Row :: struct {
	client_id:      string,
	id:             i64,
	redirect_uri:   string,
	code_challenge: string,
	account_id:     i64,
	expires_at:     i64,
}

Pending_Row :: struct {
	account_id: i64,
	provider:   string,
	subject:    string,
	expires_at: i64,
}

Identity_Account :: struct {
	account_id: i64,
	user_id:    i64,
}
