package auth_core

Account_Input :: struct {
	email:    string `json:"email"`,
	password: string `json:"password"`,
}

Session_Input :: struct {
	email:    string `json:"email"`,
	password: string `json:"password"`,
}

Link_Input :: struct {
	state:    string `json:"state"`,
	password: string `json:"password"`,
}

Account_View :: struct {
	id:                i64 `json:"id"`,
	user_id:           i64 `json:"user_id"`,
	email:             string `json:"email"`,
	verification_sent: bool `json:"verification_sent"`,
}

Session_View :: struct {
	id:             i64 `json:"id"`,
	user_id:        i64 `json:"user_id"`,
	account_id:     i64 `json:"account_id"`,
	email:          string `json:"email"`,
	expires_at:     i64 `json:"expires_at"`,
	email_verified: bool `json:"email_verified"`,
}

Token_View :: struct {
	access_token: string `json:"access_token"`,
	token_type:   string `json:"token_type"`,
	expires_in:   i64 `json:"expires_in"`,
	account_id:   i64 `json:"account_id"`,
	user_id:      i64 `json:"user_id"`,
	session_id:   i64 `json:"session_id"`,
}

Link_View :: struct {
	provider:   string `json:"provider"`,
	account_id: i64 `json:"account_id"`,
	user_id:    i64 `json:"user_id"`,
}

Link_Session_View :: struct {
	provider:   string `json:"provider"`,
	account_id: i64 `json:"account_id"`,
	user_id:    i64 `json:"user_id"`,
	session:    Session_View `json:"session"`,
}

API_Error :: struct {
	error: string `json:"error"`,
}

OAuth_Error :: struct {
	error:             string `json:"error"`,
	error_description: string `json:"error_description,omitempty"`,
}
