package auth_sqlite

import db "shared:kakunou"

insert_identity :: proc(
	database: ^db.SQLite_DB,
	account_id: i64,
	provider, subject, email: string,
) -> Outcome {
	provider_value, subject_value, bind := two_text_values(provider, subject)
	if bind.kind != .Ok do return bind
	email_value: db.SQLite_Value = cstring(nil)
	if email != "" {
		pointer, text_outcome := one_text(email)
		if text_outcome.kind != .Ok do return text_outcome
		email_value = pointer
	}
	return write_row(
		database,
		"INSERT INTO identities (account_id, provider, subject, email) VALUES (?, ?, ?, ?);",
		{account_id, provider_value, subject_value, email_value},
	)
}

insert_code :: proc(
	database: ^db.SQLite_DB,
	client_id, redirect_uri, challenge: string,
	account_id, now: i64,
) -> (
	code: string,
	outcome: Outcome,
) {
	raw, generated := random_token()
	if !generated {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Could not generate an authorization code"),
		}
		return
	}
	hashed := token_hash(raw)
	values, bind := texts(hashed, client_id, redirect_uri, challenge)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	outcome = write_row(
		database,
		"INSERT INTO authorization_codes (code_hash, client_id, redirect_uri, code_challenge, account_id, expires_at) VALUES (?, ?, ?, ?, ?, ?);",
		{values[0], values[1], values[2], values[3], account_id, now + OAUTH_SECONDS},
	)
	if outcome.kind != .Ok do return
	code = raw
	return
}

insert_pending :: proc(
	database: ^db.SQLite_DB,
	cookie_hash: string,
	account_id: i64,
	provider, subject, client_state: string,
	now: i64,
) -> Outcome {
	state_hash := token_hash(client_state)
	if state_hash == "" || cookie_hash == "" {
		return {
			kind = .Failed,
			err = db.make_error(.Execution_Failed, "Could not store the pending link"),
		}
	}
	values, outcome := texts(state_hash, cookie_hash, provider, subject)
	if outcome.kind != .Ok do return outcome
	outcome = write_row(database, "DELETE FROM pending_links WHERE state_hash = ?;", {values[0]})
	if outcome.kind != .Ok do return outcome
	return write_row(
		database,
		"INSERT INTO pending_links (state_hash, cookie_hash, account_id, provider, subject, expires_at) VALUES (?, ?, ?, ?, ?, ?);",
		{values[0], values[1], account_id, values[2], values[3], now + OAUTH_SECONDS},
	)
}

find_identity :: proc(
	database: ^db.SQLite_DB,
	provider, subject: string,
) -> (
	account_id, user_id: i64,
	found: bool,
	outcome: Outcome,
) {
	provider_value, subject_value, bind := two_text_values(provider, subject)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	row: Identity_Account
	found, outcome = fetch(
		database,
		"SELECT accounts.id, accounts.user_id FROM identities JOIN accounts ON accounts.id = identities.account_id WHERE identities.provider = ? AND identities.subject = ?;",
		{provider_value, subject_value},
		&row,
		decode_identity_account,
	)
	account_id = row.account_id
	user_id = row.user_id
	return
}

decode_transaction :: proc(
	statement: ^db.SQLite_Statement,
	row: ^Transaction_Row,
) -> db.Database_Error {
	id, err := db.column_int(statement, 0)
	if err.kind != .None do return err

	client_state, err2 := db.column_text(statement, 1, context.temp_allocator)
	if err2.kind != .None do return err2

	redirect_uri, err3 := db.column_text(statement, 2, context.temp_allocator)
	if err3.kind != .None do return err3

	code_challenge, err4 := db.column_text(statement, 3, context.temp_allocator)
	if err4.kind != .None do return err4

	provider, err5 := db.column_text(statement, 4, context.temp_allocator)
	if err5.kind != .None do return err5

	verifier, err6 := db.column_text(statement, 5, context.temp_allocator)
	if err6.kind != .None do return err6

	expires_at, err7 := db.column_int(statement, 6)
	if err7.kind != .None do return err7

	row^ = {
		id             = id,
		client_state   = client_state,
		redirect_uri   = redirect_uri,
		code_challenge = code_challenge,
		provider       = provider,
		verifier       = verifier,
		expires_at     = expires_at,
	}
	return {}
}

decode_code :: proc(statement: ^db.SQLite_Statement, row: ^Code_Row) -> db.Database_Error {
	id, err := db.column_int(statement, 0)
	if err.kind != .None do return err

	redirect_uri, err2 := db.column_text(statement, 1, context.temp_allocator)
	if err2.kind != .None do return err2

	challenge, err3 := db.column_text(statement, 2, context.temp_allocator)
	if err3.kind != .None do return err3

	account_id, err4 := db.column_int(statement, 3)
	if err4.kind != .None do return err4

	expires_at, err5 := db.column_int(statement, 4)
	if err5.kind != .None do return err5

	client, client_err := db.column_text(statement, 5, context.temp_allocator)
	if client_err.kind != .None do return client_err
	row^ = {
		client_id      = client,
		id             = id,
		redirect_uri   = redirect_uri,
		code_challenge = challenge,
		account_id     = account_id,
		expires_at     = expires_at,
	}
	return {}
}

decode_pending :: proc(statement: ^db.SQLite_Statement, row: ^Pending_Row) -> db.Database_Error {
	account_id, err := db.column_int(statement, 0)
	if err.kind != .None do return err

	provider, err2 := db.column_text(statement, 1, context.temp_allocator)
	if err2.kind != .None do return err2

	subject, err3 := db.column_text(statement, 2, context.temp_allocator)
	if err3.kind != .None do return err3

	expires_at, err4 := db.column_int(statement, 3)
	if err4.kind != .None do return err4

	row^ = {
		account_id = account_id,
		provider   = provider,
		subject    = subject,
		expires_at = expires_at,
	}
	return {}
}

decode_identity_account :: proc(
	statement: ^db.SQLite_Statement,
	row: ^Identity_Account,
) -> db.Database_Error {
	account_id, err := db.column_int(statement, 0)
	if err.kind != .None do return err

	user_id, err2 := db.column_int(statement, 1)
	if err2.kind != .None do return err2

	row^ = {
		account_id = account_id,
		user_id    = user_id,
	}
	return {}
}
