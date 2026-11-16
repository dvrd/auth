package auth_sqlite

import db "shared:kakunou"
import core "../core"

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

save_transaction :: proc(
	database: ^db.SQLite_DB,
	state_hash, client_state, redirect_uri, code_challenge, provider, verifier: string,
	expires_at: i64,
) -> Outcome {
	values, outcome := texts(
		state_hash,
		client_state,
		redirect_uri,
		code_challenge,
		provider,
		verifier,
	)
	if outcome.kind != .Ok do return outcome
	return write_row(
		database,
		"INSERT INTO oauth_transactions (state_hash, client_state, redirect_uri, code_challenge, provider, verifier, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?);",
		{values[0], values[1], values[2], values[3], values[4], values[5], expires_at},
	)
}

load_transaction :: proc(
	database: ^db.SQLite_DB,
	state_hash: string,
) -> (
	row: Transaction_Row,
	found: bool,
	outcome: Outcome,
) {

	hash, bind := one_text(state_hash)
	if bind.kind != .Ok {
		outcome = bind
		return
	}

	found, outcome = fetch(
		database,
		"SELECT id, client_state, redirect_uri, code_challenge, provider, verifier, expires_at FROM oauth_transactions WHERE state_hash = ?;",
		{hash},
		&row,
		decode_transaction,
	)

	return
}

delete_transaction :: proc(database: ^db.SQLite_DB, state_hash: string) -> Outcome {

	hash, outcome := one_text(state_hash)
	if outcome.kind != .Ok do return outcome

	return write_row(database, "DELETE FROM oauth_transactions WHERE state_hash = ?;", {hash})
}

complete_provider_login :: proc(
	database: ^db.SQLite_DB,
	state_hash, provider, subject, email: string,
	verified: bool,
	client_id: string,
	cookie_hash: string,
	now: i64,
) -> (
	result: Login_Result,
	outcome: Outcome,
) {
	return complete_provider_login_with_clock(
		database,
		state_hash,
		provider,
		subject,
		email,
		verified,
		client_id,
		cookie_hash,
		now,
		{},
	)
}

@(private)
complete_provider_login_with_clock :: proc(
	database: ^db.SQLite_DB,
	state_hash, provider, subject, email: string,
	verified: bool,
	client_id: string,
	cookie_hash: string,
	initial_now: i64,
	clock: core.Clock,
) -> (
	result: Login_Result,
	outcome: Outcome,
) {

	outcome = begin(database)
	if outcome.kind != .Ok do return

	now := initial_now
	if clock.now_unix != nil {
		now = clock.now_unix(clock.data); if now <= 0 {
			rollback(database); outcome = {
				kind = .Failed,
				err  = db.make_error(.Execution_Failed, "Invalid auth clock"),
			}; return
		}
	}

	hash, bind := one_text(state_hash)
	if bind.kind != .Ok {
		rollback(database)
		outcome = bind
		return
	}

	row: Transaction_Row
	found: bool
	found, outcome = fetch(
		database,
		"SELECT id, client_state, redirect_uri, code_challenge, provider, verifier, expires_at FROM oauth_transactions WHERE state_hash = ?;",
		{hash},
		&row,
		decode_transaction,
	)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if !found || row.expires_at <= now || row.provider != provider {
		rollback(database)
		result.kind = .Missing
		return
	}
	outcome = write_row(database, "DELETE FROM oauth_transactions WHERE id = ?;", {row.id})
	if outcome.kind != .Ok {
		rollback(database)
		return
	}

	result.redirect_uri = row.redirect_uri
	result.client_state = row.client_state

	identity_account, identity_user, identity_found, identity_outcome := find_identity(
		database,
		provider,
		subject,
	)
	if identity_outcome.kind != .Ok {
		rollback(database)
		outcome = identity_outcome
		return
	}
	if identity_found {
		if verified && email != "" {
			email_text, bind_error := one_text(email)
			if bind_error.kind != .Ok {
				rollback(database)
				outcome = bind_error
				return
			}
			outcome = write_row(
				database,
				"UPDATE accounts SET email_verified_at=? WHERE id=? AND email=?;",
				{now, identity_account, email_text},
			)
			if outcome.kind != .Ok {
				rollback(database)
				return
			}
		}
		result.code, outcome = insert_code(
			database,
			client_id,
			row.redirect_uri,
			row.code_challenge,
			identity_account,
			now,
		)
		if outcome.kind != .Ok {
			rollback(database)
			return
		}
		outcome = commit(database)
		result.kind = .Code
		result.account_id = identity_account
		result.user_id = identity_user
		return
	}

	stored_email := ""
	if verified do stored_email = email
	if stored_email != "" {
		existing: Account_Row
		email_found: bool
		email_found, outcome = fetch_account_email(database, stored_email, &existing)
		if outcome.kind != .Ok {
			rollback(database)
			return
		}
		if email_found {
			outcome = insert_pending(
				database,
				cookie_hash,
				existing.id,
				provider,
				subject,
				row.client_state,
				now,
			)
			if outcome.kind != .Ok {
				rollback(database)
				return
			}
			outcome = commit(database)
			result.kind = .Email_Exists
			result.account_id = existing.id
			result.user_id = existing.user_id
			return
		}
	}

	user_id: i64
	user_id, outcome = insert_user(database, now)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	account_id: i64
	account_id, outcome = insert_account(database, user_id, stored_email, "", now)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	outcome = insert_identity(database, account_id, provider, subject, stored_email)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if stored_email != "" {
		outcome = write_row(
			database,
			"UPDATE accounts SET email_verified_at=? WHERE id=?;",
			{now, account_id},
		)
		if outcome.kind != .Ok {
			rollback(database)
			return
		}
	}
	result.code, outcome = insert_code(
		database,
		client_id,
		row.redirect_uri,
		row.code_challenge,
		account_id,
		now,
	)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	outcome = commit(database)
	result.kind = .Code
	result.account_id = account_id
	result.user_id = user_id
	return
}

redeem_authorization :: proc(
	database: ^db.SQLite_DB,
	code_hash, client_id, redirect_uri, challenge: string,
	now: i64,
) -> (
	session: Session_Record,
	token: string,
	outcome: Outcome,
) {
	return redeem_authorization_with_clock(
		database,
		code_hash,
		client_id,
		redirect_uri,
		challenge,
		now,
		{},
	)
}

@(private)
redeem_authorization_with_clock :: proc(
	database: ^db.SQLite_DB,
	code_hash, client_id, redirect_uri, challenge: string,
	initial_now: i64,
	clock: core.Clock,
) -> (
	session: Session_Record,
	token: string,
	outcome: Outcome,
) {
	outcome = begin(database)
	if outcome.kind != .Ok do return

	now := initial_now
	if clock.now_unix != nil {
		now = clock.now_unix(clock.data); if now <= 0 {
			rollback(database); outcome = {
				kind = .Failed,
				err  = db.make_error(.Execution_Failed, "Invalid auth clock"),
			}; return
		}
	}

	hash, bind := one_text(code_hash)
	if bind.kind != .Ok {
		rollback(database)
		outcome = bind
		return
	}
	code: Code_Row
	found: bool
	found, outcome = fetch(
		database,
		"SELECT id, redirect_uri, code_challenge, account_id, expires_at, client_id FROM authorization_codes WHERE code_hash = ?;",
		{hash},
		&code,
		decode_code,
	)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if !found {
		rollback(database)
		outcome = {
			kind = .Not_Found,
		}
		return
	}

	matches :=
		code.expires_at > now &&
		code.client_id == client_id &&
		code.redirect_uri == redirect_uri &&
		bytes_equal(code.code_challenge, challenge)
	outcome = write_row(database, "DELETE FROM authorization_codes WHERE id = ?;", {code.id})
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if !matches {
		outcome = commit(database)
		if outcome.kind == .Ok do outcome = {
			kind = .Not_Found,
		}
		return
	}

	session, token, outcome = insert_session(database, code.account_id, now)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	outcome = commit(database)
	return
}

attach_identity :: proc(
	database: ^db.SQLite_DB,
	account_id: i64,
	provider, subject, state_hash, cookie_hash: string,
	now: i64,
	open_session: bool,
	proof: Account_Proof,
) -> (
	result: Attach_Result,
	outcome: Outcome,
) {
	return attach_identity_with_clock(
		database,
		account_id,
		provider,
		subject,
		state_hash,
		cookie_hash,
		now,
		open_session,
		legacy_proof(proof),
		{},
	)
}

@(private)
attach_identity_with_clock :: proc(
	database: ^db.SQLite_DB,
	account_id: i64,
	provider, subject, state_hash, cookie_hash: string,
	initial_now: i64,
	open_session: bool,
	proof: core.Account_Proof,
	clock: core.Clock,
) -> (
	result: Attach_Result,
	outcome: Outcome,
) {
	outcome = begin(database)
	if outcome.kind != .Ok do return

	now := initial_now
	if clock.now_unix != nil {
		now = clock.now_unix(clock.data); if now <= 0 {
			rollback(database); outcome = {
				kind = .Failed,
				err  = db.make_error(.Execution_Failed, "Invalid auth clock"),
			}; return
		}
	}

	state, cookie, bind := two_text(state_hash, cookie_hash)
	if bind.kind != .Ok {
		rollback(database)
		outcome = bind
		return
	}
	pending: Pending_Row
	found: bool
	found, outcome = fetch(
		database,
		"SELECT account_id, provider, subject, expires_at FROM pending_links WHERE state_hash = ? AND cookie_hash = ? AND account_id = ?;",
		{state, cookie, account_id},
		&pending,
		decode_pending,
	)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if !found || pending.expires_at <= now {
		rollback(database)
		outcome = {
			kind = .Not_Found,
		}
		return
	}

	account: Account_Row
	account_found: bool
	account_found, outcome = fetch(
		database,
		"SELECT id, user_id, email, password_hash, COALESCE(email_verified_at,0) FROM accounts WHERE id = ?;",
		{account_id},
		&account,
		decode_account,
	)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if !account_found {
		rollback(database)
		outcome = {
			kind = .Not_Found,
		}
		return
	}

	if open_session {
		if proof.account_id != account_id ||
		   proof.password_hash == "" ||
		   !bytes_equal(proof.password_hash, account.password_hash) {
			rollback(database)
			outcome = {
				kind = .Not_Found,
			}
			return
		}
	} else {
		outcome = check_service_proof(database, proof, now)
		if outcome.kind != .Ok || proof.account_id != account_id {
			rollback(database)
			if outcome.kind == .Ok do outcome = {
				kind = .Not_Found,
			}
			return
		}
	}

	// Empty provider or subject means "use the pending row". A non-empty value must match it.
	if (provider != "" && provider != pending.provider) ||
	   (subject != "" && subject != pending.subject) {
		rollback(database)
		outcome = {
			kind = .Not_Found,
		}
		return
	}
	stored_provider := pending.provider
	stored_subject := pending.subject

	existing_account, _, identity_found, identity_outcome := find_identity(
		database,
		stored_provider,
		stored_subject,
	)
	if identity_outcome.kind != .Ok {
		rollback(database)
		outcome = identity_outcome
		return
	}
	if identity_found && existing_account != account_id {
		rollback(database)
		outcome = {
			kind = .Conflict,
		}
		return
	}
	if !identity_found {
		outcome = insert_identity(database, account_id, stored_provider, stored_subject, "")
		if outcome.kind != .Ok {
			rollback(database)
			if constraint_text(outcome, "identities.provider") do outcome = {
				kind = .Conflict,
			}
			return
		}
	}
	outcome = write_row(
		database,
		"DELETE FROM pending_links WHERE state_hash = ? AND cookie_hash = ?;",
		{state, cookie},
	)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if open_session {
		result.session, result.token, outcome = insert_session(database, account_id, now)
		if outcome.kind != .Ok {
			rollback(database)
			return
		}
		result.created_session = true
	}
	result.provider = stored_provider
	result.user_id = account.user_id
	result.email = account.email
	outcome = commit(database)
	return
}
