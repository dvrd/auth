package auth

import db "shared:kakunou"

create_session :: proc(
	database: ^db.SQLite_DB,
	account_id, now: i64,
	password_snapshot := "",
) -> (
	session: Session_Record,
	token: string,
	outcome: Outcome,
) {
	outcome = begin(database)
	if outcome.kind != .Ok do return
	if password_snapshot != "" {
		account, found, read := find_account_by_id(database, account_id)
		if read.kind != .Ok || !found || !bytes_equal(account.password_hash, password_snapshot) {
			rollback(database)
			outcome = read
			if read.kind == .Ok do outcome = {
				kind = .Not_Found,
			}
			return
		}
	}
	session, token, outcome = insert_session(database, account_id, now)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	outcome = commit(database)
	return
}

find_session :: proc(
	database: ^db.SQLite_DB,
	token_hash: string,
	now: i64,
) -> (
	session: Session_Record,
	found: bool,
	outcome: Outcome,
) {
	outcome = begin(database)
	if outcome.kind != .Ok do return
	found, outcome = fetch_session(database, token_hash, &session)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if !found {
		outcome = commit(database)
		return
	}
	if session.expires_at <= now || session.last_seen_at + SESSION_IDLE_SECONDS <= now {
		outcome = write_row(database, "DELETE FROM sessions WHERE id = ?;", {session.id})
		found = false
		session = {}
		if outcome.kind != .Ok {
			rollback(database)
			return
		}
	}
	if found && now - session.last_seen_at >= 60 {
		outcome = write_row(
			database,
			"UPDATE sessions SET last_seen_at=? WHERE id=?;",
			{now, session.id},
		)
		if outcome.kind != .Ok {
			rollback(database)
			return
		}
		session.last_seen_at = now
	}
	outcome = commit(database)
	return
}

delete_session :: proc(database: ^db.SQLite_DB, id, now: i64, token_hash: string) -> Outcome {
	outcome := begin(database)
	if outcome.kind != .Ok do return outcome
	session: Session_Record
	found: bool
	found, outcome = fetch_session(database, token_hash, &session)
	if outcome.kind != .Ok {
		rollback(database)
		return outcome
	}
	if !found || session.id != id || session.expires_at <= now {
		rollback(database)
		return {kind = .Not_Found}
	}
	outcome = write_row(database, "DELETE FROM sessions WHERE id = ?;", {id})
	if outcome.kind != .Ok {
		rollback(database)
		return outcome
	}
	return commit(database)
}

insert_session :: proc(
	database: ^db.SQLite_DB,
	account_id, now: i64,
) -> (
	session: Session_Record,
	token: string,
	outcome: Outcome,
) {
	account: Account_Row
	found: bool
	found, outcome = fetch(
		database,
		"SELECT id, user_id, email, password_hash, COALESCE(email_verified_at,0) FROM accounts WHERE id = ?;",
		{account_id},
		&account,
		decode_account,
	)
	if outcome.kind != .Ok do return
	if !found {
		outcome = {
			kind = .Not_Found,
		}
		return
	}
	raw, generated := random_token()
	if !generated {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Could not generate a session"),
		}
		return
	}
	hashed := token_hash(raw)
	hash_value, bind := one_text(hashed)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	session = {
		account_id   = account.id,
		user_id      = account.user_id,
		email        = account.email,
		expires_at   = now + SESSION_SECONDS,
		created_at   = now,
		last_seen_at = now,
		verified     = account.verified_at > 0,
	}
	outcome = write_row(
		database,
		"INSERT INTO sessions (account_id, token_hash, expires_at, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?);",
		{account_id, hash_value, session.expires_at, now, now},
	)
	if outcome.kind != .Ok do return
	session.id = db.last_insert_rowid(database)
	if session.id == 0 {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Could not read the new session id"),
		}
		return
	}
	token = raw
	return
}

fetch_session :: proc(
	database: ^db.SQLite_DB,
	hashed: string,
	session: ^Session_Record,
) -> (
	found: bool,
	outcome: Outcome,
) {
	value, bind := one_text(hashed)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	return fetch(
		database,
		"SELECT sessions.id, sessions.account_id, sessions.expires_at, accounts.user_id, accounts.email, COALESCE(accounts.email_verified_at,0), sessions.created_at, sessions.last_seen_at FROM sessions JOIN accounts ON accounts.id = sessions.account_id WHERE sessions.token_hash = ?;",
		{value},
		session,
		decode_session,
	)
}

decode_session :: proc(
	statement: ^db.SQLite_Statement,
	row: ^Session_Record,
) -> db.Database_Error {
	id, err := db.column_int(statement, 0)
	if err.kind != .None do return err

	account_id, err2 := db.column_int(statement, 1)
	if err2.kind != .None do return err2

	expires_at, err3 := db.column_int(statement, 2)
	if err3.kind != .None do return err3

	user_id, err4 := db.column_int(statement, 3)
	if err4.kind != .None do return err4

	email, _, err5 := db.column_text_optional(statement, 4, context.temp_allocator)
	if err5.kind != .None do return err5

	verified, error := db.column_int(statement, 5)
	if error.kind != .None do return error
	created, error2 := db.column_int(statement, 6)
	if error2.kind != .None do return error2
	seen, error3 := db.column_int(statement, 7)
	if error3.kind != .None do return error3
	row^ = {
		verified     = verified > 0,
		created_at   = created,
		last_seen_at = seen,
		id           = id,
		account_id   = account_id,
		user_id      = user_id,
		email        = email,
		expires_at   = expires_at,
	}

	return {}
}
