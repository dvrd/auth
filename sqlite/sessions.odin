package auth_sqlite

import core "../core"
import "core:fmt"
import db "shared:kakunou"

revoke_owned_session :: proc(
	database: ^db.SQLite_DB,
	proof: Account_Proof,
	id, now: i64,
) -> (
	outcome: Outcome,
) {return revoke_owned_session_with_clock(database, legacy_proof(proof), id, now, {})}

@(private)
revoke_owned_session_with_clock :: proc(
	database: ^db.SQLite_DB,
	proof: core.Account_Proof,
	id, initial_now: i64,
	clock: core.Clock,
) -> (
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
	committed := false
	defer if !committed do rollback(database)
	outcome = check_service_proof(database, proof, now)
	if outcome.kind != .Ok do return
	count: i64
	_, outcome = fetch(
		database,
		"SELECT COUNT(*) FROM sessions WHERE id=? AND account_id=?;",
		{id, proof.account_id},
		&count,
		decode_count,
	)
	if outcome.kind != .Ok do return
	if count == 0 {
		outcome = {
			kind = .Not_Found,
		}
		return
	}
	outcome = write_row(
		database,
		"DELETE FROM sessions WHERE id=? AND account_id=?;",
		{id, proof.account_id},
	)
	if outcome.kind != .Ok do return
	outcome = commit(database)
	committed = true // commit releases the transaction lock on both outcomes.
	return
}

decode_active_session :: proc(
	stmt: ^db.SQLite_Statement,
	output: ^Active_Session,
) -> db.Database_Error {
	values: [5]i64
	for &value, index in values {
		read, error := db.column_int(stmt, index)
		if error.kind != .None do return error
		value = read
	}
	output^ = {fmt.tprintf("%d", values[0]), values[1], values[2], values[3], values[4] != 0}
	return {}
}

create_session :: proc(
	database: ^db.SQLite_DB,
	account_id, now: i64,
	password_snapshot := "",
) -> (
	session: Session_Record,
	token: string,
	outcome: Outcome,
) {return create_session_with_clock(database, account_id, now, password_snapshot, {})}

@(private)
create_session_with_clock :: proc(
	database: ^db.SQLite_DB,
	account_id, initial_now: i64,
	password_snapshot := "",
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
) {return find_session_with_clock(database, token_hash, now, {})}

@(private)
find_session_with_clock :: proc(
	database: ^db.SQLite_DB,
	token_hash: string,
	initial_now: i64,
	clock: core.Clock,
) -> (
	session: Session_Record,
	found: bool,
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
	return delete_session_with_clock(database, id, now, token_hash, {})
}

@(private)
delete_session_with_clock :: proc(
	database: ^db.SQLite_DB,
	id, initial_now: i64,
	token_hash: string,
	clock: core.Clock,
) -> Outcome {
	outcome := begin(database)
	if outcome.kind != .Ok do return outcome

	now := initial_now
	if clock.now_unix != nil {
		now = clock.now_unix(clock.data); if now <= 0 {
			rollback(database); outcome = {
				kind = .Failed,
				err  = db.make_error(.Execution_Failed, "Invalid auth clock"),
			}; return outcome
		}
	}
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
