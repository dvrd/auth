package auth_sqlite
import core "../core"

import db "shared:kakunou"

create_password_account :: proc(
	database: ^db.SQLite_DB,
	email, password_hash: string,
	now: i64,
) -> (
	account_id, user_id: i64,
	outcome: Outcome,
) {return create_password_account_with_clock(database, email, password_hash, now, {})}

@(private)
create_password_account_with_clock :: proc(
	database: ^db.SQLite_DB,
	email, password_hash: string,
	initial_now: i64,
	clock: core.Clock,
) -> (
	account_id, user_id: i64,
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

	existing: Account_Row
	found: bool
	found, outcome = fetch_account_email(database, email, &existing)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	if found {
		rollback(database)
		outcome = {
			kind = .Conflict,
		}
		return
	}

	user_id, outcome = insert_user(database, now)
	if outcome.kind != .Ok {
		rollback(database)
		return
	}
	account_id, outcome = insert_account(database, user_id, email, password_hash, now)
	if outcome.kind != .Ok {
		rollback(database)
		if constraint_text(outcome, "accounts.email") ||
		   constraint_text(outcome, "accounts.user_id") {
			outcome = {
				kind = .Conflict,
			}
		}
		return
	}
	outcome = commit(database)
	return
}

find_account_by_email :: proc(
	database: ^db.SQLite_DB,
	email: string,
) -> (
	account: Account_Row,
	found: bool,
	outcome: Outcome,
) {
	found, outcome = fetch_account_email(database, email, &account)
	return
}

find_account_by_id :: proc(
	database: ^db.SQLite_DB,
	id: i64,
) -> (
	account: Account_Row,
	found: bool,
	outcome: Outcome,
) {
	found, outcome = fetch(
		database,
		"SELECT id, user_id, email, password_hash, COALESCE(email_verified_at,0) FROM accounts WHERE id = ?;",
		{id},
		&account,
		decode_account,
	)
	return
}

insert_user :: proc(database: ^db.SQLite_DB, now: i64) -> (id: i64, outcome: Outcome) {
	outcome = write_row(database, "INSERT INTO users (created_at) VALUES (?);", {now})
	if outcome.kind != .Ok do return
	id = db.last_insert_rowid(database)
	if id == 0 {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Could not read the new user id"),
		}
	}
	return
}

insert_account :: proc(
	database: ^db.SQLite_DB,
	user_id: i64,
	email, password_hash: string,
	now: i64,
) -> (
	id: i64,
	outcome: Outcome,
) {
	email_value, hash_value, bind := optional_texts(email, password_hash)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	outcome = write_row(
		database,
		"INSERT INTO accounts (user_id, email, password_hash, created_at) VALUES (?, ?, ?, ?);",
		{user_id, email_value, hash_value, now},
	)
	if outcome.kind != .Ok do return
	id = db.last_insert_rowid(database)
	if id == 0 {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Could not read the new account id"),
		}
	}
	return
}

fetch_account_email :: proc(
	database: ^db.SQLite_DB,
	email: string,
	account: ^Account_Row,
) -> (
	found: bool,
	outcome: Outcome,
) {
	value, bind := one_text(email)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	return fetch(
		database,
		"SELECT id, user_id, email, password_hash, COALESCE(email_verified_at,0) FROM accounts WHERE email = ?;",
		{value},
		account,
		decode_account,
	)
}

decode_account :: proc(statement: ^db.SQLite_Statement, row: ^Account_Row) -> db.Database_Error {
	id, err := db.column_int(statement, 0)
	if err.kind != .None do return err

	user_id: i64
	user_id, err = db.column_int(statement, 1)
	if err.kind != .None do return err

	email, _, email_err := db.column_text_optional(statement, 2, context.temp_allocator)
	if email_err.kind != .None do return email_err

	password_hash, _, hash_err := db.column_text_optional(statement, 3, context.temp_allocator)
	if hash_err.kind != .None do return hash_err

	verified_at, verified_err := db.column_int(statement, 4)
	if verified_err.kind != .None do return verified_err
	row^ = {
		id            = id,
		verified_at   = verified_at,
		user_id       = user_id,
		email         = email,
		password_hash = password_hash,
	}

	return {}
}
