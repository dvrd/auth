package auth_sqlite

import core "../core"
import db "shared:kakunou"

// A request that reauthenticated before a concurrent reset/revocation must not
// regain authority afterward. Re-check its session and password snapshot under
// the mutation transaction's database lock.
check_proof :: proc(database: ^db.SQLite_DB, proof: Account_Proof, now: i64) -> Outcome {
	return check_service_proof(database, legacy_proof(proof), now)
}

@(private)
check_service_proof :: proc(
	database: ^db.SQLite_DB,
	proof: core.Account_Proof,
	now: i64,
) -> Outcome {
	if proof.reauth_until < 0 || (proof.reauth_until > 0 && now > proof.reauth_until) {
		return {kind = .Not_Found}
	}
	session: Session_Record
	found, outcome := fetch_session(database, proof.token_hash, &session)
	if outcome.kind != .Ok do return outcome
	if !found ||
	   session.id != proof.session_id ||
	   session.account_id != proof.account_id ||
	   session.expires_at <= now ||
	   session.last_seen_at + SESSION_IDLE_SECONDS <= now {
		return {kind = .Not_Found}
	}
	account, exists, read := find_account_by_id(database, proof.account_id)
	if read.kind != .Ok do return read
	if !exists || !bytes_equal(account.password_hash, proof.password_hash) do return {kind = .Not_Found}
	return {}
}

mutate_account :: proc(
	database: ^db.SQLite_DB,
	proof: Account_Proof,
	action, value: string,
	now: i64,
) -> (
	outcome: Outcome,
) {return mutate_account_with_clock(database, legacy_proof(proof), action, value, now, {})}

@(private)
mutate_account_with_clock :: proc(
	database: ^db.SQLite_DB,
	proof: core.Account_Proof,
	action, value: string,
	initial_now: i64,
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
	switch action {
	case "password":
		hashed, bind := one_text(value)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		outcome = write_row(
			database,
			"UPDATE accounts SET password_hash=? WHERE id=?;",
			{hashed, proof.account_id},
		)
	case "delete":
		outcome = write_row(
			database,
			"DELETE FROM users WHERE id=(SELECT user_id FROM accounts WHERE id=?);",
			{proof.account_id},
		)
	case "logout_all":
	// The credential revocation below also invalidates outstanding login links.
	case "unlink":
		provider, bind := one_text(value)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		account, _, read := find_account_by_id(database, proof.account_id)
		if read.kind != .Ok {
			outcome = read
			return
		}
		remaining: i64
		_, outcome = fetch(
			database,
			"SELECT COUNT(*) FROM identities WHERE account_id=? AND provider<>?;",
			{proof.account_id, provider},
			&remaining,
			decode_count,
		)
		if outcome.kind != .Ok do return
		if account.password_hash == "" && remaining == 0 {
			outcome = {
				kind = .Conflict,
			}
			return
		}
		outcome = write_row(
			database,
			"DELETE FROM identities WHERE account_id=? AND provider=?;",
			{proof.account_id, provider},
		)
	case:
		outcome = {
			kind = .Not_Found,
		}
	}
	if outcome.kind != .Ok do return
	outcome = revoke_account_credentials(database, proof.account_id)
	if outcome.kind != .Ok do return
	outcome = commit(database)
	committed = true
	return
}

decode_count :: proc(stmt: ^db.SQLite_Statement, output: ^i64) -> db.Database_Error {
	value, err := db.column_int(stmt, 0)
	output^ = value
	return err
}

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

account_providers :: proc(
	database: ^db.SQLite_DB,
	id: i64,
) -> (
	result: [Provider]bool,
	outcome: Outcome,
) {
	for p in Provider {
		name, bind := one_text(provider_name(p)); if bind.kind != .Ok {
			return {}, bind
		}; count: i64
		_, read := fetch(
			database,
			"SELECT COUNT(*) FROM identities WHERE account_id=? AND provider=?;",
			{id, name},
			&count,
			decode_count,
		); if read.kind != .Ok {
			return {}, read
		}; result[p] = count > 0
	}; return result, {}
}
list_sessions :: proc(
	database: ^db.SQLite_DB,
	input: core.List_Sessions_Input,
) -> (
	[]Active_Session,
	Outcome,
) {
	rows, error := db.query_many(
		database,
		"SELECT id,created_at,last_seen_at,expires_at,id=? FROM sessions WHERE account_id=? AND expires_at>? AND last_seen_at>? ORDER BY last_seen_at DESC LIMIT 100;",
		{input.current_id, input.account_id, input.now, input.now - SESSION_IDLE_SECONDS},
		decode_active_session,
	); if error.kind != .None {
		return nil, {kind = .Failed, err = error}
	}; return rows, {}
}

Email_Token_Row :: struct {
	id, account_id, expires_at, created_at: i64,
	email:                                  string,
}

issue_email_token :: proc(
	database: ^db.SQLite_DB,
	account_id: i64,
	email, purpose: string,
	now: i64,
	proof := Account_Proof{},
) -> (
	token: string,
	outcome: Outcome,
) {
	return issue_email_token_with_clock(
		database,
		account_id,
		email,
		purpose,
		now,
		legacy_proof(proof),
		{},
	)
}

@(private)
issue_email_token_with_clock :: proc(
	database: ^db.SQLite_DB,
	account_id: i64,
	email, purpose: string,
	initial_now: i64,
	proof := core.Account_Proof{},
	clock: core.Clock,
) -> (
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
	committed := false
	defer if !committed do rollback(database)
	if purpose == "email_change" {
		if proof.account_id != account_id {
			outcome = {
				kind = .Not_Found,
			}
			return
		}
		outcome = check_service_proof(database, proof, now)
		if outcome.kind != .Ok do return
	}
	email_text, purpose_text, bind := two_text(email, purpose)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	existing: Email_Token_Row
	found: bool
	found, outcome = fetch(
		database,
		"SELECT id,account_id,email,expires_at,created_at FROM email_tokens WHERE account_id=? AND purpose=? AND created_at>? LIMIT 1;",
		{account_id, purpose_text, now - 60},
		&existing,
		decode_email_token,
	)
	if outcome.kind != .Ok do return
	if found && existing.email == email && existing.expires_at > now {
		outcome = commit(database)
		committed = true
		return // A one-minute resend cooldown prevents mailbox flooding.
	}
	raw, generated := random_token()
	if !generated {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Allocation_Failed, "Could not generate email token"),
		}
		return
	}
	hash, hashed := one_text(token_hash(raw))
	if hashed.kind != .Ok {
		outcome = hashed
		return
	}
	outcome = write_row(
		database,
		"DELETE FROM email_tokens WHERE account_id=? AND purpose=?;",
		{account_id, purpose_text},
	)
	if outcome.kind != .Ok do return
	lifetime: i64 = 900
	if purpose == "verify" do lifetime = 86400
	if purpose == "magic" do lifetime = 600
	outcome = write_row(
		database,
		"INSERT INTO email_tokens(account_id,email,purpose,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?);",
		{account_id, email_text, purpose_text, hash, now + lifetime, now},
	)
	if outcome.kind != .Ok do return
	outcome = commit(database)
	committed = true
	if outcome.kind == .Ok do token = raw
	return
}

revoke_account_credentials :: proc(database: ^db.SQLite_DB, account_id: i64) -> Outcome {
	// Call only inside the surrounding account mutation transaction.
	for sql in ([]cstring {
			"DELETE FROM sessions WHERE account_id=?;",
			"DELETE FROM authorization_codes WHERE account_id=?;",
			"DELETE FROM pending_links WHERE account_id=?;",
			"DELETE FROM email_tokens WHERE account_id=?;",
		}) {
		outcome := write_row(database, sql, {account_id})
		if outcome.kind != .Ok do return outcome
	}
	return {}
}

redeem_email_token :: proc(
	database: ^db.SQLite_DB,
	raw, purpose, password_hash: string,
	now: i64,
) -> (
	session: Session_Record,
	token: string,
	outcome: Outcome,
) {return redeem_email_token_with_clock(database, raw, purpose, password_hash, now, {})}

@(private)
redeem_email_token_with_clock :: proc(
	database: ^db.SQLite_DB,
	raw, purpose, password_hash: string,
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
	committed := false
	defer if !committed do rollback(database)
	hash, purpose_text, bind := two_text(token_hash(raw), purpose)
	if bind.kind != .Ok {
		outcome = bind
		return
	}
	row: Email_Token_Row
	found: bool
	found, outcome = fetch(
		database,
		"SELECT id,account_id,email,expires_at,created_at FROM email_tokens WHERE token_hash=? AND purpose=?;",
		{hash, purpose_text},
		&row,
		decode_email_token,
	)
	if outcome.kind != .Ok do return
	if !found || row.expires_at <= now {
		outcome = {
			kind = .Not_Found,
		}
		return
	}
	account, account_found, read := find_account_by_id(database, row.account_id)
	if read.kind != .Ok {
		outcome = read
		return
	}
	if !account_found || (purpose != "email_change" && account.email != row.email) {
		outcome = {
			kind = .Not_Found,
		}
		return
	}
	outcome = write_row(database, "DELETE FROM email_tokens WHERE id=?;", {row.id})
	if outcome.kind != .Ok do return
	if purpose == "email_change" {
		email, email_bind := one_text(row.email)
		if email_bind.kind != .Ok {
			outcome = email_bind
			return
		}
		outcome = write_row(
			database,
			"UPDATE accounts SET email=?,email_verified_at=? WHERE id=?;",
			{email, now, row.account_id},
		)
		if constraint_text(outcome, "accounts.email") do outcome = {
			kind = .Conflict,
		}
		if outcome.kind != .Ok do return
		outcome = revoke_account_credentials(database, row.account_id)
	} else {
		outcome = write_row(
			database,
			"UPDATE accounts SET email_verified_at=? WHERE id=?;",
			{now, row.account_id},
		)
		if outcome.kind != .Ok do return
		if purpose == "reset" {
			if password_hash == "" {
				outcome = {
					kind = .Not_Found,
				}
				return
			}
			hashed, hash_bind := one_text(password_hash)
			if hash_bind.kind != .Ok {
				outcome = hash_bind
				return
			}
			outcome = write_row(
				database,
				"UPDATE accounts SET password_hash=? WHERE id=?;",
				{hashed, row.account_id},
			)
			if outcome.kind != .Ok do return
			outcome = revoke_account_credentials(database, row.account_id)
		} else if purpose == "magic" {
			session, token, outcome = insert_session(database, row.account_id, now)
		}
	}
	if outcome.kind != .Ok do return
	outcome = commit(database)
	committed = true
	return
}

decode_email_token :: proc(
	stmt: ^db.SQLite_Statement,
	row: ^Email_Token_Row,
) -> db.Database_Error {
	id, e1 := db.column_int(stmt, 0)
	if e1.kind != .None do return e1
	account, e2 := db.column_int(stmt, 1)
	if e2.kind != .None do return e2
	email, e3 := db.column_text(stmt, 2, context.temp_allocator)
	if e3.kind != .None do return e3
	expires, e4 := db.column_int(stmt, 3)
	if e4.kind != .None do return e4
	created, e5 := db.column_int(stmt, 4)
	if e5.kind != .None do return e5
	row^ = {
		id         = id,
		account_id = account,
		email      = email,
		expires_at = expires,
		created_at = created,
	}
	return {}
}
