package auth_sqlite
import core "../core"

import db "shared:kakunou"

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
