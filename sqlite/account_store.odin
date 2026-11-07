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
