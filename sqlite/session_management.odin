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
