package auth

import db "shared:kakunou"
import server "shared:saba"
import "core:fmt"

Active_Session :: struct {
	id:                                   string,
	created_at, last_seen_at, expires_at: i64,
	current:                              bool,
}

handle_list_sessions :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	session, failure, ok := require_session(conn, request)
	if !ok do return failure
	now := unix_now()
	rows, error := db.query_many(
		conn.database,
		"SELECT id,created_at,last_seen_at,expires_at,id=? FROM sessions WHERE account_id=? AND expires_at>? AND last_seen_at>? ORDER BY last_seen_at DESC LIMIT 100;",
		{session.id, session.account_id, now, now - SESSION_IDLE_SECONDS},
		decode_active_session,
	)
	if error.kind != .None do return failed_response({kind = .Failed, err = error}, "Could not list sessions")
	return json_response(request, .OK, rows)
}

handle_revoke_session :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	id, valid := parse_id(server.path_value(request, "id"))
	if !valid do return api_error(request, .Not_Found, "not_found")
	proof, failure, ok := account_proof(conn, request, "", false)
	if !ok do return failure
	outcome := revoke_owned_session(conn.database, proof, id, unix_now())
	if outcome.kind == .Not_Found do return api_error(request, .Not_Found, "not_found")
	if outcome.kind != .Ok do return failed_response(outcome, "Could not revoke session")
	if proof.session_id == id do return respond(request, .No_Content, "", "", "", []string{session_cookie(request, config, "", true)})
	return respond(request, .No_Content, "", "", "", nil)
}

revoke_owned_session :: proc(
	database: ^db.SQLite_DB,
	proof: Account_Proof,
	id, now: i64,
) -> (
	outcome: Outcome,
) {
	outcome = begin(database)
	if outcome.kind != .Ok do return
	committed := false
	defer if !committed do rollback(database)
	outcome = check_proof(database, proof, now)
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
	if count == 0 {outcome = {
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
