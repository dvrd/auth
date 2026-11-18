package tests

import auth "shared:auth"
import sqlite "shared:auth/sqlite"
import "core:fmt"
import "core:testing"
import db "shared:kakunou"
import server "shared:saba"

@(test)
legacy_account_proof_needs_no_ambient_configuration :: proc(t: ^testing.T) {
	database, ready := open_auth(t)

	if !ready {
		return
	}

	defer db.close(database)
	id, _, created := sqlite.create_password_account(database, "proof@example.test", "fixture-hash", sqlite.unix_now())
	assert(created.kind == .Ok)
	_, token, issued := sqlite.create_session(database, id, sqlite.unix_now())
	assert(issued.kind == .Ok)
	conn := server.Connection {
		database = database,
	}

	request := server.Request {
		allocator = context.temp_allocator,
		headers   = []server.Header{{"Authorization", fmt.tprintf("Bearer %s", token)}},
	}

	previous := context.user_ptr
	context.user_ptr = nil
	defer {
		context.user_ptr = previous
	}

	proof, response, ok := auth.account_proof(&conn, &request, "", false)
	testing.expect(t, ok, "the legacy proof helper only needs its database and request")
	testing.expect_value(t, response.status, .None)
	testing.expect_value(t, proof.account_id, id)
}
