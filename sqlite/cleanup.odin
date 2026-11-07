package auth_sqlite
import core "../core"
import db "shared:kakunou"
cleanup_expired :: proc(database: ^db.SQLite_DB, now: i64) -> (outcome: Outcome) {
	return cleanup_expired_with_clock(database, now, {})
}

@(private)
cleanup_expired_with_clock :: proc(
	database: ^db.SQLite_DB,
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
	// Bounded batches keep cleanup from monopolizing the shared connection.
	for sql in ([]cstring {
			"DELETE FROM email_tokens WHERE id IN (SELECT id FROM email_tokens WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM oauth_transactions WHERE id IN (SELECT id FROM oauth_transactions WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM authorization_codes WHERE id IN (SELECT id FROM authorization_codes WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM pending_links WHERE id IN (SELECT id FROM pending_links WHERE expires_at<=? LIMIT 1000);",
			"DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE expires_at<=? LIMIT 1000);",
		}) {
		outcome = write_row(database, sql, {now})
		if outcome.kind != .Ok do return
	}
	outcome = write_row(
		database,
		"DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE last_seen_at<=? LIMIT 1000);",
		{now - SESSION_IDLE_SECONDS},
	)
	if outcome.kind != .Ok do return
	outcome = commit(database)
	committed = true
	return
}
