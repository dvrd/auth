package auth_sqlite
import core "../core"
import db "shared:kakunou"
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
