package tests

import auth ".."
import "core:strings"
import "core:testing"
import db "shared:kakunou"

open_auth :: proc(t: ^testing.T) -> (database: ^db.SQLite_DB, ok: bool) {
	if !testing.expect(t, db.open(&database, ":memory:").kind == .None, "open standalone database") do return
	ok = testing.expect(
		t,
		auth.init_schema(database).kind == .None,
		"initialize auth without application migrations",
	)
	if !ok {
		db.close(database); database = nil
	}
	return
}

count_rows :: proc(t: ^testing.T, database: ^db.SQLite_DB, sql: cstring, expected: i64) {
	value: i64
	found, err := db.query_one(database, sql, nil, &value, auth.decode_count)
	testing.expect(t, found && err.kind == .None && value == expected, "expected row count")
}

@(test)
standalone_schema_is_repeatable_and_owns_only_auth_tables :: proc(t: ^testing.T) {
	database, ready := open_auth(t); if !ready do return
	defer db.close(database)
	testing.expect(t, auth.init_schema(database).kind == .None, "repeat initialization")
	now := auth.unix_now()
	id, user, created := auth.create_password_account(
		database,
		"person@example.test",
		"fixture-hash",
		now,
	)
	if !testing.expect(t, created.kind == .Ok && id > 0 && user > 0, "create an independent account") do return
	_, _, logged := auth.create_session(database, id, now)
	if !testing.expect(t, logged.kind == .Ok, "create dependent session") do return
	count_rows(
		t,
		database,
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('events','groups','profile_pictures','app_migrations');",
		0,
	)
	testing.expect(
		t,
		db.insert(database, "DELETE FROM accounts WHERE id=?;", {id}).kind == .None,
		"delete account",
	)
	count_rows(t, database, "SELECT COUNT(*) FROM sessions;", 0)
}

@(test)
passwords_are_validated_hashed_and_checked :: proc(t: ^testing.T) {
	testing.expect(
		t,
		!auth.password_ok("short") && auth.password_ok("a sufficiently long password"),
		"password bounds",
	)
	hashed, ok := auth.hash_password("a sufficiently long password")
	if !testing.expect(t, ok && strings.has_prefix(hashed, "pbkdf2-sha256$"), "salted password encoding") do return
	testing.expect(
		t,
		auth.check_password("a sufficiently long password", hashed),
		"matching password",
	)
	testing.expect(
		t,
		!auth.check_password("a different long password", hashed),
		"reject mismatched password",
	)
	testing.expect(
		t,
		!auth.check_password("a sufficiently long password", "invalid"),
		"reject malformed hash",
	)
}

@(test)
email_validation_normalizes_without_a_mail_transport :: proc(t: ^testing.T) {
	value, ok := auth.normalize_email(" Person+tag@Example.test ")
	testing.expect(t, ok && value == "person+tag@example.test", "canonical email")
	for invalid in ([]string {
			"missing-at-sign",
			"person@example.test\r\nBcc: other@example.test",
			"a..b@example.test",
			"Name <a@example.test>",
		}) {
		_, valid := auth.normalize_email(invalid)
		testing.expect(t, !valid, "invalid address rejected")
	}
}

@(test)
pkce_matches_the_rfc7636_vector :: proc(t: ^testing.T) {
	testing.expect_value(
		t,
		auth.code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
	)
}

@(test)
external_delivery_adapter_receives_generic_account_links :: proc(t: ^testing.T) {
	Capture :: struct {
		recipient, subject, body: string,
	}
	capture: Capture
	config := auth.Config {
		public_origin = "https://example.test",
	}
	testing.expect(t, !auth.mail_ready(&config), "no implicit transport")
	testing.expect(
		t,
		!auth.send_account_link(&config, "person@example.test", "magic", "token"),
		"disabled delivery",
	)
	config.mail_data = &capture
	config.mailer = proc(data: rawptr, recipient, subject, body: string) -> bool {
		capture := cast(^Capture)data
		capture^ = {recipient, subject, body}
		return true
	}
	testing.expect(
		t,
		auth.send_account_link(&config, "person@example.test", "magic", "token"),
		"configured adapter accepts delivery",
	)
	testing.expect_value(t, capture.recipient, "person@example.test")
	testing.expect_value(t, capture.subject, "Log in")
	testing.expect(
		t,
		strings.contains(capture.body, "https://example.test/magicLink#token=token"),
		"application origin and fragment token",
	)
	testing.expect(
		t,
		!auth.send_account_link(&config, "person@example.test", "unknown", "token"),
		"unknown link purposes rejected",
	)
}

@(test)
email_tokens_enforce_purpose_expiry_and_single_use :: proc(t: ^testing.T) {
	database, ready := open_auth(t); if !ready do return
	defer db.close(database)
	now := auth.unix_now()
	id, _, created := auth.create_password_account(
		database,
		"person@example.test",
		"fixture-hash",
		now,
	)
	if !testing.expect(t, created.kind == .Ok, "create token owner") do return
	raw, issued := auth.issue_email_token(database, id, "person@example.test", "magic", now)
	if !testing.expect(t, issued.kind == .Ok && raw != "", "issue magic token") do return
	_, _, wrong := auth.redeem_email_token(database, raw, "verify", "", now)
	testing.expect_value(t, wrong.kind, auth.Store_Kind.Not_Found)
	session, bearer, redeemed := auth.redeem_email_token(database, raw, "magic", "", now)
	testing.expect(
		t,
		redeemed.kind == .Ok && session.account_id == id && bearer != "",
		"valid token creates session",
	)
	_, _, replay := auth.redeem_email_token(database, raw, "magic", "", now)
	testing.expect_value(t, replay.kind, auth.Store_Kind.Not_Found)
	expiring, another := auth.issue_email_token(database, id, "person@example.test", "magic", now)
	if !testing.expect(t, another.kind == .Ok && expiring != "", "issue another token") do return
	_, _, expired := auth.redeem_email_token(database, expiring, "magic", "", now + 601)
	testing.expect_value(t, expired.kind, auth.Store_Kind.Not_Found)
	count_rows(t, database, "SELECT COUNT(*) FROM sessions;", 1)
}

@(test)
sessions_reject_stale_password_proof_and_revoked_tokens :: proc(t: ^testing.T) {
	database, ready := open_auth(t); if !ready do return
	defer db.close(database)
	now := auth.unix_now()
	id, _, created := auth.create_password_account(
		database,
		"person@example.test",
		"fixture-hash",
		now,
	)
	if !testing.expect(t, created.kind == .Ok, "create session owner") do return
	_, _, stale := auth.create_session(database, id, now, "old-password-hash")
	testing.expect_value(t, stale.kind, auth.Store_Kind.Not_Found)
	session, bearer, created_session := auth.create_session(database, id, now, "fixture-hash")
	if !testing.expect(t, created_session.kind == .Ok, "fresh password snapshot") do return
	hash := auth.token_hash(bearer)
	_, found, read := auth.find_session(database, hash, now)
	testing.expect(t, read.kind == .Ok && found, "live session")
	testing.expect_value(
		t,
		auth.delete_session(database, session.id, now, hash).kind,
		auth.Store_Kind.Ok,
	)
	_, found, read = auth.find_session(database, hash, now)
	testing.expect(t, read.kind == .Ok && !found, "revoked token cannot restore session")
}

@(test)
production_configuration_requires_secure_origins_but_not_email :: proc(t: ^testing.T) {
	config := auth.Config {
		public_origin = "https://example.test",
	}
	testing.expect_value(t, auth.config_error(&config), "")
	testing.expect(t, !auth.mail_ready(&config), "production can operate without delivery")
	config.public_origin = "http://example.test"
	testing.expect(t, auth.config_error(&config) != "", "production rejects insecure origin")
	config.development = true
	config.public_origin = "http://localhost:8080"
	testing.expect_value(t, auth.config_error(&config), "")
}
