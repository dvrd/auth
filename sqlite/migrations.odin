package auth_sqlite

import db "shared:kakunou"

// The initial schema predates version tracking. Rebuild its related tables once
// so both existing and new databases receive the same foreign keys and columns.
AUTH_MIGRATION_1 :: `
CREATE TABLE accounts_next (
 id INTEGER PRIMARY KEY,
 user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
 email TEXT UNIQUE,
 password_hash TEXT,
 created_at INTEGER NOT NULL,
 email_verified_at INTEGER
);
INSERT INTO accounts_next SELECT a.id, a.user_id, a.email, a.password_hash, a.created_at,
 CASE WHEN EXISTS (SELECT 1 FROM identities i WHERE i.account_id=a.id AND i.email=a.email)
 THEN a.created_at ELSE NULL END FROM accounts a;
CREATE TABLE identities_next (
 id INTEGER PRIMARY KEY,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 provider TEXT NOT NULL CHECK(provider IN ('google','apple','github','twitter')),
 subject TEXT NOT NULL,
 email TEXT,
 UNIQUE(provider, subject)
);
INSERT INTO identities_next SELECT id,account_id,provider,subject,email FROM identities;
CREATE TABLE sessions_next (
 id INTEGER PRIMARY KEY,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
 expires_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL,
 last_seen_at INTEGER NOT NULL
);
INSERT INTO sessions_next SELECT id,account_id,token_hash,expires_at,
 MAX(0,expires_at-2592000),MAX(0,expires_at-2592000) FROM sessions;
CREATE TABLE authorization_codes_next (
 id INTEGER PRIMARY KEY,
 code_hash TEXT NOT NULL UNIQUE,
 client_id TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 code_challenge TEXT NOT NULL,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
INSERT INTO authorization_codes_next SELECT * FROM authorization_codes;
CREATE TABLE pending_links_next (
 id INTEGER PRIMARY KEY,
 state_hash TEXT NOT NULL UNIQUE,
 cookie_hash TEXT NOT NULL,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 provider TEXT NOT NULL,
 subject TEXT NOT NULL,
 expires_at INTEGER NOT NULL
);
INSERT INTO pending_links_next SELECT * FROM pending_links;
DROP TABLE pending_links;
DROP TABLE authorization_codes;
DROP TABLE sessions;
DROP TABLE identities;
DROP TABLE accounts;
ALTER TABLE accounts_next RENAME TO accounts;
ALTER TABLE identities_next RENAME TO identities;
ALTER TABLE sessions_next RENAME TO sessions;
ALTER TABLE authorization_codes_next RENAME TO authorization_codes;
ALTER TABLE pending_links_next RENAME TO pending_links;
CREATE TABLE email_tokens (
 id INTEGER PRIMARY KEY,
 account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 email TEXT NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose IN ('verify','magic','reset','email_change')),
 token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
 expires_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL
);
CREATE INDEX sessions_account ON sessions(account_id);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE INDEX sessions_idle ON sessions(last_seen_at);
CREATE INDEX email_tokens_expiry ON email_tokens(expires_at);
CREATE INDEX oauth_transactions_expiry ON oauth_transactions(expires_at);
CREATE INDEX authorization_codes_expiry ON authorization_codes(expires_at);
CREATE INDEX pending_links_expiry ON pending_links(expires_at);
`

migrate :: proc(database: ^db.SQLite_DB) -> db.Database_Error {
	err := db.execute_sql(
		database,
		"CREATE TABLE IF NOT EXISTS auth_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
	)
	if err.kind != .None do return err
	// SQLite requires this outside the rebuild transaction. Re-enable on every exit.
	err = db.execute_sql(database, "PRAGMA foreign_keys=OFF;")
	if err.kind != .None do return err
	defer _ = db.execute_sql(database, "PRAGMA foreign_keys=ON;")
	err = db.begin_immediate(database)
	if err.kind != .None do return err
	committed := false
	defer if !committed do db.rollback_transaction(database)
	version: i64
	decode_version :: proc(stmt: ^db.SQLite_Statement, value: ^i64) -> db.Database_Error {
		n, error := db.column_int(stmt, 0)
		value^ = n
		return error
	}
	_, read := db.query_one(
		database,
		"SELECT COALESCE(MAX(version),0) FROM auth_migrations;",
		nil,
		&version,
		decode_version,
	)
	if read.kind != .None do return read
	if version > 1 do return db.make_error(.Execution_Failed, "Auth schema is newer than this application")
	if version == 0 {
		err = db.execute_sql(database, AUTH_MIGRATION_1)
		if err.kind != .None do return err
		err = db.insert(
			database,
			"INSERT INTO auth_migrations(version,applied_at) VALUES(1,?);",
			{unix_now()},
		)
		if err.kind != .None do return err
	}
	// Reject existing corruption without discarding accounts or orphaned rows.
	violations: i64
	_, checked := db.query_one(
		database,
		"SELECT COUNT(*) FROM pragma_foreign_key_check;",
		nil,
		&violations,
		decode_version,
	)
	if checked.kind != .None do return checked
	if violations != 0 do return db.make_error(.Execution_Failed, "Auth migration found orphaned records")
	err = db.commit_transaction(database)
	committed = true // commit_transaction releases its lock on success and failure.
	return err
}
