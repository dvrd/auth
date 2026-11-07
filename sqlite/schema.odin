package auth_sqlite

import db "shared:kakunou"

// users is the person. accounts is that person's single login (user_id is unique).
// Email and the password live on the account. Identities and sessions point at the account.
init_schema :: proc(database: ^db.SQLite_DB) -> (err: db.Database_Error) {
	err = db.execute_sql(database, "PRAGMA busy_timeout = 5000;")
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "users",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "created_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "accounts",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "user_id", data_type = .Integer, not_null = true, unique = true},
				{name = "email", data_type = .Text, unique = true},
				{name = "password_hash", data_type = .Text},
				{name = "created_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "identities",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "provider", data_type = .Text, not_null = true},
				{name = "subject", data_type = .Text, not_null = true},
				{name = "email", data_type = .Text},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "sessions",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "token_hash", data_type = .Text, not_null = true, unique = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "oauth_transactions",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "state_hash", data_type = .Text, not_null = true, unique = true},
				{name = "client_state", data_type = .Text, not_null = true},
				{name = "redirect_uri", data_type = .Text, not_null = true},
				{name = "code_challenge", data_type = .Text, not_null = true},
				{name = "provider", data_type = .Text, not_null = true},
				{name = "verifier", data_type = .Text, not_null = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "authorization_codes",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "code_hash", data_type = .Text, not_null = true, unique = true},
				{name = "client_id", data_type = .Text, not_null = true},
				{name = "redirect_uri", data_type = .Text, not_null = true},
				{name = "code_challenge", data_type = .Text, not_null = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = db.create_table(
		database,
		{
			name = "pending_links",
			columns = {
				{name = "id", data_type = .Integer, primary_key = true},
				{name = "state_hash", data_type = .Text, not_null = true, unique = true},
				{name = "cookie_hash", data_type = .Text, not_null = true},
				{name = "account_id", data_type = .Integer, not_null = true},
				{name = "provider", data_type = .Text, not_null = true},
				{name = "subject", data_type = .Text, not_null = true},
				{name = "expires_at", data_type = .Integer, not_null = true},
			},
		},
	)
	if err.kind != .None do return

	err = migrate(database)
	return
}
