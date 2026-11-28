package main

import "core:encoding/json"
import "core:fmt"
import "core:time"

SABA_FIXTURE :: "tests/saba/testdata/server"
SABA_REPORT :: "build/reports/saba_wire.json"

WIRE_EMAIL :: "wire@example.test"
OLD_PASSWORD :: "a sufficiently long fixture password"
NEW_PASSWORD :: "a new sufficiently long fixture password"

// Drives the Saba adapter, auth and SQLite through one persistent socket: signup,
// login, session restore, password change and logout.
wire_saba_command :: proc(arguments: []string) -> int {
	report, parsed := report_option(arguments, "wire:saba")
	if !parsed {
		return 64
	}
	if report == "" {
		report = SABA_REPORT
	}
	fixture, built := fixture_build("saba", SABA_FIXTURE)
	if !built {
		return 1
	}
	defer fixture_destroy(&fixture)
	server, started := server_start(fixture)
	if !started {
		return 1
	}
	groups, ok := saba_groups(&server)
	if !ok {
		server_kill(&server)
		return 1
	}
	if !server_finish(&server, 10 * time.Second) {
		return 1
	}
	return wire_report(report, groups, fixture.sanitizer, "local wire groups")
}

saba_groups :: proc(server: ^Server) -> (groups: [dynamic]string, ok: bool) {
	connection := connect(server.port, 30 * time.Second) or_return
	defer disconnect(&connection)

	created := keep_alive(&connection, "POST", "/api/v1/accounts", credentials(WIRE_EMAIL, OLD_PASSWORD), chunked = true) or_return
	expect(created.status == 201, "signup answered %d: %s", created.status, created.body) or_return
	sent, has_sent := json_bool(created.body, "verification_sent")
	expect(has_sent && !sent, "signup sent a verification: %s", created.body) or_return
	append(&groups, "chunked JSON signup using explicit Service and nil mail")

	session := keep_alive(&connection, "POST", "/api/v1/sessions", credentials(WIRE_EMAIL, OLD_PASSWORD)) or_return
	expect(session.status == 201, "login answered %d: %s", session.status, session.body) or_return
	cookie := cookie_of(session)
	current := keep_alive(&connection, "GET", "/api/v1/session", cookie = cookie) or_return
	expect(current.status == 200, "session restore answered %d", current.status) or_return
	expect(json_text(current.body, "id") != "" && json_text(current.body, "id") == json_text(session.body, "id"), "the restored session is another one") or_return
	append(&groups, "login and restore on one persistent socket")

	for _ in 0 ..< 3 {
		account := keep_alive(&connection, "GET", "/api/v1/account", cookie = cookie) or_return
		expect(account.status == 200, "account answered %d", account.status) or_return
		expect(json_text(account.body, "email") == WIRE_EMAIL, "account is %s", account.body) or_return
	}
	append(&groups, "request arena reuse preserves no stale user/body/header state")

	cookie = password_change(&connection, cookie) or_return
	append(&groups, "password change revokes old sessions")
	logout(&connection, cookie) or_return
	append(&groups, "logout is idempotent")
	return groups, true
}

// The password change from OLD_PASSWORD to NEW_PASSWORD, which revokes the old
// session. Returns the cookie of a new login.
password_change :: proc(connection: ^Connection, cookie: string) -> (fresh: string, ok: bool) {
	body := fmt.aprintf(`{{"password":%q,"new_password":%q}}`, OLD_PASSWORD, NEW_PASSWORD)
	changed := keep_alive(connection, "PATCH", "/api/v1/account/password", body, cookie = cookie) or_return
	expect(changed.status == 204, "password change answered %d", changed.status) or_return
	revoked := keep_alive(connection, "GET", "/api/v1/session", cookie = cookie) or_return
	expect(revoked.status == 401, "the old session answered %d", revoked.status) or_return
	session := keep_alive(connection, "POST", "/api/v1/sessions", credentials(WIRE_EMAIL, NEW_PASSWORD)) or_return
	expect(session.status == 201, "login with the new password answered %d", session.status) or_return
	return cookie_of(session), true
}

logout :: proc(connection: ^Connection, cookie: string) -> bool {
	for _ in 0 ..< 2 {
		ended := keep_alive(connection, "DELETE", "/api/v1/session", cookie = cookie) or_return
		expect(ended.status == 204, "logout answered %d", ended.status) or_return
	}
	return true
}

// A request on the persistent connection, whose answer must keep it open.
keep_alive :: proc(connection: ^Connection, method, path: string, body := "", cookie := "", chunked := false) -> (response: Response, ok: bool) {
	headers := make([dynamic]Header)
	if body != "" {
		append(&headers, Header{"Content-Type", "application/json"})
	}
	if cookie != "" {
		append(&headers, Header{"Cookie", cookie})
	}
	response = request(connection, method, path, headers[:], body, chunked) or_return
	expect(header_get(response, "Connection") == "keep-alive", "%s %s did not keep the connection: %v", method, path, response.headers) or_return
	return response, true
}

credentials :: proc(email, password: string) -> string {
	return fmt.aprintf(`{{"email":%q,"password":%q}}`, email, password)
}

// A top-level string or number of a JSON object as text, or "".
json_text :: proc(body, name: string) -> string {
	#partial switch value in json_field(body, name) {
	case json.String:
		return string(value)
	case json.Integer:
		return fmt.aprintf("%d", value)
	case json.Float:
		return fmt.aprintf("%v", value)
	}
	return ""
}

// A top-level boolean of a JSON object; found is false when it is missing or
// not a boolean.
json_bool :: proc(body, name: string) -> (value, found: bool) {
	flag, is_bool := json_field(body, name).(json.Boolean)
	return bool(flag), is_bool
}

// A top-level field of a JSON object, or nil.
json_field :: proc(body, name: string) -> json.Value {
	value, error := json.parse_string(body)
	if error != nil {
		return nil
	}
	object, is_object := value.(json.Object)
	if !is_object {
		return nil
	}
	return object[name]
}

wire_report :: proc(path: string, groups: [dynamic]string, sanitizer, what: string) -> int {
	report := Wire_Report {
		passed    = true,
		groups    = groups[:],
		count     = len(groups),
		sanitizer = sanitizer,
	}
	data, error := json.marshal(report, {pretty = true, use_spaces = true, spaces = 2})
	if error != nil || !write_text(path, fmt.aprintf("%s\n", string(data))) {
		return fail("cannot write %s", path)
	}
	fmt.printf("%d %s passed\n", len(groups), what)
	return 0
}
