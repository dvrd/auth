package main

import "core:crypto/pbkdf2"
import "core:encoding/base64"
import "core:encoding/json"
import "core:fmt"
import "core:strings"
import "core:time"

OFFLOAD_FIXTURE :: "tests/offload/testdata/server"
OFFLOAD_REPORT :: "build/reports/offload_wire.json"
LATE_EMAIL :: "late@example.test"
// A released job still finishes its full-strength password hash, which takes
// several seconds on a loaded machine.
LATE_TIMEOUT :: 30 * time.Second
STATS_TIMEOUT :: 3 * time.Second
PROBE_TIMEOUT :: 5 * time.Second

// Drives the offload adapter's password, database and provider lanes through the
// Saba server fixture: saturation and overload, routes that keep progressing
// while a lane is full, and auth jobs that outlive their connection and the
// server runtime.
wire_offload_command :: proc(arguments: []string) -> int {
	report, parsed := report_option(arguments, "wire:offload")
	if !parsed {
		return 64
	}
	if report == "" {
		report = OFFLOAD_REPORT
	}
	fixture, built := fixture_build("offload", OFFLOAD_FIXTURE)
	if !built {
		return 1
	}
	defer fixture_destroy(&fixture)
	server, started := server_start(fixture)
	if !started {
		return 1
	}
	groups, admission, ok := offload_groups(&server)
	if !ok {
		server_kill(&server)
		return 1
	}
	if !offload_stored_hash(server.lines[:]) {
		return 1
	}
	append(&groups, "stored hash is PBKDF2-SHA256 of the new password at 600000 iterations")

	Report :: struct {
		passed:             bool,
		groups:             []string,
		count:              int,
		sanitizer:          string,
		password_admission: Admission,
	}
	data, error := json.marshal(
		Report {
			passed = true,
			groups = groups[:],
			count = len(groups),
			sanitizer = fixture.sanitizer,
			password_admission = admission,
		},
		{pretty = true, use_spaces = true, spaces = 2},
	)
	if error != nil || !write_text(report, fmt.aprintf("%s\n", string(data))) {
		return fail("cannot write %s", report)
	}
	fmt.printf("%d offload wire groups passed\n", len(groups))
	return 0
}

offload_groups :: proc(server: ^Server) -> (groups: [dynamic]string, admission: Admission, ok: bool) {
	port := server.port
	connection := connect(port, 30 * time.Second) or_return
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
	expect(current.status == 200 && json_text(current.body, "id") == json_text(session.body, "id"), "session restore answered %d", current.status) or_return
	append(&groups, "login and restore on one persistent socket")

	admission = password_saturation(port, cookie) or_return
	append(&groups, "four full-strength password jobs saturate two workers/four slots; overload and cheap/DB routes progress")
	provider_saturation(port, cookie) or_return
	append(&groups, "bounded provider callbacks use real OAuth/SQLite semantics; cheap/DB routes progress and consumed-state replay makes no HTTP call")
	mail_saturation(&connection, port, cookie) or_return
	append(&groups, "blocked mail callbacks occupy the provider lane while database session lookup progresses")
	late_retirement(&connection, port) or_return
	append(&groups, "real auth snapshots survive peer-close and deadline arena retirement while a SQLite-port call remains blocked")

	for _ in 0 ..< 3 {
		account := keep_alive(&connection, "GET", "/api/v1/account", cookie = cookie) or_return
		expect(account.status == 200 && json_text(account.body, "email") == WIRE_EMAIL, "account answered %d: %s", account.status, account.body) or_return
	}
	append(&groups, "request arena reuse preserves no stale user/body/header state")
	cookie = password_change(&connection, cookie) or_return
	append(&groups, "password change revokes old sessions")
	logout(&connection, cookie) or_return
	append(&groups, "logout is idempotent")
	disconnect(&connection)

	late_after_stop(server) or_return
	append(&groups, "actual auth job resumes after its connection and server runtime have been freed")
	return groups, admission, true
}

json_headers :: proc() -> []Header {
	headers := make([]Header, 1)
	headers[0] = {"Content-Type", "application/json"}
	return headers
}

cookie_header :: proc(cookie: string) -> []Header {
	headers := make([]Header, 1)
	headers[0] = {"Cookie", cookie}
	return headers
}

// Four wrong-password logins fill the password lane: two run, two wait. A fifth
// is refused 503 while cheap and database routes still answer promptly.
password_saturation :: proc(port: int, cookie: string) -> (admission: Admission, ok: bool) {
	payload := credentials(WIRE_EMAIL, "an incorrect long fixture password")
	clients: [4]Connection
	defer for &client in clients {
		disconnect(&client)
	}
	for &client in clients {
		client = connect(port, 30 * time.Second) or_return
		send(&client, "POST", "/api/v1/sessions", json_headers(), payload) or_return
	}
	probe := connect(port, PROBE_TIMEOUT) or_return
	defer disconnect(&probe)
	observe :: proc(data: rawptr, remaining: time.Duration) -> (state: [3]int, ok: bool) {
		probe := cast(^Connection)data
		connection_timeout(probe, remaining) or_return
		stats := request(probe, "GET", "/stats") or_return
		expect(stats.status == 200, "/stats answered %d", stats.status) or_return
		values := integers(stats.body)
		expect(len(values) == 3, "/stats is %q", stats.body) or_return
		return {values[0], values[1], values[2]}, true
	}
	result, failure, admitted := wait_password_admission(observe, &probe, real_clock())
	expect(admitted, "%s", failure) or_return
	connection_timeout(&probe, PROBE_TIMEOUT) or_return

	overloaded := request(&probe, "POST", "/api/v1/sessions", json_headers(), payload) or_return
	expect(overloaded.status == 503, "a fifth password job answered %d", overloaded.status) or_return
	for _ in 0 ..< 20 {
		started := time.tick_now()
		cheap := request(&probe, "GET", "/cheap") or_return
		expect(cheap.status == 200 && cheap.body == "cheap", "/cheap answered %d", cheap.status) or_return
		expect(time.tick_since(started) < 500 * time.Millisecond, "/cheap took %v", time.tick_since(started)) or_return
	}
	restored := request(&probe, "GET", "/api/v1/session", cookie_header(cookie)) or_return
	expect(restored.status == 200, "session restore answered %d", restored.status) or_return
	for &client in clients {
		failed := receive(&client) or_return
		expect(failed.status == 401, "a wrong-password login answered %d", failed.status) or_return
	}
	return result, true
}

// Waits until a /…-stats route reports expected.
stats_wait :: proc(probe: ^Connection, path: string, timeout: time.Duration, expected: ..int) -> bool {
	started := time.tick_now()
	for {
		stats := request(probe, "GET", path) or_return
		values := integers(stats.body)
		if integers_equal(values, ..expected) {
			return true
		}
		expect(time.tick_since(started) < timeout, "%s is %v, expected %v", path, values, expected) or_return
		time.sleep(5 * time.Millisecond)
	}
}

callback :: proc(state: string) -> (path: string, headers: []Header) {
	return fmt.aprintf("/api/v1/oauth/providers/google/callback?state=%s&code=fixture-code", state), cookie_header(fmt.aprintf("oauth_state=%s", state))
}

// Two provider callbacks fill the provider lane, held in the fixture's token
// exchange. A third is refused 503; once released both finish their real OAuth
// flow, and replaying a consumed state makes no provider call.
provider_saturation :: proc(port: int, cookie: string) -> bool {
	clients: [2]Connection
	defer for &client in clients {
		disconnect(&client)
	}
	for &client, index in clients {
		client = connect(port, 30 * time.Second) or_return
		path, headers := callback("offload-a" if index == 0 else "offload-b")
		send(&client, "GET", path, headers) or_return
	}
	probe := connect(port, PROBE_TIMEOUT) or_return
	defer disconnect(&probe)
	stats_wait(&probe, "/provider-stats", STATS_TIMEOUT, 1, 1, 2, 1) or_return
	path, headers := callback("offload-c")
	overloaded := request(&probe, "GET", path, headers) or_return
	expect(overloaded.status == 503, "a third provider callback answered %d", overloaded.status) or_return
	cheap := request(&probe, "GET", "/cheap") or_return
	expect(cheap.status == 200 && cheap.body == "cheap", "/cheap answered %d", cheap.status) or_return
	restored := request(&probe, "GET", "/api/v1/session", cookie_header(cookie)) or_return
	expect(restored.status == 200, "session restore answered %d", restored.status) or_return
	request(&probe, "GET", "/provider-release") or_return
	for &client in clients {
		finished := receive(&client) or_return
		location := header_get(finished, "Location")
		expect(finished.status == 302 && strings.contains(location, "code="), "a provider callback answered %d to %q", finished.status, location) or_return
	}
	path, headers = callback("offload-a")
	replay := request(&probe, "GET", path, headers) or_return
	expect(replay.status == 400, "a replayed callback answered %d", replay.status) or_return
	stats := request(&probe, "GET", "/provider-stats") or_return
	expect(integers_equal(integers(stats.body), 0, 0, 0, 4), "/provider-stats is %q after the callbacks", stats.body) or_return
	return true
}

// Two magic-link requests hold the provider lane in the mail callback while the
// database lane still restores sessions.
mail_saturation :: proc(connection: ^Connection, port: int, cookie: string) -> bool {
	keep_alive(connection, "GET", "/mail-hold") or_return
	clients: [2]Connection
	defer for &client in clients {
		disconnect(&client)
	}
	for &client in clients {
		client = connect(port, 30 * time.Second) or_return
		send(&client, "POST", "/api/v1/magic-links", json_headers(), fmt.aprintf(`{{"email":%q}}`, WIRE_EMAIL)) or_return
	}
	probe := connect(port, PROBE_TIMEOUT) or_return
	defer disconnect(&probe)
	stats_wait(&probe, "/mail-stats", STATS_TIMEOUT, 1, 1, 2, 1) or_return
	restored := request(&probe, "GET", "/api/v1/session", cookie_header(cookie)) or_return
	expect(restored.status == 200, "session restore answered %d", restored.status) or_return
	request(&probe, "GET", "/mail-release") or_return
	for &client in clients {
		sent := receive(&client) or_return
		expect(sent.status == 202, "a magic-link request answered %d: %s", sent.status, sent.body) or_return
	}
	return true
}

// /late-stats as entered, finished, running and retained, read on a socket of its own.
late_wait :: proc(port: int, expected: ..int) -> bool {
	started := time.tick_now()
	for {
		stats := request_once(port, PROBE_TIMEOUT, "GET", "/late-stats") or_return
		values := integers(stats.body)
		if integers_equal(values, ..expected) {
			return true
		}
		expect(time.tick_since(started) < LATE_TIMEOUT, "/late-stats is %v, expected %v", values, expected) or_return
		time.sleep(5 * time.Millisecond)
	}
}

late_login :: proc(port: int, lifetime: string) -> (connection: Connection, ok: bool) {
	connection = connect(port, PROBE_TIMEOUT) or_return
	send(&connection, "POST", fmt.aprintf("/api/v1/sessions?lifetime=%s", lifetime), json_headers(), credentials(LATE_EMAIL, OLD_PASSWORD)) or_return
	return connection, true
}

// A login held inside the store outlives the peer closing its socket, and then
// its own deadline, which saba answers 504 since the job may already have taken
// effect. Each finishes once released.
late_retirement :: proc(connection: ^Connection, port: int) -> bool {
	late := late_login(port, "peer") or_return
	late_wait(port, 1, 0, 1, 1) or_return
	disconnect(&late)
	late_wait(port, 1, 1, 1, 1) or_return
	keep_alive(connection, "GET", "/late-release") or_return
	late_wait(port, 1, 1, 0, 0) or_return

	late = late_login(port, "deadline") or_return
	expired := receive(&late) or_return
	disconnect(&late)
	expect(expired.status == 504, "a login past its deadline answered %d", expired.status) or_return
	late_wait(port, 2, 2, 1, 1) or_return
	keep_alive(connection, "GET", "/late-release") or_return
	late_wait(port, 2, 2, 0, 0) or_return
	return true
}

// A login still held when the server stops resumes after the connection and the
// server runtime are gone, and the server then exits cleanly.
late_after_stop :: proc(server: ^Server) -> bool {
	late := late_login(server.port, "stop") or_return
	defer disconnect(&late)
	late_wait(server.port, 3, 2, 1, 1) or_return
	server_tell(server, 's') or_return
	retired, read := server_line(server, 5 * time.Second)
	expect(read && strings.trim_space(retired) == "retired 3", "the server reported %q after stopping", retired) or_return
	disconnect(&late)
	return server_finish(server, 20 * time.Second, 'r')
}

// The hash the server printed for the account is PBKDF2-SHA256 of NEW_PASSWORD
// with 600000 iterations, a 16-byte salt and a 32-byte digest.
offload_stored_hash :: proc(lines: []string) -> bool {
	encoded := ""
	for line in lines {
		if strings.has_prefix(line, "hash ") {
			encoded = strings.trim_space(line[len("hash "):])
		}
	}
	parts := strings.split(encoded, "$")
	expect(len(parts) == 4 && parts[0] == "pbkdf2-sha256" && parts[1] == "600000", "the stored hash is %q", encoded) or_return
	salt, salt_error := base64.decode(unpadded(parts[2]), base64.DEC_URL_TABLE)
	digest, digest_error := base64.decode(unpadded(parts[3]), base64.DEC_URL_TABLE)
	expect(salt_error == nil && digest_error == nil && len(salt) == 16 && len(digest) == 32, "the stored hash is %q", encoded) or_return
	derived: [32]u8
	pbkdf2.derive(.SHA256, transmute([]u8)string(NEW_PASSWORD), salt, 600000, derived[:])
	return expect(string(derived[:]) == string(digest), "the stored hash is not PBKDF2-SHA256 of the new password")
}

unpadded :: proc(text: string) -> string {
	return fmt.aprintf("%s%s", text, strings.repeat("=", (4 - len(text) % 4) % 4))
}
