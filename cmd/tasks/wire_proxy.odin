package main

import "core:fmt"
import "core:strings"
import "core:time"

PROXY_FIXTURE :: "tests/saba/testdata/server"
PROXY_TIMEOUT :: 8 * time.Second

// Checks which client auth admits a request for, over separate sockets: the
// socket peer unless a trusted loopback proxy names the client in
// X-Forwarded-For. Each connection is a new socket that still shares the
// resolved client's quota of 30 signups.
wire_proxy_command :: proc(arguments: []string) -> int {
	if len(arguments) > 0 {
		return fail("wire:proxy takes no options")
	}
	fixture, built := fixture_build("proxy", PROXY_FIXTURE)
	if !built {
		return 1
	}
	defer fixture_destroy(&fixture)
	groups := make([dynamic]string)
	for mode in ([]string{"", "untrusted"}) {
		if !proxy_case(fixture, mode, proxy_spoofed) {
		return 1
	}
		append(&groups, fmt.aprintf("socket peer default/spoof rejection: %s", mode if mode != "" else "legacy handler"))
	}
	if !proxy_case(fixture, "trusted", proxy_distinct) {
		return 1
	}
	append(&groups, "trusted loopback proxy selects distinct clients across separate connections")
	if !proxy_case(fixture, "trusted", proxy_multi_hop) {
		return 1
	}
	append(&groups, "multi-hop repeated fields stop at first untrusted hop and ignore spoofed prefix")
	if !proxy_case(fixture, "trusted", proxy_ipv6) {
		return 1
	}
	if !proxy_case(fixture, "trusted", proxy_mapped) {
		return 1
	}
	append(&groups, "IPv6 spelling and mapped IPv4 aliases share one canonical quota")
	if !proxy_case(fixture, "trusted", proxy_malformed) {
		return 1
	}
	append(&groups, "trusted malformed/oversized headers fail closed; missing XFF uses socket peer")
	fmt.printf("%d proxy identity groups passed\n", len(groups))
	return 0
}

// A server in AUTH_TEST_PROXY mode, run through one check and stopped.
proxy_case :: proc(fixture: Fixture, mode: string, check: proc(port: int) -> bool) -> bool {
	server, started := server_start(fixture, {fmt.aprintf("AUTH_TEST_PROXY=%s", mode)})
	if !started {
		return false
	}
	if !check(server.port) {
		server_kill(&server)
		return false
	}
	return server_finish(&server, 10 * time.Second)
}

// A signup, or the auth configuration for GET, on a socket of its own. A 429
// must say when to retry.
proxy_request :: proc(port: int, headers: []Header, method := "POST") -> (status: int, ok: bool) {
	path := "/api/v1/accounts" if method == "POST" else "/api/v1/auth/config"
	fields := make([dynamic]Header)
	append(&fields, ..headers)
	body := ""
	if method == "POST" {
		append(&fields, Header{"Content-Type", "application/json"})
		body = "{}"
	}
	response := request_once(port, PROXY_TIMEOUT, method, path, fields[:], body) or_return
	if response.status == 429 {
		expect(header_get(response, "Retry-After") != "", "a 429 without Retry-After") or_return
	}
	return response.status, true
}

xff :: proc(value: string) -> []Header {
	headers := make([]Header, 1)
	headers[0] = {"X-Forwarded-For", value}
	return headers
}

// 30 signups from one client are refused for their empty body (400); the 31st
// is over the quota (429).
quota_status :: proc(attempt: int) -> int {
	return 400 if attempt < 30 else 429
}

// Without a trusted proxy, X-Forwarded-For is ignored: every signup counts
// against the socket peer.
proxy_spoofed :: proc(port: int) -> bool {
	status := proxy_request(port, xff("garbage"), "GET") or_return
	expect(status == 200, "GET with a garbage X-Forwarded-For answered %d", status) or_return
	for attempt in 0 ..< 31 {
		status = proxy_request(port, xff(fmt.aprintf("192.0.2.%d", attempt + 1))) or_return
		expect(status == quota_status(attempt), "spoofed signup %d answered %d", attempt + 1, status) or_return
	}
	return true
}

proxy_distinct :: proc(port: int) -> bool {
	for attempt in 0 ..< 40 {
		status := proxy_request(port, xff(fmt.aprintf("192.0.2.%d", attempt + 1))) or_return
		expect(status == 400, "signup from distinct client %d answered %d", attempt + 1, status) or_return
	}
	return true
}

proxy_multi_hop :: proc(port: int) -> bool {
	for attempt in 0 ..< 31 {
		fields := []Header {
			{"X-Forwarded-For", fmt.aprintf("198.51.100.%d, 192.0.2.8", attempt + 1)},
			{"x-forwarded-for", "10.0.0.1"},
		}
		status := proxy_request(port, fields) or_return
		expect(status == quota_status(attempt), "multi-hop signup %d answered %d", attempt + 1, status) or_return
	}
	return true
}

proxy_ipv6 :: proc(port: int) -> bool {
	return proxy_aliases(port, "2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001")
}

proxy_mapped :: proc(port: int) -> bool {
	return proxy_aliases(port, "192.0.2.9", "::ffff:192.0.2.9")
}

// Two spellings of one address share its quota.
proxy_aliases :: proc(port: int, first, second: string) -> bool {
	for attempt in 0 ..< 31 {
		status := proxy_request(port, xff(first if attempt % 2 == 0 else second)) or_return
		expect(status == quota_status(attempt), "signup %d as %s answered %d", attempt + 1, first, status) or_return
	}
	return true
}

proxy_malformed :: proc(port: int) -> bool {
	values := []string {
		"",
		"unknown",
		"[::1]:80",
		"127.000.0.1",
		"192.0.2.1,",
		"192.0.2.1,,10.0.0.1",
		fmt.aprintf("%s192.0.2.1", strings.repeat("10.0.0.1,", 32)),
		strings.repeat(" ", 2049),
	}
	for value in values {
		status := proxy_request(port, xff(value), "GET") or_return
		expect(status == 400, "X-Forwarded-For %q answered %d", value, status) or_return
	}
	status := proxy_request(port, []Header{{"Forwarded", "for=192.0.2.99"}}, "GET") or_return
	expect(status == 200, "a Forwarded header answered %d", status) or_return
	status = proxy_request(port, nil, "GET") or_return
	expect(status == 200, "no forwarding header answered %d", status) or_return
	return true
}
