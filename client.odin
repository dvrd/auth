package auth

import "core:crypto/x509"
import tls_api "core:crypto/tls"
import "core:strings"
import "core:time"
import http "shared:http"
import surf "shared:surf"

HTTPS_BODY_LIMIT :: 64 * 1024
HTTPS_HEADER_LIMIT :: 8 * 1024

// Production uses nil client_data. These options also allow local TLS peers in tests.
HTTPS_Options :: struct {
	ca_file:            string,
	connect_timeout_ms: int,
	timeout_ms:         int,
}

// Surf owns framing and certificate validation. Setup and the full exchange have
// separate deadlines. Redirects and proxies stay off. One attempt: a failed or
// unknown write is not replayed. The body borrows context.temp_allocator.
// A completed response, including non-2xx, is ok.
https_exchange :: proc(
	data: rawptr,
	method, url, content_type, accept, authorization: string,
	body: []byte,
) -> (
	status: int,
	response: []byte,
	ok: bool,
) {
	if method != "GET" && method != "POST" do return
	if !strings.has_prefix(url, "https://") || len(body) > HTTPS_BODY_LIMIT do return
	for value in ([]string{url, content_type, accept, authorization}) {
		if header_injection(value) do return
	}
	options: HTTPS_Options
	if data != nil do options = (cast(^HTTPS_Options)data)^
	if options.connect_timeout_ms == 0 do options.connect_timeout_ms = 5_000
	if options.timeout_ms == 0 do options.timeout_ms = 10_000
	limit := int(max(i64) / i64(time.Millisecond))
	if options.connect_timeout_ms < 0 ||
	   options.timeout_ms < 0 ||
	   options.connect_timeout_ms > limit ||
	   options.timeout_ms > limit {
		return
	}
	if header_injection(options.ca_file) do return

	platform: [1]^x509.Certificate
	roots := platform[:0]
	pool: ^tls_api.Root_Pool
	defer if pool != nil {
		tls_api.root_pool_destroy(pool)
		free(pool)
	}
	if options.ca_file != "" {
		allocated, pool_error := new(tls_api.Root_Pool)
		if pool_error != nil || allocated == nil do return
		pool = allocated
		if tls_api.root_pool_load_file(pool, options.ca_file).kind != .None do return
		roots = pool.roots[:pool.count]
	}
	headers: [3]http.Header
	count := 0
	for field in ([]http.Header{{"Content-Type", content_type}, {"Accept", accept}, {"Authorization", authorization}}) {
		if field.value == "" do continue
		headers[count] = field
		count += 1
	}
	// GET must not append a body after the header block.
	payload := body if method == "POST" else nil
	call, error := surf.execute(
		{
			method = .POST if method == "POST" else .GET,
			url = url,
			headers = headers[:count],
			body = payload,
		},
		{
			tls = {root_cas = roots},
			max_body_size = HTTPS_BODY_LIMIT,
			max_redirects = 0,
			timeout = time.Duration(options.timeout_ms) * time.Millisecond,
			setup_timeout = time.Duration(options.connect_timeout_ms) * time.Millisecond,
			allow_http = false,
		},
		context.allocator,
	)
	defer surf.response_destroy(&call)
	if error.kind != .None || len(call.header_storage) > HTTPS_HEADER_LIMIT || len(call.body) > HTTPS_BODY_LIMIT {
		return
	}
	copied, copy_error := make([]byte, len(call.body), context.temp_allocator)
	if copy_error != nil do return
	copy(copied, call.body)
	return call.status, copied, true
}

header_injection :: proc(value: string) -> bool {
	return(
		strings.contains_rune(value, '\r') ||
		strings.contains_rune(value, '\n') ||
		strings.contains_rune(value, 0) \
	)
}
