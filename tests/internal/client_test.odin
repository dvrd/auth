package auth

import "core:testing"

@(test)
https_exchange_rejects_unsafe_requests_before_any_dial :: proc(t: ^testing.T) {
	status, body, ok := https_exchange(nil, "PUT", "https://example.invalid/", "", "", "", nil)
	testing.expect(t, !ok && status == 0 && body == nil, "non GET/POST never dials")
	status, body, ok = https_exchange(nil, "GET", "http://127.0.0.1/", "", "", "", nil)
	testing.expect(t, !ok && status == 0 && body == nil, "plaintext URLs are refused")
	status, body, ok = https_exchange(nil, "POST", "https://example.invalid/\n", "application/json", "", "", nil)
	testing.expect(t, !ok && status == 0, "header injection is refused")
	oversized := make([]byte, HTTPS_BODY_LIMIT + 1)
	defer delete(oversized)
	status, body, ok = https_exchange(nil, "POST", "https://example.invalid/token", "", "", "", oversized)
	testing.expect(t, !ok && status == 0 && body == nil, "an oversized body is not sent")
	negative := HTTPS_Options {
		connect_timeout_ms = -1,
		timeout_ms         = 10,
	}

	status, body, ok = https_exchange(&negative, "GET", "https://example.invalid/", "", "", "", nil)
	testing.expect(t, !ok && status == 0, "a negative deadline is refused")
	injected := HTTPS_Options {
		ca_file = "ca\r.pem",
	}

	status, body, ok = https_exchange(&injected, "GET", "https://example.invalid/", "", "", "", nil)
	testing.expect(t, !ok && status == 0, "a CA path cannot inject a header")
}
