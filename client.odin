package auth

import "core:c"
import "core:fmt"
import "core:strings"
import "core:sync"
import curl "vendor:curl"

HTTPS_BODY_LIMIT :: 64 * 1024
HTTPS_HEADER_LIMIT :: 8 * 1024

// Production uses nil client_data. These options also allow local TLS peers in tests.
HTTPS_Options :: struct {
	ca_file:            string,
	connect_timeout_ms: int,
	timeout_ms:         int,
}

HTTPS_Reply :: struct {
	body:               [HTTPS_BODY_LIMIT]byte,
	used, header_bytes: int,
}

https_ready: sync.Once
https_init_ok: bool

init_https :: proc() {
	if curl.global_init(curl.GLOBAL_DEFAULT) != .E_OK do return
	version := curl.version_info(.FIRST)
	// Worker threads cannot use process-wide signals to interrupt DNS.
	https_init_ok = version != nil && version.features & curl.VERSION_ASYNCHDNS != 0
}

// libcurl owns HTTP framing and certificate validation. Both DNS/TCP/TLS setup
// and the complete exchange have deadlines; redirects and ambient proxies are disabled.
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
	if options.connect_timeout_ms < 0 ||
	   options.timeout_ms < 0 ||
	   options.connect_timeout_ms > int(max(c.long)) ||
	   options.timeout_ms > int(max(c.long)) {
		return
	}
	if header_injection(options.ca_file) do return
	sync.once_do(&https_ready, init_https)
	if !https_init_ok do return
	handle := curl.easy_init()
	if handle == nil do return
	headers: ^curl.slist
	defer {
		curl.easy_cleanup(handle)
		if headers != nil do curl.slist_free_all(headers)
	}
	url_text, err := strings.clone_to_cstring(url, context.temp_allocator)
	if err != nil do return
	if curl.easy_setopt(handle, .URL, url_text) != .E_OK do return
	if curl.easy_setopt(handle, .PROXY, cstring("")) != .E_OK do return
	Long_Option :: struct {
		key:   curl.option,
		value: c.long,
	}
	settings := []Long_Option {
		{.FOLLOWLOCATION, 0},
		{.SSL_VERIFYPEER, 1},
		{.SSL_VERIFYHOST, 2},
		{.NOSIGNAL, 1},
		{.CONNECTTIMEOUT_MS, c.long(options.connect_timeout_ms)},
		{.TIMEOUT_MS, c.long(options.timeout_ms)},
	}
	for setting in settings {
		if curl.easy_setopt(handle, setting.key, setting.value) != .E_OK do return
	}
	if options.ca_file != "" {
		ca, ca_err := strings.clone_to_cstring(options.ca_file, context.temp_allocator)
		if ca_err != nil || curl.easy_setopt(handle, .CAINFO, ca) != .E_OK do return
	}
	for entry in ([]struct {
			name, value: string,
		}{{"Content-Type", content_type}, {"Accept", accept}, {"Authorization", authorization}}) {
		if entry.value == "" do continue
		line, line_err := strings.clone_to_cstring(
			fmt.tprintf("%s: %s", entry.name, entry.value),
			context.temp_allocator,
		)
		if line_err != nil do return
		next := curl.slist_append(headers, line)
		if next == nil do return
		headers = next
	}
	if headers != nil && curl.easy_setopt(handle, .HTTPHEADER, headers) != .E_OK do return
	empty: byte
	if method == "POST" {
		fields := raw_data(body)
		if fields == nil do fields = &empty
		if curl.easy_setopt(handle, .POST, c.long(1)) != .E_OK ||
		   curl.easy_setopt(handle, .POSTFIELDS, fields) != .E_OK ||
		   curl.easy_setopt(handle, .POSTFIELDSIZE, c.long(len(body))) != .E_OK {
			return
		}
	} else if curl.easy_setopt(handle, .HTTPGET, c.long(1)) != .E_OK {
		return
	}
	reply: HTTPS_Reply
	if curl.easy_setopt(handle, .WRITEFUNCTION, https_body) != .E_OK ||
	   curl.easy_setopt(handle, .WRITEDATA, &reply) != .E_OK ||
	   curl.easy_setopt(handle, .HEADERFUNCTION, https_header) != .E_OK ||
	   curl.easy_setopt(handle, .HEADERDATA, &reply) != .E_OK {
		return
	}
	if curl.easy_perform(handle) != .E_OK do return
	code: c.long
	if curl.easy_getinfo(handle, .RESPONSE_CODE, &code) != .E_OK do return
	copied, copy_err := make([]byte, reply.used, context.temp_allocator)
	if copy_err != nil do return
	copy(copied, reply.body[:reply.used])
	return int(code), copied, true
}

header_injection :: proc(value: string) -> bool {
	return(
		strings.contains_rune(value, '\r') ||
		strings.contains_rune(value, '\n') ||
		strings.contains_rune(value, 0) \
	)
}

https_body :: proc "c" (data: rawptr, size, count: c.size_t, userdata: rawptr) -> c.size_t {
	if size == 0 || count > c.size_t(HTTPS_BODY_LIMIT) / size do return 0
	reply := cast(^HTTPS_Reply)userdata
	n := int(size * count)
	if n > len(reply.body) - reply.used do return 0
	copy(reply.body[reply.used:], ([^]byte)(data)[:n])
	reply.used += n
	return c.size_t(n)
}

https_header :: proc "c" (data: rawptr, size, count: c.size_t, userdata: rawptr) -> c.size_t {
	if size == 0 || count > c.size_t(HTTPS_HEADER_LIMIT) / size do return 0
	reply := cast(^HTTPS_Reply)userdata
	n := int(size * count)
	if n > HTTPS_HEADER_LIMIT - reply.header_bytes do return 0
	reply.header_bytes += n
	return c.size_t(n)
}
