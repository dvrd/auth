package auth_surf
import core "../core"
import "core:mem"
import "core:strings"
import http "shared:http"
import surf "shared:surf"

Adapter :: struct {
	config: surf.Config,
}
client :: proc(adapter: ^Adapter) -> core.HTTP_Client {
	return {data = adapter, exchange = exchange}
}
exchange :: proc(
	data: rawptr,
	input: core.HTTP_Request,
	allocator: mem.Allocator,
) -> (
	int,
	[]byte,
	bool,
) {
	if data == nil ||
	   allocator.procedure == nil ||
	   !strings.has_prefix(input.url, "https://") ||
	   len(input.body) > 64 * 1024 {
		return 0, nil, false
	}
	method := http.Method.GET
	if input.method == "POST" {
		method = .POST
	} else if input.method != "GET" {
		return 0, nil, false
	}
	headers: [3]http.Header; n := 0
	for field in ([]http.Header {
			{"Content-Type", input.content_type},
			{"Accept", input.accept},
			{"Authorization", input.authorization},
		}) {
		if field.value != "" {
			headers[n] = field; n += 1
		}
	}
	config := (cast(^Adapter)data).config
	config.max_body_size =
		min(64 * 1024, config.max_body_size) if config.max_body_size > 0 else 64 * 1024
	config.max_redirects = 0; config.allow_http = false
	response, error := surf.execute(
		{method = method, url = input.url, headers = headers[:n], body = input.body},
		config,
		allocator,
	)
	defer surf.response_destroy(&response)
	if error.kind != .None {
		return 0, nil, false
	}
	copied, e := make([]byte, len(response.body), allocator)
	if e != nil || (len(response.body) > 0 && raw_data(copied) == nil) {
		return 0, nil, false
	}
	copy(copied, response.body)
	return response.status, copied, true
}
