package auth_surf
import core "../core"
import "core:mem"
import charged "core:mem/budget"
import "core:strings"
import budget "core:sync/budget"
import http "shared:http"
import surf "shared:surf"

Adapter :: struct {
	config: surf.Config,
}
client :: proc(adapter: ^Adapter) -> core.HTTP_Client {
	return {data = adapter, exchange = exchange}
}
exchange :: proc(data: rawptr, input: core.HTTP_Request, allocator: mem.Allocator) -> (int, []byte, bool) {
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

	headers: [3]http.Header
	n := 0

	for field in ([]http.Header {
			{"Content-Type", input.content_type},
			{"Accept", input.accept},
			{"Authorization", input.authorization},
		}) {
		if field.value != "" {
			headers[n] = field
			n += 1
		}
	}

	config := (cast(^Adapter)data).config

	if scope, covered := covered_scope(allocator); covered {
		if budget.same_scope(config.scope, config.scope) && !budget.covers(scope, config.scope) {
			return 0, nil, false
		}

		config.scope, config.allocator_scope = scope, scope
	}

	config.max_body_size = min(64 * 1024, config.max_body_size) if config.max_body_size > 0 else 64 * 1024
	config.max_redirects = 0
	config.allow_http = false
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

// Auth ports receive a caller-owned allocator. A known Dynamic_Arena is covered
// only when every backing allocator has the same managed default scope. This is
// a host ownership contract, not raw-pointer inference: the arena and its Binding
// remain live throughout the synchronous port call, and hosts must not externally
// rebind its private backing allocations. A Scope reference does not own the arena.
@(private)
covered_scope :: proc(allocator: mem.Allocator) -> (budget.Scope, bool) {
	if scope, managed := charged.allocator_scope(allocator); managed {
		return scope, true
	}

	if allocator.procedure != mem.dynamic_arena_allocator_proc || allocator.data == nil {
		return {}, false
	}

	arena := cast(^mem.Dynamic_Arena)allocator.data
	scope, managed := charged.allocator_scope(arena.block_allocator)
	if !managed {
		return {}, false
	}
	arrays := []mem.Allocator {
		arena.used_blocks.allocator,
		arena.unused_blocks.allocator,
		arena.out_band_allocations.allocator,
	}

	for source in arrays {
		other, tracked := charged.allocator_scope(source)
		if !tracked || !budget.same_scope(scope, other) {
			return {}, false
		}
	}

	return scope, true
}
