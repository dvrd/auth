package auth_saba
import core "../core"
import mapping "../http"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:net"
import "core:time"
import server "shared:saba/core"

system_clock :: proc() -> core.Clock {
	return {now_unix = proc(_: rawptr) -> i64 {return time.to_unix_seconds(time.now())}}
}
handles :: proc(request: ^server.Request) -> bool {
	if request == nil {
		return false
	}; _, ok := mapping.match(request.method, request.path); return ok
}
// Service and all of its host-owned dependencies outlive active requests.
handler :: proc(
	data: rawptr,
	conn: ^server.Connection,
	request: ^server.Request,
) -> server.Response {return handle(cast(^core.Service)data, conn, request)}
// Adapter is an optional host-owned service/resolver bundle for server.handler_data.
Adapter :: struct {
	service:  ^core.Service,
	identity: Identity_Resolver,
}
adapter_handler :: proc(
	data: rawptr,
	conn: ^server.Connection,
	request: ^server.Request,
) -> server.Response {
	adapter := cast(^Adapter)data
	if adapter == nil do return {status = .Internal_Server_Error}
	return handle_with_identity(adapter.service, conn, request, adapter.identity)
}

handle :: proc(
	service: ^core.Service,
	conn: ^server.Connection,
	request: ^server.Request,
) -> server.Response {
	return handle_with_identity(service, conn, request, {})
}

handle_with_identity :: proc(
	service: ^core.Service,
	conn: ^server.Connection,
	request: ^server.Request,
	resolver: Identity_Resolver,
) -> server.Response {
	if service == nil || conn == nil || request == nil || service.clock.now_unix == nil {
		return {status = .Internal_Server_Error}
	}
	identity, status := resolve_identity(conn, request, resolver, request.allocator)
	if status != .None do return {status = status}
	call := core.Call {
		allocator     = request.allocator,
		peer_identity = identity,
		now_unix      = service.clock.now_unix(service.clock.data),
		now_tick      = time.tick_now(),
	}
	return handle_with_call(service, call, request)
}
// Explicit host identity is useful for non-socket hosts/tests. Never derive it
// from untrusted forwarded headers without a separate trusted-proxy policy.
handle_with_call :: proc(
	service: ^core.Service,
	call: core.Call,
	request: ^server.Request,
) -> server.Response {
	if request == nil {
		return {status = .Internal_Server_Error}
	}
	mapped := mapping.Request {
		allocator          = request.allocator,
		method             = request.method,
		path               = request.path,
		query              = request.query,
		headers            = request.headers,
		body               = request.body,
		has_content_length = request.has_content_length || request.chunked,
	}
	response := mapping.handle(service, call, &mapped)
	if mapped.route.pattern != "" {
		request.route = mapped.route.pattern
	}
	return {status = response.status, headers = response.headers, body = response.body}
}

// Resolve on the connection owner and copy out of socket/stack/request storage.
// allocator must belong to the caller; an offload job supplies its own arena.
resolve_identity :: proc(
	conn: ^server.Connection, request: ^server.Request, resolver: Identity_Resolver,
	allocator: mem.Allocator,
) -> (string, server.HTTP_Status) {
	if conn == nil || request == nil do return "", .Internal_Server_Error
	peer, error := net.peer_endpoint(conn.socket)
	if error != .None do return "", .Internal_Server_Error
	address := canonical_address(peer.address)
	if resolver.resolve != nil {
		resolved, ok := resolver.resolve(resolver.data, address, request.headers)
		if !ok || resolved == nil do return "", .Bad_Request
		address = canonical_address(resolved)
	}
	storage: [128]u8
	text := fmt.bprintf(storage[:], "%v", address)
	owned, allocation_error := strings.clone(text, allocator)
	if allocation_error != nil do return "", .Internal_Server_Error
	return owned, .None
}
