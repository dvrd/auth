package auth_saba
import core "../core"
import mapping "../http"
import "core:fmt"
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
handle :: proc(
	service: ^core.Service,
	conn: ^server.Connection,
	request: ^server.Request,
) -> server.Response {
	if service == nil || conn == nil || request == nil || service.clock.now_unix == nil {
		return {status = .Internal_Server_Error}
	}
	peer, e := net.peer_endpoint(conn.socket); if e != .None {
		return {status = .Internal_Server_Error}
	}
	storage: [128]u8
	identity := fmt.bprintf(storage[:], "%v", peer.address)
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
		has_content_length = request.has_content_length,
	}
	response := mapping.handle(service, call, &mapped)
	if mapped.route.pattern != "" {
		request.route = mapped.route.pattern
	}
	return {status = response.status, headers = response.headers, body = response.body}
}
