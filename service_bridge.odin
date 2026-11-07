package auth
import core "core"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:time"
import mapping "http"
import db "shared:kakunou"
import server "shared:saba"
import sqlite "sqlite"
legacy_clock :: proc(_: rawptr) -> i64 {return time.to_unix_seconds(time.now())}
legacy_call :: proc(allocator: mem.Allocator) -> core.Call {
	return {
		allocator = allocator,
		peer_identity = "legacy-helper",
		now_unix = legacy_clock(nil),
		now_tick = time.tick_now(),
	}
}
legacy_service :: proc(database: ^db.SQLite_DB, config: ^Config) -> core.Service {
	return {
		config = config,
		store = sqlite.store(database),
		clock = {now_unix = legacy_clock},
		mail = {data = config.mail_data, send = config.mailer},
		http = {data = config, exchange = legacy_exchange},
	}
}
legacy_exchange :: proc(
	data: rawptr,
	input: core.HTTP_Request,
	allocator: mem.Allocator,
) -> (
	int,
	[]byte,
	bool,
) {
	config := cast(^Config)data; if config == nil || config.client == nil {
		return 0, nil, false
	}
	previous := context.temp_allocator; context.temp_allocator = allocator
	defer context.temp_allocator = previous
	return config.client(
		config.client_data,
		input.method,
		input.url,
		input.content_type,
		input.accept,
		input.authorization,
		input.body,
	)
}
legacy_handle :: proc(
	conn: ^server.Connection,
	request: ^server.Request,
	config: ^Config,
) -> server.Response {
	if conn == nil || request == nil || config == nil || conn.database == nil {
		return {status = .Internal_Server_Error}
	}
	peer, error := net.peer_endpoint(conn.socket); if error != .None {
		return {status = .Internal_Server_Error}
	}
	buffer: [128]u8; call := legacy_call(request.allocator)
	call.peer_identity = fmt.bprintf(buffer[:], "%v", peer.address)
	service := legacy_service(conn.database, config)
	mapped := mapping.Request {
		allocator          = request.allocator,
		method             = request.method,
		path               = request.path,
		query              = request.query,
		headers            = request.headers,
		body               = request.body,
		has_content_length = request.has_content_length || request.chunked,
	}
	response := mapping.handle(&service, call, &mapped)
	if mapped.route.pattern != "" {
		request.route = mapped.route.pattern
	}
	return {status = response.status, headers = response.headers, body = response.body}
}
