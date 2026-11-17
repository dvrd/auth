package main
import "core:fmt"
import "core:os"
import "core:thread"
import "core:time"
import auth "shared:auth/core"
import host "shared:auth/saba"
import sqlite "shared:auth/sqlite"
import db "shared:kakunou"
import server "shared:saba/core"
State :: struct {
	service: ^auth.Service,
	adapter: host.Adapter,
	control: server.Server_Control,
	result:  bool,
}
main :: proc() {
	database: ^db.SQLite_DB
	assert(db.open(&database, ":memory:").kind == .None)
	defer db.close(database); assert(sqlite.init_schema(database).kind == .None)
	config := auth.Config {
		development   = true,
		public_origin = "http://localhost:8080",
	}

	service := auth.Service {
		config = &config,
		store  = sqlite.store(database),
		clock  = host.system_clock(),
	}
	assert(auth.service_init(&service))

	state := State {
		service = &service,
	}

	// Optional proxy policy is test-owned and stable through thread shutdown.
	mode := os.get_env("AUTH_TEST_PROXY", context.temp_allocator)
	ranges: [2]host.Proxy_Range
	ranges[0], _ = host.parse_proxy_range("127.0.0.0/8")
	ranges[1], _ = host.parse_proxy_range("10.0.0.0/8")
	policy := host.Trusted_Proxy_Policy {
		ranges = ranges[:],
	}

	if mode == "untrusted" {
		policy.ranges = ranges[1:]
	}
	state.adapter = {
		service = &service,
	}

	if mode != "" {
		resolver, ok := host.trusted_proxy_resolver(&policy)
		assert(ok)
		state.adapter.identity = resolver
	}

	worker := thread.create_and_start_with_poly_data(&state, proc(p: ^State) {
		handler: server.Handler = host.handler
		data: rawptr = p.service

		if os.get_env("AUTH_TEST_PROXY", context.temp_allocator) != "" {
			handler = host.adapter_handler
			data = &p.adapter
		}

		p.result = server.serve(
			{
				port = 0,
				workers = 2,
				max_connections = 32,
				initial_connections = 2,
				handler = handler,
				handler_data = data,
				control = &p.control,
				timeouts = {header = 10 * time.Second, body = 10 * time.Second, response = 10 * time.Second},
				keep_alive = {enabled = true, max_requests = 32, idle_timeout = 10 * time.Second},
			},
		)
	}); assert(worker != nil)
	for _ in 0 ..< 5000 {
		endpoint, ready := server.server_endpoint(&state.control)

		if ready {
			fmt.printf("ready %d\n", endpoint.port)
			os.flush(os.stdout)
			break
		}; time.sleep(time.Millisecond)
	}

	_, ready := server.server_endpoint(&state.control)
	assert(ready)
	command: [1]u8
	os.read(os.stdin, command[:])
	server.stop_server(&state.control)
	thread.join(worker)
	thread.destroy(worker)
	assert(state.result)
	fmt.println("stopped")
	os.flush(os.stdout)
}
