package main
import "core:crypto/tls"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:time"
import auth "shared:auth/core"
import host "shared:auth/surf"
main :: proc() {
	assert(len(os.args) == 4); url, ca, mode := os.args[1], os.args[2], os.args[3]
	roots := new(tls.Root_Pool); defer free(roots); defer tls.root_pool_destroy(roots)
	assert(tls.root_pool_load_file(roots, ca).kind == .None)
	adapter := host.Adapter {
		config = {
			timeout = 2 * time.Second,
			max_redirects = 5,
			tls = {root_cas = roots.roots[:roots.count]},
		},
	}
	if mode == "limit" {
		adapter.config.max_body_size = 8
	}
	tracker: mem.Tracking_Allocator; mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	allocator := mem.tracking_allocator(&tracker); client := host.client(&adapter)
	status, body, ok := client.exchange(client.data, {method = "GET", url = url}, allocator)
	if mode == "limit" {
		assert(!ok && status == 0 && len(body) == 0)
	} else if mode == "redirect" {
		assert(ok && status == 302 && string(body) == "redirect")
	} else {
		assert(ok && status == 200 && string(body) == "owned-response")
	}
	// Surf has already destroyed its internal owner; only the explicit copy lives.
	assert(tracker.current_memory_allocated == i64(len(body)))
	delete(body, allocator)
	assert(tracker.current_memory_allocated == 0 && len(tracker.allocation_map) == 0)
	for input in ([]auth.HTTP_Request {
			{method = "PUT", url = url},
			{method = "GET", url = "http://127.0.0.1:0/"},
		}) {
		_, rejected, accepted := client.exchange(client.data, input, allocator)
		assert(!accepted && len(rejected) == 0)
	}
	assert(tracker.current_memory_allocated == 0 && len(tracker.bad_free_array) == 0)
	fmt.println(mode, "owned response and preflight pass")
}
