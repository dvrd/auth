package main

import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:time"
import "shared:async/budget"
import "shared:surf"
import auth "shared:auth/core"
import host "shared:auth/surf"

MODES :: []string{"success", "redirect", "limit", "managed", "managed-denied"}

// Drives the surf adapter against the in-process HTTPS peer, one case per mode,
// and prints one line per case that passes. Any failed check aborts the program.
main :: proc() {
	peer: Peer
	port := peer_start(&peer)
	roots := new(surf.Trust_Roots)
	assert(surf.trust_roots_parse(roots, #load("../credentials/root.pem")) == .None)

	for mode in MODES {
		url := fmt.tprintf("https://127.0.0.1:%d/%s", port, mode)
		adapter := host.Adapter {
			config = {timeout = 2 * time.Second, max_redirects = 5, tls = {roots = roots}},
		}
		before := peer_requests(&peer)
		if strings.has_prefix(mode, "managed") {
			managed_case(&adapter, url, mode)
		} else {
			owned_case(&adapter, url, mode)
		}
		if mode == "managed-denied" {
			assert(peer_requests(&peer) == before, "a refused call reached the peer")
		}
	}

	surf.trust_roots_destroy(roots)
	free(roots)
	peer_stop(&peer)
}

owned_case :: proc(adapter: ^host.Adapter, url, mode: string) {
	if mode == "limit" {
		adapter.config.max_body_size = 8
	}

	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	allocator := mem.tracking_allocator(&tracker)
	client := host.client(adapter)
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

	for input in ([]auth.HTTP_Request{{method = "PUT", url = url}, {method = "GET", url = "http://127.0.0.1:0/"}}) {
		_, rejected, accepted := client.exchange(client.data, input, allocator)
		assert(!accepted && len(rejected) == 0)
	}

	assert(tracker.current_memory_allocated == 0 && len(tracker.bad_free_array) == 0)
	fmt.println(mode, "owned response and preflight pass")
}

managed_case :: proc(adapter: ^host.Adapter, url, mode: string) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, rt.heap_allocator(), rt.heap_allocator())
	backing := mem.tracking_allocator(&tracker)
	// Surf reserves one stream before it dials and charges only the Response the
	// caller keeps; its transport memory is outside the scope. A scope with no
	// stream left is therefore the budget that refuses before the wire.
	streams: u64 = 1
	if mode == "managed-denied" {
		streams = 0
	}
	scope, error := budget.create_root({bytes = 8 * mem.Megabyte, streams = streams}, backing)
	assert(error == .None)
	binding, bound := budget.create(scope, {backing = backing, metadata_allocator = backing})
	assert(bound.kind == .None)
	arena: mem.Dynamic_Arena
	allocator := budget.allocator(binding)
	mem.dynamic_arena_init(
		&arena,
		block_allocator = allocator,
		array_allocator = allocator,
		block_size = 16 * mem.Kilobyte,
		out_band_size = 8 * mem.Kilobyte,
	)
	client := host.client(adapter)
	status, body, ok := client.exchange(client.data, {method = "GET", url = url}, mem.dynamic_arena_allocator(&arena))
	view, snapshot_error := budget.snapshot(scope)
	assert(snapshot_error == .None)
	assert(view.used.streams == 0)

	if mode == "managed-denied" {
		assert(!ok && status == 0 && len(body) == 0 && view.rejected > 0)
	} else {
		assert(ok && status == 200 && string(body) == "owned-response")
		assert(view.peak.streams == 1 && view.rejected == 0)
		assert(view.used.bytes > 0 && view.used.bytes < mem.Megabyte)
	}

	mem.dynamic_arena_destroy(&arena)
	view, snapshot_error = budget.snapshot(scope)
	assert(snapshot_error == .None)
	assert(view.used == (budget.Usage{}))
	budget.binding_release(&binding)
	budget.release_scope(&scope)
	assert(tracker.current_memory_allocated == 0 && len(tracker.bad_free_array) == 0)
	mem.tracking_allocator_destroy(&tracker)
	fmt.println(mode, "charged auth port and physical arena release pass")
}
