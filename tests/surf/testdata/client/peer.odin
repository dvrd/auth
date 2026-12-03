package main

import "core:net"
import "core:sync"
import "shared:async"

// The HTTPS server the surf adapter talks to. It runs in this process on its own
// runtime, so the fixture needs no other program. The certificate is a test-only
// leaf for 127.0.0.1 signed by credentials/root.pem.
CHAIN :: #load("../credentials/chain.pem")
KEY :: #load("../credentials/key.pem")

Peer :: struct {
	runtime:      async.Runtime,
	task:         async.Task,
	server:       async.Server,
	// The one certificate served; the server config borrows this slice.
	certificates: [1]^async.Certificate,
	begun:        bool,
	ready:        sync.Sema,
	done:         sync.Sema,
	error:        async.Error,
	requests:     int,
}

peer_handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	peer := cast(^Peer)user
	sync.atomic_add(&peer.requests, 1)
	switch async.request_path(r) {
	case "/redirect":
		headers := []async.HTTP_Header{{name = "location", value = "https://127.0.0.1:1/unreachable"}}
		_ = async.response_text(w, 302, "redirect", headers)
	case "/limit":
		_ = async.response_text(w, 200, "large-response")
	case:
		_ = async.response_text(w, 200, "owned-response")
	}
	return .Done
}

peer_resume :: proc(data: rawptr) -> async.Resume_Result {
	peer := cast(^Peer)data
	if !peer.begun {
		peer.begun = true
		config := async.Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			tls       = async.Accept_TLS_Config{certificates = peer.certificates[:]},
			protocols = {.HTTP1},
		}
		peer.error = async.server_begin(&peer.server, &peer.task, config, peer_handle, peer)
		sync.post(&peer.ready)
		if peer.error != nil {
			return .Done
		}
	}
	return async.server_resume(&peer.server)
}

peer_start :: proc(peer: ^Peer) -> int {
	certificate, loaded := async.certificate_from_pem(CHAIN, KEY)
	assert(loaded == nil, "the test certificate does not load")
	peer.certificates[0] = certificate
	assert(async.init(&peer.runtime, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	async.start(&peer.runtime)
	peer.task = {
		data = peer,
		resume = peer_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^Peer)data).server)
		},
		on_done = proc(data: rawptr) {
			peer := cast(^Peer)data
			async.server_destroy(&peer.server)
			sync.post(&peer.done)
		},
	}
	async.spawn(&peer.runtime, &peer.task)
	sync.wait(&peer.ready)
	assert(peer.error == nil, "the HTTPS peer does not start")
	return async.server_port(&peer.server)
}

peer_requests :: proc(peer: ^Peer) -> int {
	return sync.atomic_load(&peer.requests)
}

peer_stop :: proc(peer: ^Peer) {
	async.server_shutdown(&peer.server, async.deadline_after(&peer.runtime, 2e9))
	sync.wait(&peer.done)
	async.shutdown(&peer.runtime)
	async.join(&peer.runtime)
	async.destroy(&peer.runtime)
	assert(async.certificate_destroy(peer.certificates[0]) == nil)
}
