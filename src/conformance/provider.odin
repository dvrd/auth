package auth_conformance

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:sync"
import "core:time"
import "shared:async"
import "shared:surf"

// Stands in for the sign-in providers in a test: one HTTPS server on loopback
// that answers every provider request with `answer`. The path tells which
// provider was meant ("/token" is Google's, "/auth/keys" Apple's). Give a
// Service fake_provider_origin(f) as its provider_test_origin and
// fake_provider_config(f) as its surf_config.
Fake_Provider :: struct {
	runtime:     async.Runtime,
	task:        async.Task,
	server:      async.Server,
	certificate: ^async.Certificate,
	presented:   [1]^async.Certificate,
	roots:       async.Cert_Pool,
	port:        int,
	origin:      [64]u8,
	origin_len:  int,
	begun:       bool,
	begin_error: async.Error,
	ready, done: sync.Sema,
	data:        rawptr,
	answer:      Provider_Answer,
}

// Runs on the server's worker while the test waits for the provider's reply.
// The body is copied before it returns.
Provider_Answer :: #type proc(data: rawptr, request: ^async.HTTP_Received_Request) -> async.HTTP_Response

@(private = "file")
CERTIFICATE :: #load("testdata/localhost.pem")
@(private = "file")
KEY :: #load("testdata/localhost_key.pem")

fake_provider_start :: proc(f: ^Fake_Provider, answer: Provider_Answer, data: rawptr) {
	assert(answer != nil)
	f.answer, f.data = answer, data
	certificate, failure := async.certificate_from_pem(CERTIFICATE, KEY, runtime.heap_allocator())
	assert(failure == nil)
	f.certificate = certificate
	f.presented[0] = certificate
	added, parse_error := async.cert_pool_parse(&f.roots, CERTIFICATE)
	assert(added && parse_error == nil)

	f.port = free_port()
	f.origin_len = len(fmt.bprintf(f.origin[:], "https://localhost:%d", f.port))

	assert(async.init(&f.runtime, {workers = 1, task_capacity = 32, io_capacity = 64}) == nil)
	assert(async.start(&f.runtime) == nil)
	f.task = {
		data = f,
		resume = fake_provider_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^Fake_Provider)data).server)
		},
		on_done = proc(data: rawptr) {
			f := cast(^Fake_Provider)data
			async.server_destroy(&f.server)
			sync.post(&f.done)
		},
	}
	assert(async.spawn(&f.runtime, &f.task) == nil)
	sync.wait(&f.ready)
	assert(f.begin_error == nil)
}

// A port nobody listens on: async.Server takes a fixed one.
@(private = "file")
free_port :: proc() -> int {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	defer net.close(listener)
	endpoint, bound_error := net.bound_endpoint(listener)
	assert(bound_error == nil)

	return endpoint.port
}

// No request may be under way.
fake_provider_stop :: proc(f: ^Fake_Provider) {
	async.server_shutdown(&f.server, async.deadline_after(&f.runtime, time.Second))
	sync.wait(&f.done)
	async.shutdown(&f.runtime)
	assert(async.join(&f.runtime) == nil)
	assert(async.destroy(&f.runtime) == nil)
	async.certificate_destroy(f.certificate)
	async.cert_pool_destroy(&f.roots)
}

fake_provider_origin :: proc(f: ^Fake_Provider) -> string {
	return string(f.origin[:f.origin_len])
}

// A surf.Config that trusts the fake's certificate.
fake_provider_config :: proc(f: ^Fake_Provider) -> surf.Config {
	return {tls = {roots = &f.roots}, timeout = 10 * time.Second}
}

@(private = "file")
fake_provider_resume :: proc(data: rawptr) -> async.Resume_Result {
	f := cast(^Fake_Provider)data

	if !f.begun {
		f.begun = true
		f.begin_error = async.server_begin(
			&f.server,
			&f.task,
			{
				endpoint = {net.IP4_Loopback, f.port},
				tls = async.Accept_TLS_Config{certificates = f.presented[:]},
				protocols = {.HTTP1},
				memory_limit = 64 * 1024 * 1024,
			},
			fake_provider_request,
			f,
		)

		sync.post(&f.ready)

		if f.begin_error != nil {
			return .Done
		}
	}

	return async.server_resume(&f.server)
}

@(private = "file")
fake_provider_request :: proc(
	r: ^async.Server_Request,
	w: ^async.Server_Response,
	user: rawptr,
) -> async.Resume_Result {
	f := cast(^Fake_Provider)user
	body := cast(^[dynamic]u8)r.user

	if async.request_closed(r) {
		if body != nil {
			delete(body^)
			free(body, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}

	if body == nil {
		body = new([dynamic]u8, runtime.heap_allocator())
		body.allocator = runtime.heap_allocator()
		r.user = body
	}
	buffer: [4096]u8

	for {
		n, error := async.request_body_read(r, buffer[:])

		if error == .Pending {
			return .Waiting
		}
		if error != nil {
			break
		}
		append(body, ..buffer[:n])
	}

	request := async.request_received(r, body[:])
	response := f.answer(f.data, &request)
	assert(async.response_bytes(w, response.status, response.body, response.headers) == nil)
	delete(body^)
	free(body, runtime.heap_allocator())
	r.user = nil

	return .Done
}
