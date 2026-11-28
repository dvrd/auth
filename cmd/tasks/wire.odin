package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

// Every wire program, in the order wire runs them.
WIRE_STEPS :: []string{"wire:tls", "wire:saba", "wire:proxy", "wire:offload"}

wire_command :: proc(arguments: []string) -> int {
	if len(arguments) > 0 {
		return fail("wire takes no options")
	}
	for step in WIRE_STEPS {
		command, _ := command_find(step)
		if code := command.run(nil); code != 0 {
			return code
		}
	}
	return 0
}

// A fixture program built from source against a collection with auth from this
// checkout, under the selected sanitizer.
Fixture :: struct {
	work:      string,
	binary:    string,
	sanitizer: string,
}

fixture_build :: proc(name, source: string) -> (fixture: Fixture, ok: bool) {
	fixture.sanitizer = sanitizer() or_return
	if fixture.sanitizer != "none" && !sanitizer_clang_select() {
		return {}, false
	}
	work, created := work_directory(name)
	if !created {
		fail("cannot create a work directory")
		return {}, false
	}
	fixture.work = work
	shared, staged := stage_collection(work, fmt.aprintf("%s/src", root_directory()), shared_source())
	if !staged {
		os.remove_all(work)
		return {}, false
	}
	fixture.binary = fmt.aprintf("%s/%s", work, name)
	command := make([dynamic]string)
	append(&command, compiler(), "build", source, "-warnings-as-errors", "-vet", VET_PACKAGES)
	append(&command, fmt.aprintf("-collection:shared=%s", shared), fmt.aprintf("-out:%s", fixture.binary))
	if fixture.sanitizer != "none" {
		append(&command, fmt.aprintf("-sanitize:%s", fixture.sanitizer))
	}
	if code := run(command[:], timeout = task_timeout(BUILD_TIMEOUT)); code != 0 {
		fail("%s did not build", source)
		os.remove_all(work)
		return {}, false
	}
	return fixture, true
}

fixture_destroy :: proc(fixture: ^Fixture) {
	os.remove_all(fixture.work)
}

// A server fixture: it prints "ready <port>" once it listens, and its stdin
// tells it when to stop. Its stderr goes to a file read after it exits.
Server :: struct {
	child:   Child,
	stdin:   posix.FD,
	stdout:  posix.FD,
	errors:  string,
	pending: [dynamic]u8,
	lines:   [dynamic]string, // every stdout line read so far
	port:    int,
}

server_start :: proc(fixture: Fixture, environment: []string = nil) -> (server: Server, ok: bool) {
	input, output: [2]posix.FD
	if posix.pipe(&input) != .OK || posix.pipe(&output) != .OK {
		fail("pipe: %s", posix.strerror())
		return {}, false
	}
	server.errors = fmt.aprintf("%s/stderr-%d", fixture.work, time.tick_now()._nsec)
	errors := posix.open(strings.clone_to_cstring(server.errors), {.WRONLY, .CREAT, .TRUNC}, {.IRUSR, .IWUSR})
	child, started := spawn({command = {fixture.binary}, environment = environment, stdin = input[0], stdout = output[1], stderr = errors})
	posix.close(input[0])
	posix.close(output[1])
	posix.close(errors)
	if !started {
		posix.close(input[1])
		posix.close(output[0])
		fail("cannot start %s", fixture.binary)
		return {}, false
	}
	server.child = child
	server.stdin = input[1]
	server.stdout = output[0]
	line, read := server_line(&server, 10 * time.Second)
	if !read || !strings.has_prefix(line, "ready ") {
		fail("the server did not report ready: %q", line)
		server_kill(&server)
		return {}, false
	}
	server.port = strconv.parse_int(line[len("ready "):], 10) or_else 0
	return server, server.port > 0
}

// The next line of the server's stdout, waiting at most timeout for it.
server_line :: proc(server: ^Server, timeout: time.Duration) -> (line: string, ok: bool) {
	started := time.tick_now()
	for {
		if at := strings.index_byte(string(server.pending[:]), '\n'); at >= 0 {
			line = strings.clone(string(server.pending[:at]))
			remove_range(&server.pending, 0, at + 1)
			append(&server.lines, line)
			return line, true
		}
		left := timeout - time.tick_since(started)
		if left <= 0 {
			return "", false
		}
		poll := posix.pollfd {
			fd     = server.stdout,
			events = {.IN},
		}
		ready := posix.poll(&poll, 1, i32(time.duration_milliseconds(left)) + 1)
		if ready < 0 && posix.errno() == .EINTR {
			continue
		}
		if ready <= 0 {
			return "", false
		}
		buffer: [4096]u8
		count := posix.read(server.stdout, &buffer[0], len(buffer))
		if count <= 0 {
			return "", false
		}
		append(&server.pending, ..buffer[:count])
	}
}

// Writes one command byte to the server's stdin.
server_tell :: proc(server: ^Server, command: u8) -> bool {
	value := command
	return posix.write(server.stdin, &value, 1) == 1
}

// Tells the server to stop and checks that it exits cleanly within timeout,
// with no sanitizer report. The rest of its stdout is read into lines.
server_finish :: proc(server: ^Server, timeout: time.Duration, command: u8 = 's') -> bool {
	if !server_tell(server, command) {
		fail("cannot tell the server to stop")
		server_kill(server)
		return false
	}
	code, finished := wait(&server.child, timeout)
	for {
		if _, read := server_line(server, 100 * time.Millisecond); !read {
			break
		}
	}
	posix.close(server.stdin)
	posix.close(server.stdout)
	errors := read_text(server.errors)
	if !finished {
		fail("the server did not stop in %v\n%s", timeout, errors)
		return false
	}
	if code != 0 {
		fail("the server exited with %d\n%s", code, errors)
		return false
	}
	if strings.contains(errors, "Sanitizer") {
		fail("the server reported a sanitizer error\n%s", errors)
		return false
	}
	return true
}

server_kill :: proc(server: ^Server) {
	stop(&server.child)
	posix.close(server.stdin)
	posix.close(server.stdout)
}

// Report fields shared by the wire programs.
Wire_Report :: struct {
	passed:    bool,
	groups:    []string,
	count:     int,
	sanitizer: string,
}

// Stops the program at the first failed expectation. The message names what
// was expected and what came instead.
expect :: proc(condition: bool, format: string, arguments: ..any, location := #caller_location) -> bool {
	if !condition {
		fmt.eprintf("tasks: %s:%d: ", location.file_path[strings.last_index_byte(location.file_path, '/') + 1:], location.line)
		fmt.eprintf(format, ..arguments)
		fmt.eprintln()
	}
	return condition
}

// The space-separated integers of a /stats body.
integers :: proc(text: string) -> []int {
	values := make([dynamic]int)
	for field in strings.fields(text) {
		append(&values, strconv.parse_int(field, 10) or_else -1)
	}
	return values[:]
}

integers_equal :: proc(values: []int, expected: ..int) -> bool {
	if len(values) != len(expected) {
		return false
	}
	for value, index in values {
		if value != expected[index] {
			return false
		}
	}
	return true
}

// A report option, or "" for none.
report_option :: proc(arguments: []string, command: string) -> (report: string, ok: bool) {
	for index := 0; index < len(arguments); index += 1 {
		switch arguments[index] {
		case "--report":
			report = option_value(arguments, &index) or_else ""
			if report == "" {
				fail("--report needs a file")
				return "", false
			}
		case:
			fail("%s: unknown option: %s", command, arguments[index])
			return "", false
		}
	}
	return report, true
}
