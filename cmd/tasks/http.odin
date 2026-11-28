package main

import "core:bytes"
import "core:fmt"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:time"

// A plain HTTP/1.1 client for the servers the wire programs start on loopback.
// One Connection carries requests one after another; send and receive are
// separate so a test can leave a request waiting on the server.

Header :: struct {
	name, value: string,
}

Response :: struct {
	status:  int,
	headers: []Header,
	body:    string,
}

Connection :: struct {
	socket:  net.TCP_Socket,
	pending: [dynamic]u8, // received bytes not yet consumed
	open:    bool,
}

connect :: proc(port: int, timeout: time.Duration) -> (connection: Connection, ok: bool) {
	socket, error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	if error != nil {
		fail("cannot connect to 127.0.0.1:%d: %v", port, error)
		return {}, false
	}
	connection = {socket = socket, open = true}
	connection_timeout(&connection, timeout) or_return
	return connection, true
}

connection_timeout :: proc(connection: ^Connection, timeout: time.Duration) -> bool {
	return(
		net.set_option(connection.socket, .Receive_Timeout, timeout) == nil &&
		net.set_option(connection.socket, .Send_Timeout, timeout) == nil \
	)
}

disconnect :: proc(connection: ^Connection) {
	if connection.open {
		net.close(connection.socket)
		connection.open = false
	}
}

// Sends one request. A chunked body goes out in two chunks.
send :: proc(connection: ^Connection, method, path: string, headers: []Header = nil, body := "", chunked := false) -> bool {
	builder := strings.builder_make()
	fmt.sbprintf(&builder, "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\n", method, path)
	for header in headers {
		fmt.sbprintf(&builder, "%s: %s\r\n", header.name, header.value)
	}
	if chunked {
		half := len(body) / 2
		strings.write_string(&builder, "Transfer-Encoding: chunked\r\n\r\n")
		for part in ([]string{body[:half], body[half:]}) {
			if len(part) > 0 {
				fmt.sbprintf(&builder, "%x\r\n%s\r\n", len(part), part)
			}
		}
		strings.write_string(&builder, "0\r\n\r\n")
	} else {
		if body != "" || method == "POST" || method == "PATCH" || method == "PUT" {
			fmt.sbprintf(&builder, "Content-Length: %d\r\n", len(body))
		}
		strings.write_string(&builder, "\r\n")
		strings.write_string(&builder, body)
	}
	data := builder.buf[:]
	for len(data) > 0 {
		written, error := net.send_tcp(connection.socket, data)
		if error != nil || written <= 0 {
			fail("cannot send %s %s: %v", method, path, error)
			return false
		}
		data = data[written:]
	}
	return true
}

// Reads one response: its head, then a body framed by Content-Length, chunked
// encoding, or the end of the connection.
receive :: proc(connection: ^Connection) -> (response: Response, ok: bool) {
	end := -1
	for {
		end = bytes.index(connection.pending[:], transmute([]u8)string("\r\n\r\n"))
		if end >= 0 {
			break
		}
		fill(connection) or_return
	}
	// A copy: consuming shifts the rest of the buffer over these bytes.
	head := strings.clone(string(connection.pending[:end]))
	consume(connection, end + 4)
	lines := strings.split(head, "\r\n")
	status_line := strings.fields(lines[0])
	if len(status_line) < 2 {
		fail("malformed status line %q", lines[0])
		return {}, false
	}
	response.status = strconv.parse_int(status_line[1], 10) or_else 0
	headers := make([dynamic]Header)
	for line in lines[1:] {
		name, _, value := strings.partition(line, ":")
		append(&headers, Header{strings.clone(strings.trim_space(name)), strings.clone(strings.trim_space(value))})
	}
	response.headers = headers[:]

	if strings.equal_fold(header_get(response, "Transfer-Encoding"), "chunked") {
		body := strings.builder_make()
		for {
			line := read_line(connection) or_return
			size, parsed := strconv.parse_int(strings.trim_space(strings.split(line, ";")[0]), 16)
			if !parsed {
				fail("malformed chunk size %q", line)
				return {}, false
			}
			if size == 0 {
				for (read_line(connection) or_return) != "" {}
				break
			}
			strings.write_string(&body, read_exact(connection, size) or_return)
			read_exact(connection, 2) or_return
		}
		response.body = strings.to_string(body)
	} else if length := header_get(response, "Content-Length"); length != "" {
		size, parsed := strconv.parse_int(length, 10)
		if !parsed {
			fail("malformed Content-Length %q", length)
			return {}, false
		}
		response.body = read_exact(connection, size) or_return
	} else if response.status != 204 && response.status != 304 {
		for fill(connection, quiet = true) {}
		response.body = strings.clone(string(connection.pending[:]))
		consume(connection, len(connection.pending))
	}
	return response, true
}

request :: proc(connection: ^Connection, method, path: string, headers: []Header = nil, body := "", chunked := false) -> (response: Response, ok: bool) {
	send(connection, method, path, headers, body, chunked) or_return
	return receive(connection)
}

// A request on a connection of its own.
request_once :: proc(port: int, timeout: time.Duration, method, path: string, headers: []Header = nil, body := "") -> (response: Response, ok: bool) {
	connection := connect(port, timeout) or_return
	defer disconnect(&connection)
	return request(&connection, method, path, headers, body)
}

header_get :: proc(response: Response, name: string) -> string {
	for header in response.headers {
		if strings.equal_fold(header.name, name) {
			return header.value
		}
	}
	return ""
}

// The cookie a Set-Cookie header sets, without its attributes.
cookie_of :: proc(response: Response) -> string {
	value, _, _ := strings.partition(header_get(response, "Set-Cookie"), ";")
	return value
}

@(private = "file")
fill :: proc(connection: ^Connection, quiet := false) -> bool {
	buffer: [4096]u8
	count, error := net.recv_tcp(connection.socket, buffer[:])
	if error != nil || count <= 0 {
		if !quiet {
			fail("the connection ended before a whole response: %v", error)
		}
		return false
	}
	append(&connection.pending, ..buffer[:count])
	return true
}

@(private = "file")
consume :: proc(connection: ^Connection, count: int) {
	remove_range(&connection.pending, 0, count)
}

@(private = "file")
read_line :: proc(connection: ^Connection) -> (line: string, ok: bool) {
	for {
		if at := bytes.index(connection.pending[:], transmute([]u8)string("\r\n")); at >= 0 {
			line = strings.clone(string(connection.pending[:at]))
			consume(connection, at + 2)
			return line, true
		}
		fill(connection) or_return
	}
}

@(private = "file")
read_exact :: proc(connection: ^Connection, count: int) -> (text: string, ok: bool) {
	for len(connection.pending) < count {
		fill(connection) or_return
	}
	text = strings.clone(string(connection.pending[:count]))
	consume(connection, count)
	return text, true
}
