package main

import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"

CLOSURE_REPORT :: "build/reports/core_closure.json"

CLOSURE_CONSUMER :: `package main
import auth "core"
main :: proc() { assert(!auth.service_valid(nil)) }
`

// The implicit context fields auth/core must not read: every allocator and
// clock it uses is passed in.
CLOSURE_CONTEXT :: []string{"context.user_ptr", "context.allocator", "context.temp_allocator", "context.logger"}

// What auth/core may import besides core: and base: packages.
CLOSURE_LIBRARIES :: []string{"shared:async", "shared:surf"}

// Checks what auth/core depends on: it imports only core: and base: packages,
// async and surf, reads no implicit context, and a program built from a copy of
// it links neither libcurl nor SQLite. This is a build, import and link check,
// not a test of behaviour.
closure_command :: proc(arguments: []string) -> int {
	report := CLOSURE_REPORT
	for index := 0; index < len(arguments); index += 1 {
		switch arguments[index] {
		case "--report":
			report = option_value(arguments, &index) or_else ""
			if report == "" {
				return fail("--report needs a file")
			}
		case:
			return fail("unknown option: %s", arguments[index])
		}
	}
	work, created := work_directory("core-closure")
	if !created {
		return fail("cannot create a work directory")
	}
	defer os.remove_all(work)
	if os.make_directory(fmt.aprintf("%s/core", work)) != nil {
		return fail("cannot create %s/core", work)
	}

	files := make(map[string]string)
	names := make([dynamic]string)
	entries, _ := os.read_all_directory_by_path("src/core", context.allocator)
	for entry in entries {
		if entry.type != .Regular || !strings.has_suffix(entry.name, ".odin") || strings.has_suffix(entry.name, "_test.odin") {
			continue
		}
		text := read_text(entry.fullpath)
		if problem := closure_problem(text); problem != "" {
			return fail("src/core/%s: %s", entry.name, problem)
		}
		if os.copy_file(fmt.aprintf("%s/core/%s", work, entry.name), entry.fullpath) != nil {
			return fail("cannot copy src/core/%s", entry.name)
		}
		files[entry.name] = sha256_file(entry.fullpath)
		append(&names, entry.name)
	}
	if len(names) == 0 {
		return fail("no source files in src/core")
	}

	consumer := fmt.aprintf("%s/consumer", work)
	if !write_text(fmt.aprintf("%s/main.odin", work), CLOSURE_CONSUMER) {
		return fail("cannot write the consumer")
	}
	if code := run({compiler(), "build", work, "-warnings-as-errors", fmt.aprintf("-collection:shared=%s", shared_source()), fmt.aprintf("-out:%s", consumer)}, timeout = task_timeout(BUILD_TIMEOUT)); code != 0 {
		return code
	}
	if code := run({consumer}, timeout = task_timeout(BUILD_TIMEOUT)); code != 0 {
		return fail("the consumer exited with %d", code)
	}
	linked := ""
	if ODIN_OS == .Darwin {
		code: int
		linked, code = output({"otool", "-L", consumer})
		if code != 0 {
			return fail("otool -L failed")
		}
		lower := strings.to_lower(linked)
		if strings.contains(lower, "libcurl") || strings.contains(lower, "sqlite") {
			return fail("unexpected linked library: %s", linked)
		}
	}

	version, _ := output({compiler(), "version"})
	Report :: struct {
		passed:           bool,
		copied_files:     int,
		files:            map[string]string,
		compiler:         string,
		linked_libraries: string,
		scope:            string,
	}
	data, error := json.marshal(
		Report {
			passed = true,
			copied_files = len(names),
			files = files,
			compiler = strings.trim_space(version),
			linked_libraries = linked,
			scope = "build/import/link gate, not behavior certification",
		},
		{pretty = true, use_spaces = true, spaces = 2},
	)
	if error != nil || !write_text(report, fmt.aprintf("%s\n", string(data))) {
		return fail("cannot write %s", report)
	}
	fmt.println("auth/core depends only on core:, base:, async and surf")
	return 0
}

// Why a file of auth/core cannot stand alone, or "" when it can.
closure_problem :: proc(text: string) -> string {
	for line in strings.split_lines(text) {
		code := line
		if comment := strings.index(code, "//"); comment >= 0 {
			code = code[:comment]
		}
		trimmed := strings.trim_space(code)
		if strings.has_prefix(trimmed, "import ") || trimmed == "import" {
			open := strings.index_byte(trimmed, '"')
			close := strings.last_index_byte(trimmed, '"')
			if open < 0 || close <= open {
				return fmt.aprintf("unexpected dependency: %s", trimmed)
			}
			path := trimmed[open + 1:close]
			if !strings.has_prefix(path, "core:") && !strings.has_prefix(path, "base:") && !slice.contains(CLOSURE_LIBRARIES, path) {
				return fmt.aprintf("unexpected dependency: %s", trimmed)
			}
		}
		for field in CLOSURE_CONTEXT {
			if strings.contains(code, field) {
				return fmt.aprintf("implicit context dependency: %s", field)
			}
		}
	}
	return ""
}
