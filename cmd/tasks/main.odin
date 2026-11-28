// The project's task runner. Taskfile.yml builds it to build/tasks and every task
// is one of its commands, run from the repository root.
//
// ODIN selects the compiler (default "odin"). WEBTOOLS_SHARED selects the shared
// collection the dependencies come from (default ~/dev/oss/Odin/shared). SANITIZE
// selects the sanitizer the wire programs are built with: address (the default),
// thread or none. AUTH_TASK_TIMEOUT_SCALE multiplies every deadline.
package main

import "core:fmt"
import "core:mem/virtual"
import "core:os"

Command :: struct {
	name:        string,
	run:         proc(arguments: []string) -> int,
	usage:       string,
	description: string,
}

COMMANDS := [?]Command {
	{"check", check_command, "check", "Type-check every package, run the Odin suites, the core closure and the wire programs."},
	{"build", build_command, "build [Odin flags]", "Type-check every package with vet and warnings as errors."},
	{
		"test",
		test_command,
		"test [--shared DIR] [--package NAME] [--internal-only] [-- Odin flags]",
		"Stage the checkout and run its Odin suites.",
	},
	{"closure", closure_command, "closure [--report FILE]", "Check that auth/core builds alone from its own files."},
	{"wire", wire_command, "wire", "Run every program that drives auth over real sockets."},
	{"wire:tls", wire_tls_command, "wire:tls", "Drive the surf adapter against an in-process HTTPS peer."},
	{"wire:saba", wire_saba_command, "wire:saba [--report FILE]", "Drive the Saba adapter, auth and SQLite over local HTTP."},
	{"wire:proxy", wire_proxy_command, "wire:proxy", "Check proxy identity and auth admission over Saba sockets."},
	{"wire:offload", wire_offload_command, "wire:offload [--report FILE]", "Drive the offload adapter's lanes over local HTTP."},
}

main :: proc() {
	arena: virtual.Arena
	if virtual.arena_init_growing(&arena) != nil {
		os.exit(70)
	}
	context.allocator = virtual.arena_allocator(&arena)
	if len(os.args) < 2 || os.args[1] == "--help" || os.args[1] == "-h" {
		fmt.println("usage: tasks <command> [options]")
		for command in COMMANDS {
			fmt.printf("  %-14s %s\n", command.name, command.description)
		}
		os.exit(0 if len(os.args) >= 2 else 64)
	}
	name := os.args[1]
	arguments := os.args[2:]
	for command in COMMANDS {
		if name != command.name {
			continue
		}
		if len(arguments) == 1 && (arguments[0] == "--help" || arguments[0] == "-h") {
			fmt.printf("usage: tasks %s\n\n%s\n", command.usage, command.description)
			return
		}
		os.exit(command.run(arguments))
	}
	fmt.eprintf("tasks: unknown command %q (see tasks --help)\n", name)
	os.exit(64)
}

// Everything, in the order a failure is cheapest to find.
CHECK_STEPS :: []string{"build", "test", "closure", "wire"}

check_command :: proc(arguments: []string) -> int {
	if len(arguments) > 0 {
		return fail("check takes no options")
	}
	for step in CHECK_STEPS {
		command, found := command_find(step)
		if !found {
			return fail("check has no step %s", step)
		}
		if code := command.run(nil); code != 0 {
			fmt.eprintf("tasks: %s failed\n", step)
			return code
		}
	}
	return 0
}

command_find :: proc(name: string) -> (Command, bool) {
	for command in COMMANDS {
		if command.name == name {
			return command, true
		}
	}
	return {}, false
}

build_command :: proc(arguments: []string) -> int {
	shared := fmt.aprintf("-collection:shared=%s", shared_source())
	for package_ in PACKAGES {
		command := make([dynamic]string)
		append(&command, compiler(), "check", package_, "-no-entry-point", "-vet", VET_PACKAGES, "-warnings-as-errors", shared)
		append(&command, ..arguments)
		if code := run(command[:], timeout = task_timeout(BUILD_TIMEOUT)); code != 0 {
			return code
		}
	}
	return 0
}
