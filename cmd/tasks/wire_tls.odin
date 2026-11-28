package main

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:time"

TLS_FIXTURE :: "tests/surf/testdata/client"
TLS_CASES :: 5
TLS_TIMEOUT :: 60 * time.Second

// Builds the surf adapter fixture, which starts its own HTTPS peer, and runs its
// cases: owned response copies, the body limit, a redirect left unfollowed, and
// the budget scope that admits or refuses a call before it reaches the peer.
wire_tls_command :: proc(arguments: []string) -> int {
	if len(arguments) > 0 {
		return fail("wire:tls takes no options")
	}
	fixture, built := fixture_build("tls", TLS_FIXTURE)
	if !built {
		return 1
	}
	defer fixture_destroy(&fixture)
	log := fmt.aprintf("%s/output", fixture.work)
	descriptor := posix.open(strings.clone_to_cstring(log), {.WRONLY, .CREAT, .TRUNC}, {.IRUSR, .IWUSR})
	child, started := spawn({command = {fixture.binary}, stdin = -1, stdout = descriptor, stderr = descriptor})
	posix.close(descriptor)
	if !started {
		return fail("cannot start %s", fixture.binary)
	}
	code, finished := wait(&child, task_timeout(TLS_TIMEOUT))
	text := read_text(log)
	switch {
	case !finished:
		return fail("the TLS fixture did not finish in %v\n%s", TLS_TIMEOUT, text)
	case code != 0:
		return fail("the TLS fixture exited with %d\n%s", code, text)
	case strings.contains(text, "Sanitizer"):
		return fail("the TLS fixture reported a sanitizer error\n%s", text)
	case strings.count(text, " pass\n") != TLS_CASES:
		return fail("expected %d passing TLS cases\n%s", TLS_CASES, text)
	}
	_ = os.remove(log)
	fmt.printf("%d owned-TLS cases passed\n", TLS_CASES)
	return 0
}
