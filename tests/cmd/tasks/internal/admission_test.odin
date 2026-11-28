package main

import "core:strings"
import "core:testing"
import "core:time"

Fake_Clock :: struct {
	value:  time.Duration,
	pauses: [dynamic]time.Duration,
}

fake_clock :: proc(clock: ^Fake_Clock) -> Admission_Clock {
	return {
		data = clock,
		now = proc(data: rawptr) -> time.Duration {return (cast(^Fake_Clock)data).value},
		pause = proc(data: rawptr, duration: time.Duration) {
			clock := cast(^Fake_Clock)data
			append(&clock.pauses, duration)
			clock.value += duration
		},
	}
}

Script :: struct {
	clock:     ^Fake_Clock,
	states:    [][3]int,
	calls:     int,
	remaining: [dynamic]time.Duration,
	// After each read the clock is set here, when it is not zero.
	jump:      time.Duration,
	broken:    bool,
}

scripted :: proc(data: rawptr, remaining: time.Duration) -> ([3]int, bool) {
	script := cast(^Script)data
	append(&script.remaining, remaining)
	script.calls += 1
	if script.broken {
		return {}, false
	}
	if script.jump != 0 {
		script.clock.value = script.jump
	}
	return script.states[min(script.calls - 1, len(script.states) - 1)], true
}

within_deadline :: proc(remaining: []time.Duration) -> bool {
	for value in remaining {
		if value <= 0 || value > ADMISSION_TIMEOUT {
			return false
		}
	}
	return true
}

@(test)
observes_until_two_running_and_four_retained :: proc(t: ^testing.T) {
	clock: Fake_Clock
	script := Script {
		clock  = &clock,
		states = {{1, 3, 4}, {1, 3, 4}, {2, 2, 4}},
	}
	defer delete(clock.pauses)
	defer delete(script.remaining)
	result, _, ok := wait_password_admission(scripted, &script, fake_clock(&clock))
	testing.expect(t, ok)
	testing.expect_value(t, result.state, [3]int{2, 2, 4})
	testing.expect_value(t, result.first_state, [3]int{1, 3, 4})
	testing.expect_value(t, result.samples, 3)
	testing.expect_value(t, script.calls, 3)
	testing.expect(t, within_deadline(script.remaining[:]))
	testing.expect_value(t, len(clock.pauses), 2)
	testing.expect(t, clock.pauses[0] == ADMISSION_PAUSE && clock.pauses[1] == ADMISSION_PAUSE)
}

@(test)
a_stable_queue_times_out_with_its_last_state :: proc(t: ^testing.T) {
	clock: Fake_Clock
	script := Script {
		clock  = &clock,
		states = {{1, 3, 4}},
	}
	defer delete(clock.pauses)
	defer delete(script.remaining)
	_, failure, ok := wait_password_admission(scripted, &script, fake_clock(&clock))
	defer delete(failure)
	testing.expect(t, !ok)
	testing.expect(t, strings.contains(failure, "password admission timeout"))
	testing.expect(t, strings.contains(failure, "last=[1, 3, 4]"))
	testing.expect(t, strings.contains(failure, "elapsed=3.000"))
	testing.expect_value(t, clock.value, ADMISSION_TIMEOUT)
	testing.expect(t, script.calls <= 602)
	testing.expect(t, within_deadline(script.remaining[:]))
}

@(test)
the_state_seen_after_the_deadline_is_not_accepted :: proc(t: ^testing.T) {
	clock: Fake_Clock
	script := Script {
		clock  = &clock,
		states = {{2, 2, 4}},
		jump   = ADMISSION_TIMEOUT + time.Millisecond,
	}
	defer delete(clock.pauses)
	defer delete(script.remaining)
	_, failure, ok := wait_password_admission(scripted, &script, fake_clock(&clock))
	defer delete(failure)
	testing.expect(t, !ok)
	testing.expect(t, strings.contains(failure, "last=[2, 2, 4]"))
	testing.expect(t, strings.contains(failure, "elapsed=3.001"))
	testing.expect_value(t, script.calls, 1)
}

@(test)
finished_or_underadmitted_jobs_do_not_pass :: proc(t: ^testing.T) {
	for state in ([][3]int{{2, 1, 3}, {1, 2, 4}, {0, 0, 0}, {1, 1, 2}}) {
		clock: Fake_Clock
		script := Script {
			clock  = &clock,
			states = {state},
		}
		_, failure, ok := wait_password_admission(scripted, &script, fake_clock(&clock))
		testing.expectf(t, !ok, "%v passed", state)
		testing.expect(t, strings.contains(failure, "password admission timeout"))
		delete(failure)
		delete(clock.pauses)
		delete(script.remaining)
	}
}

@(test)
a_failed_read_stops_without_retry :: proc(t: ^testing.T) {
	clock: Fake_Clock
	script := Script {
		clock  = &clock,
		broken = true,
	}
	defer delete(clock.pauses)
	defer delete(script.remaining)
	_, failure, ok := wait_password_admission(scripted, &script, fake_clock(&clock))
	testing.expect(t, !ok)
	testing.expect_value(t, failure, "cannot read /stats")
	testing.expect_value(t, script.calls, 1)
	testing.expect_value(t, len(clock.pauses), 0)
}
