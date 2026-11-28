package main

import "core:fmt"
import "core:time"

// How long the offload program waits for its password jobs to be admitted, and
// how long it pauses between two looks.
ADMISSION_TIMEOUT :: 3 * time.Second
ADMISSION_PAUSE :: 5 * time.Millisecond

// What /stats reports when two workers run two password jobs and the lane holds
// four: running, queued, retained.
ADMISSION_STATE :: [3]int{2, 2, 4}

// Reads /stats once, given the time left. A failed read ends the wait.
Admission_Observe :: proc(data: rawptr, remaining: time.Duration) -> (state: [3]int, ok: bool)

// The clock the wait runs on: the real one in the program, a fake one in its tests.
Admission_Clock :: struct {
	data:  rawptr,
	now:   proc(data: rawptr) -> time.Duration,
	pause: proc(data: rawptr, duration: time.Duration),
}

Admission :: struct {
	state:       [3]int,
	first_state: [3]int,
	samples:     int,
	seconds:     f64,
}

// Waits until /stats reports ADMISSION_STATE before the deadline. Submitting four
// requests does not by itself put two jobs on the workers, so the program
// observes the lane until it has. failure says why the wait ended without it.
wait_password_admission :: proc(observe: Admission_Observe, data: rawptr, clock: Admission_Clock) -> (result: Admission, failure: string, ok: bool) {
	started := clock.now(clock.data)
	deadline := started + ADMISSION_TIMEOUT
	first, last: [3]int
	samples := 0
	for {
		remaining := deadline - clock.now(clock.data)
		if remaining <= 0 {
			failure = fmt.aprintf(
				"password admission timeout: expected=%v first=%v last=%v samples=%d elapsed=%.3f",
				ADMISSION_STATE,
				first,
				last,
				samples,
				time.duration_seconds(clock.now(clock.data) - started),
			)
			return {}, failure, false
		}
		state, read := observe(data, remaining)
		if !read {
			return {}, "cannot read /stats", false
		}
		last = state
		samples += 1
		if samples == 1 {
			first = last
		}
		now := clock.now(clock.data)
		if now < deadline && last == ADMISSION_STATE {
			return {state = last, first_state = first, samples = samples, seconds = time.duration_seconds(now - started)}, "", true
		}
		clock.pause(clock.data, min(ADMISSION_PAUSE, max(0, deadline - clock.now(clock.data))))
	}
}

// The monotonic clock and time.sleep.
real_clock :: proc() -> Admission_Clock {
	@(static) origin: time.Tick
	origin = time.tick_now()
	return {
		now = proc(_: rawptr) -> time.Duration {return time.tick_since(origin)},
		pause = proc(_: rawptr, duration: time.Duration) {time.sleep(duration)},
	}
}
