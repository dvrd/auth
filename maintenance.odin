package auth

import "base:runtime"
import "core:log"
import "core:mem"
import "core:sync"
import "core:thread"
import "core:time"
import db "shared:kakunou"

Maintenance :: struct {
	database:      ^db.SQLite_DB,
	worker:        ^thread.Thread,
	logger:        log.Logger,
	stopped:       bool,
	extra_cleanup: proc(database: ^db.SQLite_DB, now: i64) -> db.Database_Error,
}

start_maintenance :: proc(state: ^Maintenance) -> bool {
	state.logger = context.logger
	state.worker = thread.create_and_start_with_data(
		state,
		maintenance_worker,
		runtime.default_context(),
	)
	return state.worker != nil
}

stop_maintenance :: proc(state: ^Maintenance) {
	sync.atomic_store(&state.stopped, true)
	if state.worker != nil {
		thread.destroy(state.worker)
		state.worker = nil
	}
}

maintenance_worker :: proc(data: rawptr) {
	state := cast(^Maintenance)data
	context.logger = state.logger
	next := time.tick_now()
	for !sync.atomic_load(&state.stopped) {
		if time.tick_diff(time.tick_now(), next) <= 0 {
			arena: mem.Dynamic_Arena
			mem.dynamic_arena_init(&arena)
			previous := context.temp_allocator
			context.temp_allocator = mem.dynamic_arena_allocator(&arena)
			outcome := cleanup_expired(state.database, unix_now())
			if outcome.kind == .Failed do db.log_error(outcome.err, "Could not clean expired auth records")
			if state.extra_cleanup != nil {
				if error := state.extra_cleanup(state.database, unix_now()); error.kind != .None do db.log_error(error, "Could not clean expired application invitations")
			}
			context.temp_allocator = previous
			mem.dynamic_arena_destroy(&arena)
			next = time.tick_add(time.tick_now(), time.Minute)
		}
		time.sleep(100 * time.Millisecond)
	}
}
