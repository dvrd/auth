package auth

import db "shared:kakunou"
import strings "core:strings"

Store_Kind :: enum {
	Ok,
	Not_Found,
	Conflict,
	Failed,
}

Outcome :: struct {
	kind: Store_Kind,
	err:  db.Database_Error,
}

begin :: proc(database: ^db.SQLite_DB) -> (outcome: Outcome) {
	err := db.begin_immediate(database)
	if err.kind != .None do outcome = {
		kind = .Failed,
		err  = err,
	}
	return
}

commit :: proc(database: ^db.SQLite_DB) -> (outcome: Outcome) {
	err := db.commit_transaction(database)
	if err.kind != .None do outcome = {
		kind = .Failed,
		err  = err,
	}
	return
}

rollback :: proc(database: ^db.SQLite_DB) {
	db.rollback_transaction(database)
}

write_row :: proc(
	database: ^db.SQLite_DB,
	sql: cstring,
	parameters: []db.SQLite_Value,
) -> Outcome {
	err := db.insert(database, sql, parameters)
	if err.kind != .None do return {kind = .Failed, err = err}
	return {}
}

fetch :: proc(
	database: ^db.SQLite_DB,
	sql: cstring,
	parameters: []db.SQLite_Value,
	output: ^$T,
	decode: proc(statement: ^db.SQLite_Statement, output: ^T) -> db.Database_Error,
) -> (
	found: bool,
	outcome: Outcome,
) {
	err: db.Database_Error
	found, err = db.query_one(database, sql, parameters, output, decode)
	if err.kind != .None do outcome = {
		kind = .Failed,
		err  = err,
	}
	return
}

one_text :: proc(value: string) -> (text: cstring, outcome: Outcome) {
	if strings.contains_rune(value, 0) || value == "" {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "SQL text is empty"),
		}
		return
	}
	pointer, err := strings.clone_to_cstring(value, context.temp_allocator)
	if err != nil {
		outcome = {
			kind = .Failed,
			err  = db.make_error(
				.Allocation_Failed,
				"Could not copy SQL text",
				allocator_error = err,
			),
		}
		return
	}
	text = pointer
	return
}

two_text :: proc(left, right: string) -> (first, second: cstring, outcome: Outcome) {
	first, outcome = one_text(left)
	if outcome.kind != .Ok do return
	second, outcome = one_text(right)
	return
}

two_text_values :: proc(
	left, right: string,
) -> (
	first, second: db.SQLite_Value,
	outcome: Outcome,
) {
	left_text, right_text, bind := two_text(left, right)
	if bind.kind != .Ok {
		outcome = bind
		return
	}

	first = left_text
	second = right_text

	return
}

optional_texts :: proc(left, right: string) -> (first, second: db.SQLite_Value, outcome: Outcome) {
	first = cstring(nil)
	second = cstring(nil)

	if left != "" {
		pointer, bind := one_text(left)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		first = pointer
	}
	if right != "" {
		pointer, bind := one_text(right)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		second = pointer
	}

	return
}

texts :: proc(values: ..string) -> (bound: [6]db.SQLite_Value, outcome: Outcome) {
	if len(values) > len(bound) {
		outcome = {
			kind = .Failed,
			err  = db.make_error(.Execution_Failed, "Too many SQL values"),
		}
		return
	}

	for value, index in values {
		pointer, bind := one_text(value)
		if bind.kind != .Ok {
			outcome = bind
			return
		}
		bound[index] = pointer
	}

	return
}

constraint_text :: proc(outcome: Outcome, text: string) -> bool {
	diagnostic := outcome.err
	return(
		outcome.kind == .Failed &&
		outcome.err.sqlite_code == .CONSTRAINT &&
		strings.contains(db.error_text(diagnostic.message[:]), text) \
	)
}
