package main

import "core:strings"
import "core:testing"
import "core:time"

@(test)
suites_are_classified_by_their_directory :: proc(t: ^testing.T) {
	cases := []struct {
		relative, owner: string,
		private:         bool,
	} {
		{"tests", ".", false},
		{"tests/internal", ".", true},
		{"tests/core", "core", false},
		{"tests/core/internal", "core", true},
		{"tests/cmd/tasks/internal", "cmd/tasks", true},
	}
	for c in cases {
		suite := suite_classify(c.relative)
		testing.expectf(t, suite.owner == c.owner && suite.private == c.private, "%s: %v", c.relative, suite)
	}
}

@(test)
core_files_may_import_only_core_and_base :: proc(t: ^testing.T) {
	testing.expect_value(t, closure_problem("package auth\nimport \"core:fmt\"\nimport rt \"base:runtime\"\n"), "")
	testing.expect(t, strings.has_prefix(closure_problem("import \"shared:async\"\n"), "unexpected dependency"))
	testing.expect(t, strings.has_prefix(closure_problem("import \"../sqlite\"\n"), "unexpected dependency"))
}

@(test)
core_files_may_not_read_the_implicit_context :: proc(t: ^testing.T) {
	testing.expect(t, strings.has_prefix(closure_problem("x := context.allocator\n"), "implicit context"))
	testing.expect(t, strings.has_prefix(closure_problem("x := context.temp_allocator\n"), "implicit context"))
	testing.expect_value(t, closure_problem("// context.allocator is never read\n"), "")
}

@(test)
relative_imports_are_found :: proc(t: ^testing.T) {
	path, found := import_relative(`import auth "../core"`)
	testing.expect(t, found && path == "../core")
	_, found = import_relative(`import "shared:auth/core"`)
	testing.expect(t, !found)
	_, found = import_relative(`x := "../core"`)
	testing.expect(t, !found)
}

@(test)
the_timeout_scale_is_a_positive_integer :: proc(t: ^testing.T) {
	scale, ok := timeout_scale_parse("", time.Second)
	testing.expect(t, ok && scale == 1)
	scale, ok = timeout_scale_parse("3", time.Second)
	testing.expect(t, ok && scale == 3)
	for text in ([]string{"0", "-1", "x", "1.5"}) {
		_, ok = timeout_scale_parse(text, time.Second)
		testing.expectf(t, !ok, "%q was accepted", text)
	}
}

@(test)
stats_bodies_compare_as_integers :: proc(t: ^testing.T) {
	values := integers("1 1 2 1")
	defer delete(values)
	testing.expect(t, integers_equal(values, 1, 1, 2, 1))
	testing.expect(t, !integers_equal(values, 1, 1, 2))
	testing.expect(t, !integers_equal(values, 1, 1, 2, 0))
}
