package auth
import core "core"
valid_email :: core.valid_email
normalize_email :: proc(value: string) -> (string, bool) {
	return core.normalize_email(value, context.temp_allocator)
}
