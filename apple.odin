package auth
import core "core"
import "core:crypto/rsa"
APPLE_KEYS_URL :: core.APPLE_KEYS_URL
Apple_Key :: core.Apple_Key
Apple_Keys :: core.Apple_Keys
apple_key :: proc(config: ^Config, id: string, now: i64) -> (rsa.Public_Key, bool) {
	service := legacy_service(nil, config)
	return core.apple_key(&service, legacy_call(context.temp_allocator), id, now)
}
apple_identity :: proc(
	config: ^Config,
	data: []byte,
	expected_nonce: string,
) -> (
	Upstream_Identity,
	bool,
) {
	service := legacy_service(nil, config)
	return core.apple_identity(&service, legacy_call(context.temp_allocator), data, expected_nonce)
}
