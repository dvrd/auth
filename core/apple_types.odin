package auth_core

import "core:crypto/rsa"
import "core:sync"

APPLE_KEYS_URL :: "https://appleid.apple.com/auth/keys"

Apple_Key :: struct {
	id:     [128]byte,
	id_len: int,
	public: rsa.Public_Key,
}

Apple_Keys :: struct {
	mutex:                    sync.Mutex,
	keys:                     [16]Apple_Key,
	count:                    int,
	expires_at, attempted_at: i64,
}
