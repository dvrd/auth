package auth_core

import "core:crypto/hash"
import "core:sync"
import "core:time"

RATE_WINDOW :: time.Minute

Rate_Bucket :: struct {
	key:     [32]byte,
	started: time.Tick,
	count:   int,
}

Rate_Limiter :: struct {
	mutex:   sync.Mutex,
	buckets: [1024]Rate_Bucket,
}

// Active buckets are never evicted. Filling the bounded table fails closed
// instead of letting a stream of new identities reset existing account limits.
rate_allow :: proc(limiter: ^Rate_Limiter, key: string, limit: int, now: time.Tick) -> bool {
	digest: [32]byte
	hash.hash_string_to_buffer(.SHA256, key, digest[:])
	sync.mutex_lock(&limiter.mutex)
	defer sync.mutex_unlock(&limiter.mutex)
	free_slot := -1
	for &bucket, index in limiter.buckets {
		if bucket.count == 0 || time.tick_diff(bucket.started, now) >= RATE_WINDOW {
			if free_slot < 0 do free_slot = index
			continue
		}
		if bucket.key == digest {
			if bucket.count >= limit do return false
			bucket.count += 1
			return true
		}
	}
	if free_slot < 0 do return false
	limiter.buckets[free_slot] = {
		key     = digest,
		started = now,
		count   = 1,
	}
	return true
}
