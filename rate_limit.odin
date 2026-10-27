package auth

import server "shared:saba"
import "core:crypto/hash"
import "core:fmt"
import "core:net"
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

request_allowed :: proc(config: ^Config, conn: ^server.Connection) -> bool {
	now := time.tick_now()
	if !rate_allow(&config.limiter, "global", 200, now) do return false
	peer := "unknown"
	endpoint, err := net.peer_endpoint(conn.socket)
	if err == nil do peer = net.address_to_string(endpoint.address)
	// Forwarded headers are intentionally ignored: only the socket peer is trusted.
	return rate_allow(&config.limiter, fmt.tprintf("ip:%s", peer), 30, now)
}

account_allowed :: proc(config: ^Config, email: string) -> bool {
	return rate_allow(&config.limiter, fmt.tprintf("account:%s", email), 10, time.tick_now())
}

rate_response :: proc(request: ^server.Request) -> server.Response {
	response := api_error(request, .Too_Many_Requests, "rate_limited")
	headers := make([]server.Header, len(response.headers) + 1, request.allocator)
	copy(headers, response.headers)
	headers[len(response.headers)] = {"Retry-After", "60"}
	response.headers = headers
	return response
}
