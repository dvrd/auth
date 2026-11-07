package auth
import core "core"
import "core:fmt"
import "core:net"
import "core:time"
import server "shared:saba"
Rate_Bucket :: core.Rate_Bucket
Rate_Limiter :: core.Rate_Limiter
rate_allow :: core.rate_allow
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

RATE_WINDOW :: core.RATE_WINDOW
