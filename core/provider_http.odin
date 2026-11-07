package auth_core
import "core:strings"
MAX_PROVIDER_BODY_BYTES :: 64 * 1024
provider_http :: proc(
	s: ^Service,
	c: Call,
	method, url, content_type, accept, authorization: string,
	body: []byte,
) -> (
	int,
	[]byte,
	bool,
) {
	if s == nil ||
	   s.http.exchange == nil ||
	   c.allocator.procedure == nil ||
	   (method != "GET" && method != "POST") ||
	   !strings.has_prefix(url, "https://") ||
	   !header_safe(url) ||
	   len(body) > MAX_PROVIDER_BODY_BYTES {
		return 0, nil, false
	}
	for field in ([]string{content_type, accept, authorization}) {
		if field != "" && !header_safe(field) {
			return 0, nil, false
		}
	}
	status, response, ok := s.http.exchange(
		s.http.data,
		{
			method = method,
			url = url,
			content_type = content_type,
			accept = accept,
			authorization = authorization,
			body = body,
		},
		c.allocator,
	)
	if !ok || len(response) > MAX_PROVIDER_BODY_BYTES {
		return 0, nil, false
	}
	return status, response, true
}
