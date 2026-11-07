package auth_saba

import "core:net"
import "core:strings"
import server "shared:saba/core"

// Resolvers and callback data are host-owned, immutable and valid until every
// synchronous handler returns. Callbacks must be bounded and concurrency-safe.
// A nil callback selects the socket peer. False rejects the request before auth.
Identity_Resolver :: struct {
	data:    rawptr,
	resolve: proc(
		data: rawptr,
		peer: net.Address,
		headers: []server.Header,
	) -> (
		net.Address,
		bool,
	),
}

Proxy_Range :: struct {
	address: net.Address,
	bits:    int,
}
Trusted_Proxy_Policy :: struct {
	ranges:              []Proxy_Range,
	// Zero selects the hard ceilings below; smaller positive limits are allowed.
	max_hops, max_bytes: int,
}
MAX_PROXY_RANGES :: 64
MAX_FORWARDED_HOPS :: 32
MAX_FORWARDED_BYTES :: 2048

// Only bare IP literals are accepted: no port, brackets, zone, hostname,
// abbreviated IPv4, leading-zero IPv4 octets, quoting or obfuscated identifiers.
@(private)
ip_literal :: proc(text: string) -> (net.Address, bool) {
	if len(text) == 0 || len(text) > 45 do return nil, false
	if strings.contains(text, ":") {
		for c in text {
			if !((c >= '0' && c <= '9') ||
				   (c >= 'a' && c <= 'f') ||
				   (c >= 'A' && c <= 'F') ||
				   c == ':' ||
				   c == '.') {
				return nil, false
			}
		}
		if strings.contains(text, ".") {
			_, ok := ip_literal(text[strings.last_index(text, ":") + 1:])
			if !ok do return nil, false
		}
		address, ok := net.parse_ip6_address(text)
		return address, ok
	}
	address: net.IP4_Address
	remaining := text
	for i in 0 ..< 4 {
		end := strings.index(remaining, ".")
		if (i < 3 && end < 0) || (i == 3 && end >= 0) do return nil, false
		part := remaining
		if end >= 0 do part = remaining[:end]
		if len(part) == 0 || len(part) > 3 || (len(part) > 1 && part[0] == '0') do return nil, false
		n := 0
		for c in part {
			if c < '0' || c > '9' do return nil, false
			n = n * 10 + int(c - '0')
		}
		if n > 255 do return nil, false
		address[i] = u8(n)
		if end >= 0 do remaining = remaining[end + 1:]
	}
	return address, true
}

@(private)
canonical_address :: proc(address: net.Address) -> net.Address {
	if v6, ok := address.(net.IP6_Address);
	   ok &&
	   v6[0] == 0 &&
	   v6[1] == 0 &&
	   v6[2] == 0 &&
	   v6[3] == 0 &&
	   v6[4] == 0 &&
	   v6[5] == 0xffff {
		return net.IP4_Address{u8(u16(v6[6]) >> 8), u8(v6[6]), u8(u16(v6[7]) >> 8), u8(v6[7])}
	}
	return address
}

// Parse explicit CIDR configuration once at startup. No DNS or allocation.
parse_proxy_range :: proc(cidr: string) -> (Proxy_Range, bool) {
	separator := strings.index(cidr, "/")
	if separator < 0 do return {}, false
	address, ok := ip_literal(cidr[:separator]); if !ok do return {}, false
	width := cidr[separator + 1:]
	if len(width) == 0 || len(width) > 3 || (len(width) > 1 && width[0] == '0') do return {}, false
	bits := 0
	for c in width {
		if c < '0' || c > '9' do return {}, false
		bits = bits * 10 + int(c - '0')
	}
	maximum := 32
	if _, v6 := address.(net.IP6_Address); v6 do maximum = 128
	if bits > maximum do return {}, false
	normalized := canonical_address(address)
	if maximum == 128 {
		if _, v4 := normalized.(net.IP4_Address); v4 {
			if bits < 96 do return {}, false
			bits -= 96
		}
	}
	return {normalized, bits}, true
}

proxy_policy_valid :: proc(policy: ^Trusted_Proxy_Policy) -> bool {
	if policy == nil ||
	   len(policy.ranges) > MAX_PROXY_RANGES ||
	   policy.max_hops < 0 ||
	   policy.max_hops > MAX_FORWARDED_HOPS ||
	   policy.max_bytes < 0 ||
	   policy.max_bytes > MAX_FORWARDED_BYTES {
		return false
	}
	for item in policy.ranges {
		maximum := 0
		switch _ in item.address {
		case net.IP4_Address:
			maximum = 32
		case net.IP6_Address:
			maximum = 128
		case:
			return false
		}
		if item.bits < 0 || item.bits > maximum do return false
		// Configure mapped CIDRs through parse_proxy_range so widths are canonical.
		if canonical_address(item.address) != item.address do return false
	}
	return true
}

@(private)
proxy_contains :: proc(item: Proxy_Range, address: net.Address) -> bool {
	switch network in item.address {
	case net.IP4_Address:
		candidate, ok := address.(net.IP4_Address); if !ok do return false
		for i in 0 ..< 4 {
			width := clamp(item.bits - i * 8, 0, 8)
			mask := u8(u32(0xff) << u32(8 - width))
			if candidate[i] & mask != network[i] & mask do return false
		}
	case net.IP6_Address:
		candidate, ok := address.(net.IP6_Address); if !ok do return false
		for i in 0 ..< 8 {
			width := clamp(item.bits - i * 16, 0, 16)
			mask := u16(u32(0xffff) << u32(16 - width))
			if u16(candidate[i]) & mask != u16(network[i]) & mask do return false
		}
	case:
		return false
	}
	return true
}

@(private)
is_trusted_proxy :: proc(policy: ^Trusted_Proxy_Policy, address: net.Address) -> bool {
	for item in policy.ranges {if proxy_contains(item, address) do return true}
	return false
}

trusted_proxy_resolver :: proc(policy: ^Trusted_Proxy_Policy) -> (Identity_Resolver, bool) {
	if !proxy_policy_valid(policy) do return {}, false
	return {policy, resolve_trusted_proxy}, true
}

// X-Forwarded-For is the only supported forwarding format. Parse all repeated
// fields as one bounded list, then walk right-to-left across explicitly trusted
// hops. An untrusted socket peer bypasses headers entirely. Missing XFF falls
// back to that peer; malformed/oversized XFF from trusted peers fails closed.
@(private)
resolve_trusted_proxy :: proc(
	data: rawptr,
	peer: net.Address,
	headers: []server.Header,
) -> (
	net.Address,
	bool,
) {
	policy := cast(^Trusted_Proxy_Policy)data
	if !proxy_policy_valid(policy) do return nil, false
	selected := canonical_address(peer)
	if selected == nil do return nil, false
	if !is_trusted_proxy(policy, selected) do return selected, true
	max_hops, max_bytes := policy.max_hops, policy.max_bytes
	if max_hops == 0 do max_hops = MAX_FORWARDED_HOPS
	if max_bytes == 0 do max_bytes = MAX_FORWARDED_BYTES
	addresses: [MAX_FORWARDED_HOPS]net.Address
	count, bytes := 0, 0
	if len(headers) > 128 do return nil, false
	for field in headers {
		if !strings.equal_fold(field.name, "X-Forwarded-For") do continue
		if len(field.value) > max_bytes - bytes do return nil, false
		bytes += len(field.value)
		remaining := field.value
		for {
			end := strings.index(remaining, ",")
			part := remaining
			if end >= 0 do part = remaining[:end]
			if count == max_hops do return nil, false
			address, ok := ip_literal(strings.trim(part, " \t")); if !ok do return nil, false
			addresses[count] = canonical_address(address); count += 1
			if end < 0 do break
			remaining = remaining[end + 1:]
		}
	}
	for i := count - 1; i >= 0; i -= 1 {
		if !is_trusted_proxy(policy, selected) do break
		selected = addresses[i]
	}
	return selected, true
}
