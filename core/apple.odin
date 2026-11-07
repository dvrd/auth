package auth_core
import "core:crypto/rsa"
import "core:encoding/json"
import "core:mem"
import "core:strings"
import "core:sync"
apple_key :: proc(
	service: ^Service,
	call: Call,
	id: string,
	now: i64,
) -> (
	key: rsa.Public_Key,
	ok: bool,
) {
	config := service.config
	allocator := call.allocator

	if id == "" || len(id) > 128 do return
	cache := &config.apple_keys
	sync.mutex_lock(&cache.mutex)
	defer sync.mutex_unlock(&cache.mutex)
	if cache.expires_at > now {
		for &entry in cache.keys[:cache.count] {
			if string(entry.id[:entry.id_len]) == id do return entry.public, true
		}
	}
	// Unknown key IDs can trigger rotation refresh, but cannot cause a fetch storm.
	if cache.attempted_at != 0 && now - cache.attempted_at < 30 do return
	cache.attempted_at = now
	status, response, called := provider_http(
		service,
		call,
		"GET",
		APPLE_KEYS_URL,
		"",
		"application/json",
		"",
		nil,
	)
	if !called || status != 200 do return
	object, parsed := json_object(response, allocator)
	if !parsed do return
	list, is_array := object["keys"].(json.Array)
	if !is_array || len(list) == 0 || len(list) > len(cache.keys) do return
	entries: [16]Apple_Key
	count := 0
	for item in list {
		entry, is_object := item.(json.Object)
		if !is_object do return
		kind, _ := json_string(entry["kty"])
		algorithm, _ := json_string(entry["alg"])
		use, _ := json_string(entry["use"])
		if kind != "RSA" || algorithm != "RS256" || use != "sig" do continue
		kid, kid_ok := json_string(entry["kid"])
		n_text, n_ok := json_string(entry["n"])
		e_text, e_ok := json_string(entry["e"])
		if !kid_ok || len(kid) > 128 || !n_ok || !e_ok do return
		n, decoded_n := base64_url_decode(n_text, allocator)
		e, decoded_e := base64_url_decode(e_text, allocator)
		if !decoded_n || !decoded_e || len(n) < 256 || len(n) > 512 || n[0] == 0 do return
		if len(n) == 256 && n[0] & 0x80 == 0 do return
		if !rsa.public_key_set_bytes(&entries[count].public, n, e) do return
		for &previous in entries[:count] {
			if string(previous.id[:previous.id_len]) == kid do return
		}
		entries[count].id_len = copy(entries[count].id[:], kid)
		count += 1
	}
	if count == 0 do return
	cache.keys = entries
	cache.count = count
	cache.expires_at = now + 3600
	for &entry in entries[:count] {
		if string(entry.id[:entry.id_len]) == id do return entry.public, true
	}
	return
}

// Only Apple's fixed JWKS endpoint supplies verification keys. Token-provided
// URLs and embedded keys never affect trust, and unsigned tokens fail before I/O.
apple_identity :: proc(
	service: ^Service,
	call: Call,
	data: []byte,
	expected_nonce: string,
) -> (
	identity: Upstream_Identity,
	ok: bool,
) {
	config := service.config
	allocator := call.allocator

	if expected_nonce == "" || service.http.exchange == nil do return
	token, found := json_string_field(data, "id_token", allocator)
	if !found || len(token) > 16 * 1024 || strings.count(token, ".") != 2 do return
	first := strings.index_byte(token, '.')
	last := strings.last_index(token, ".")
	if first <= 0 || last <= first + 1 || last == len(token) - 1 || strings.contains(token, "=") do return
	header, header_ok := base64_url_decode(token[:first], allocator)
	if !header_ok do return
	metadata, metadata_ok := json_object(header, allocator)
	if !metadata_ok do return
	algorithm, _ := json_string(metadata["alg"])
	kid, kid_ok := json_string(metadata["kid"])
	if algorithm != "RS256" || !kid_ok do return
	signature, signature_ok := base64_url_decode(token[last + 1:], allocator)
	if !signature_ok do return
	key, key_ok := apple_key(service, call, kid, current_time(service))
	if !key_ok || !rsa.verify_pkcs1(&key, .SHA256, transmute([]byte)token[:last], signature) do return
	payload, payload_ok := base64_url_decode(token[first + 1:last], allocator)
	if !payload_ok do return
	claims, parsed := json_object(payload, allocator)
	if !parsed do return
	issuer, _ := json_string(claims["iss"])
	audience, _ := json_string(claims["aud"])
	nonce, _ := json_string(claims["nonce"])
	expires, expires_ok := json_i64(claims["exp"])
	issued, issued_ok := json_i64(claims["iat"])
	now := current_time(service)
	if issuer != "https://appleid.apple.com" ||
	   audience != config.providers[.Apple].client_id ||
	   !bytes_equal(nonce, expected_nonce) ||
	   !expires_ok ||
	   expires <= now ||
	   !issued_ok ||
	   issued > now + 60 ||
	   issued > expires {
		return
	}
	identity.subject, ok = json_string(claims["sub"])
	if !ok do return
	email, _ := json_string(claims["email"])
	verified, _ := json_bool(claims["email_verified"])
	if verified do identity.email, identity.verified = normalize_email(email, allocator)
	return
}
