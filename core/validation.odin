package auth_core
authorize_key :: proc(key: string) -> bool {
	switch key {
	case "response_type",
	     "client_id",
	     "redirect_uri",
	     "state",
	     "code_challenge",
	     "code_challenge_method",
	     "provider",
	     "scope":
		return true
	}
	return false
}

redirect_allowed :: proc(config: ^Config, uri: string) -> bool {
	if !header_safe(uri) do return false
	for index in 0 ..< config.redirect_count {
		if config.redirect_uris[index] == uri do return true
	}
	return false
}

provider_ready :: proc(config: ^Config, name: string) -> (provider: Provider, ok: bool) {
	found, known := provider_from_name(name)
	if !known || config.providers[found].client_id == "" do return
	provider = found
	ok = true
	return
}

state_ok_value :: proc(value: string) -> bool {
	return len(value) >= 1 && len(value) <= 512 && header_safe(value)
}

challenge_ok_value :: proc(value: string) -> bool {
	if len(value) != 43 do return false
	for index in 0 ..< len(value) {
		character := value[index]
		valid :=
			(character >= 'A' && character <= 'Z') ||
			(character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '_'
		if !valid do return false
	}
	return true
}

header_safe :: proc(value: string) -> bool {
	if value == "" do return false
	for character in value {
		if character < ' ' || character >= 127 do return false
	}
	return true
}
