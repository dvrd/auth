package auth_core

// User is the person. Account is that person's one login.
// Identity is one provider subject on the account. Session is a logged-in account.
Provider :: enum {
	Google,
	Apple,
	GitHub,
	Twitter,
}

Provider_Client :: struct {
	client_id:     string,
	client_secret: string,
}

// Tests pass a fake. Production passes https_exchange. data is client_data.
Client :: proc(
	data: rawptr,
	method, url, content_type, accept, authorization: string,
	body: []byte,
) -> (
	status: int,
	response: []byte,
	ok: bool,
)

Config :: struct {
	client_id:      string,
	redirect_uris:  [8]string,
	redirect_count: int,
	public_origin:  string,
	providers:      [Provider]Provider_Client,
	development:    bool,
	invalid:        bool,
	client:         Client,
	client_data:    rawptr,
	apple_keys:     Apple_Keys,
	limiter:        Rate_Limiter,
	mailer:         Mail_Client,
	mail_data:      rawptr,
}

provider_from_name :: proc(name: string) -> (provider: Provider, ok: bool) {
	switch name {
	case "google":
		return .Google, true
	case "apple":
		return .Apple, true
	case "github":
		return .GitHub, true
	case "twitter":
		return .Twitter, true
	}
	return
}

provider_name :: proc(provider: Provider) -> string {
	switch provider {
	case .Google:
		return "google"
	case .Apple:
		return "apple"
	case .GitHub:
		return "github"
	case .Twitter:
		return "twitter"
	}
	return ""
}
