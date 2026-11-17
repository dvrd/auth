package auth_core
import "core:strings"
import "core:testing"

@(test)
provider_table_names_round_trip_and_endpoints_are_complete :: proc(t: ^testing.T) {
	for endpoint, provider in PROVIDERS {
		found, known := provider_from_name(endpoint.name)
		testing.expect(t, known && found == provider)
		testing.expect(t, endpoint.name != "" && endpoint.scope != "")
		testing.expect(t, !strings.contains(endpoint.authorize_host, "://"), "authorize host is scheme-less")
		testing.expect(t, strings.has_prefix(endpoint.token_url, "https://"))
	}

	_, known := provider_from_name("")
	testing.expect(t, !known)
	_, known = provider_from_name("Google")
	testing.expect(t, !known, "names are matched exactly")
	testing.expect_value(t, PROVIDERS[.Apple].scope, "name email")
	testing.expect_value(t, PROVIDERS[.Google].token_url, "https://oauth2.googleapis.com/token")
}
