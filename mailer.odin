package auth

import "core:fmt"

// The application supplies delivery through a future external service.
// A nil adapter disables email requests without blocking other auth flows.
Mail_Client :: proc(data: rawptr, recipient, subject, body: string) -> bool

mail_ready :: proc(config: ^Config) -> bool {
	return config != nil && config.mailer != nil
}

deliver_mail :: proc(config: ^Config, recipient, subject, body: string) -> bool {
	if !mail_ready(config) do return false
	return config.mailer(config.mail_data, recipient, subject, body)
}

send_account_link :: proc(config: ^Config, email, purpose, token: string) -> bool {
	path, action := "", ""
	switch purpose {
	case "verify":
		path, action = "/verifyEmail", "Verify your email"
	case "magic":
		path, action = "/magicLink", "Log in"
	case "reset":
		path, action = "/resetPassword", "Reset your password"
	case "email_change":
		path, action = "/confirmEmail", "Confirm your new email"
	case:
		return false
	}
	// Fragments are never sent to the web server or included in HTTP Referer.
	link := fmt.tprintf("%s%s#token=%s", config.public_origin, path, token)
	body := fmt.tprintf(
		"%s\n\n%s\n\nThis link can be used once. If you didn't request it, you can ignore this email.\n",
		action,
		link,
	)
	return deliver_mail(config, email, action, body)
}
