package dispatcher

import "testing"

func TestLoggedPath(t *testing.T) {
	for _, c := range []struct{ pattern, path, want string }{
		{"/auth/login", "/auth/login", "/auth/login"},
		{"/records/:id/fees", "/records/8f2c/fees", "/records/:id/fees"},
		{"/open/:token", "/open/abc", "/open/:token"},
		{"/panel/*", "/panel", "/panel"},
		{"/panel/*", "/panel/", "/panel/"},
		{"/panel/*", "/panel/fees/late-list", "/panel/fees/late-list"},
		{"/panel/*", "/panel/static/app.build.css", "/panel/static/app.build.css"},
		{"/panel/*", "/panel/people/7f3a9c/edit", "/panel/people/:x/edit"},
		{"/panel/*", "/panel/someone@example.com", "/panel/:x"},
		{"/panel/*", "/panel/01000000000/", "/panel/:x/"},
		{"/panel/*", "/panel/নাম", "/panel/:x"},
		{"/panel/*", "/panel/Zm9vYmFy", "/panel/:x"},
		{"/panel/*", "/panel/abcdefghijklmnopqrstuvwx", "/panel/abcdefghijklmnopqrstuvwx"},
		{"/panel/*", "/panel/abcdefghijklmnopqrstuvwxy", "/panel/:x"},
	} {
		if got := loggedPath(c.pattern, c.path); got != c.want {
			t.Errorf("loggedPath(%q, %q) = %q, want %q", c.pattern, c.path, got, c.want)
		}
	}
}
