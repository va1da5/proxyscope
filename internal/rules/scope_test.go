package rules

import (
	"net/url"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNormalizeScope(t *testing.T) {
	sc, err := NormalizeScope(Scope{
		Include: []string{" HTTPS://API.Example.com/v1 ", "*.Example.org/", "wss://chat.example.com", "api.example.com:8443/Path?x=1", "https://api.example.com/v1"},
		Exclude: []string{"[::1]:8080/health", "example.com?q"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantInc := []string{"https://api.example.com/v1", "*.example.org", "https://chat.example.com", "api.example.com:8443/Path?x=1"}
	wantExc := []string{"[::1]:8080/health", "example.com/?q"}
	if !reflect.DeepEqual(sc.Include, wantInc) || !reflect.DeepEqual(sc.Exclude, wantExc) {
		t.Fatalf("got %+v", sc)
	}
	for _, bad := range []string{"ftp://x.com", "*.", "ex*ample.com", "a b.com", "example.com:99999", "*.10.0.0.1", "[::1/x", "user@host.com"} {
		if _, err := NormalizeScope(Scope{Include: []string{bad}}); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestInScope(t *testing.T) {
	s, err := Load("", LoadOptions{Scope: &Scope{
		Include: []string{"https://api.example.com/v1", "*.example.org", "localhost:3000"},
		Exclude: []string{"api.example.com/v1/health", "cdn.example.org"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"https://api.example.com/v1/users":   true,
		"https://API.example.com:443/v1":     true,
		"http://api.example.com/v1/users":    false, // scheme pinned to https
		"https://api.example.com/v2/users":   false,
		"https://api.example.com/v1/health":  false, // excluded
		"https://api.example.com/v1/healthz": false, // prefix, not segment
		"https://example.org/":               true,  // *. includes apex
		"http://deep.sub.example.org/x?y=1":  true,
		"https://cdn.example.org/lib.js":     false, // whole host excluded
		"https://notexample.org/":            false,
		"http://localhost:3000/app":          true,
		"http://localhost:3001/app":          false,
		"wss://api.example.com/v1/socket":    true,
		"https://other.com/":                 false,
	}
	for raw, want := range cases {
		if got := s.InScope(mustURL(t, raw)); got != want {
			t.Errorf("InScope(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestHostMayBeInScope(t *testing.T) {
	s, _ := Load("", LoadOptions{Scope: &Scope{
		Include: []string{"*.example.com", "plain.test:8080"},
		Exclude: []string{"static.example.com", "api.example.com/internal"},
	}})
	cases := []struct {
		scheme, host, port string
		want               bool
	}{
		{"https", "www.example.com", "443", true},
		{"https", "static.example.com", "443", false}, // whole host excluded -> tunnel
		{"https", "api.example.com", "443", true},     // only a path is excluded
		{"https", "google.com", "443", false},
		{"http", "plain.test", "8080", true},
		{"https", "plain.test", "443", false},
	}
	for _, c := range cases {
		if got := s.HostMayBeInScope(c.scheme, c.host, c.port); got != c.want {
			t.Errorf("HostMayBeInScope(%s %s %s) = %v, want %v", c.scheme, c.host, c.port, got, c.want)
		}
	}
}

func TestEmptyScopeIncludesEverything(t *testing.T) {
	s, _ := Load("", LoadOptions{})
	if !s.InScope(mustURL(t, "https://anything.com/x")) || !s.HostMayBeInScope("https", "x.com", "443") || s.ScopeActive() {
		t.Fatal("empty scope must include everything")
	}
	var nilStore *Store
	if !nilStore.InScope(mustURL(t, "https://a.com")) {
		t.Fatal("nil store must include everything")
	}
	// Exclude-only scope.
	s.SetScope(Scope{Exclude: []string{"*.telemetry.com"}})
	if s.InScope(mustURL(t, "https://x.telemetry.com/p")) || !s.InScope(mustURL(t, "https://app.com/")) {
		t.Fatal("exclude-only scope")
	}
}

func TestSummaryInScope(t *testing.T) {
	s, _ := Load("", LoadOptions{Scope: &Scope{Include: []string{"example.com/api"}}})
	if !s.SummaryInScope("http", "https://example.com/api/x") || s.SummaryInScope("http", "https://example.com/web") {
		t.Fatal("http summary")
	}
	if !s.SummaryInScope("tunnel", "example.com:443") || s.SummaryInScope("tunnel", "other.com:443") {
		t.Fatal("tunnel summary")
	}
}

func TestScopePersistenceWithCaptureRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, _ := Load(path, LoadOptions{})
	s.Set(CaptureRules{IgnoreMime: []string{"image/*"}})
	s.SetScope(Scope{Include: []string{"example.com"}})
	s2, err := Load(path, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.Get().IgnoreMime) != 1 || len(s2.Scope().Include) != 1 {
		t.Fatalf("both settings must persist: %+v %+v", s2.Get(), s2.Scope())
	}
	ok, err := TestScope(Scope{Include: []string{"example.com/a"}}, "example.com/a/b")
	if err != nil || !ok {
		t.Fatalf("TestScope: %v %v", ok, err)
	}
}
