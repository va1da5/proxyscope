package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestStartsDisabledAndPersistsFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intercept.json")
	m, _ := New(path)
	if _, err := m.SetSettings(Settings{Enabled: true, URLMatch: "/api/", Methods: []string{" post "}, TimeoutSec: 60}); err != nil {
		t.Fatal(err)
	}
	m2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	s := m2.Settings()
	if s.Enabled {
		t.Fatal("interception must always start disabled")
	}
	if s.URLMatch != "/api/" || len(s.Methods) != 1 || s.Methods[0] != "POST" || s.TimeoutSec != 60 {
		t.Fatalf("filters not persisted: %+v", s)
	}
	if _, err := m.SetSettings(Settings{URLMatch: "/[/"}); err == nil {
		t.Fatal("invalid regex must be rejected")
	}
}

func TestMatches(t *testing.T) {
	m, _ := New("")
	m.SetSettings(Settings{Enabled: true, SkipStatic: true, URLMatch: "/\\/v\\d+\\//i"})
	cases := map[string]bool{
		"http://a.test/V1/users":   true,
		"http://a.test/web/users":  false,
		"http://a.test/v2/app.css": false, // static
	}
	for u, want := range cases {
		r := httptest.NewRequest("GET", u, nil)
		if got := m.Matches(r, u); got != want {
			t.Errorf("Matches(%s) = %v, want %v", u, got, want)
		}
	}
	r := httptest.NewRequest("GET", "http://a.test/v1/logo", nil)
	r.Header.Set("Sec-Fetch-Dest", "image")
	if m.Matches(r, r.URL.String()) {
		t.Error("Sec-Fetch-Dest image should count as static")
	}
}

func TestParseHeadsAndEdited(t *testing.T) {
	p, err := ParseRequestHead("POST http://x.test/a?b HTTP/1.1\r\nHost: v.test\nX-A:  1 \n")
	if err != nil || p.Method != "POST" || p.Target != "http://x.test/a?b" || p.Host != "v.test" || p.Header.Get("X-A") != "1" || p.Header.Get("Host") != "" {
		t.Fatalf("request head: %+v %v", p, err)
	}
	for _, bad := range []string{"GET", "GET x HTTP/1.1", "G\x01T / HTTP/1.1", "GET / HTTP/1.1\nno colon", "GET / HTTP/1.1\nBad Name: v"} {
		if _, err := ParseRequestHead(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	r, err := ParseResponseHead("HTTP/1.1 404 Not Found\nX: y")
	if err != nil || r.Status != 404 || r.StatusText != "Not Found" {
		t.Fatalf("response head: %+v %v", r, err)
	}
	if _, err := ParseResponseHead("HTTP/1.1 abc"); err == nil {
		t.Error("bad status must be rejected")
	}
	orig := &Message{Head: "GET / HTTP/1.1\nHost: a", Body: "x"}
	if (Decision{Head: "GET / HTTP/1.1\r\nHost: a\n", Body: "x"}).Edited(orig) {
		t.Error("line-ending/trailing-newline differences are not edits")
	}
	if !(Decision{Head: orig.Head, Body: "y"}).Edited(orig) {
		t.Error("body change is an edit")
	}
	bin := &Message{Head: "GET / HTTP/1.1", Binary: true}
	if (Decision{Head: bin.Head, KeepBody: true}).Edited(bin) {
		t.Error("keeping a binary body is not an edit")
	}
}

func TestHoldDecideAndTimeout(t *testing.T) {
	m, _ := New("")
	m.SetSettings(Settings{Enabled: true, TimeoutSec: 1})
	done := make(chan Decision)
	go func() {
		done <- m.Hold(context.Background(), &Item{Phase: PhaseRequest, Method: "GET", URL: "http://a/"})
	}()
	for len(m.List()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	id := m.List()[0].ID
	if err := m.Decide(id, Decision{Action: "forward", InterceptResponse: true}); err != nil {
		t.Fatal(err)
	}
	if d := <-done; !d.InterceptResponse || d.Reason != "" {
		t.Fatalf("decision: %+v", d)
	}
	if err := m.Decide(id, Decision{Action: "forward"}); err != ErrNotFound {
		t.Fatal("deciding twice must fail")
	}
	start := time.Now()
	d := m.Hold(context.Background(), &Item{Phase: PhaseRequest})
	if d.Reason != "timeout" || d.Action != "forward" || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("timeout: %+v after %s", d, time.Since(start))
	}
}

// Regression: a fresh manager's settings must encode methods as [] (the UI
// calls methods.join and crashed on null).
func TestFreshSettingsJSON(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "missing.json")} {
		m, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(m.Settings())
		if !strings.Contains(string(b), `"methods":[]`) {
			t.Fatalf("fresh settings JSON: %s", b)
		}
	}
}
