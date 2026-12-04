package analytics

import (
	"context"
	"strings"
	"testing"

	"proxyscope/internal/capture"
)

func TestFingerprint(t *testing.T) {
	resp := map[uint64]capture.Response{
		1: {Status: 200, Message: capture.Message{
			Headers: []capture.Header{
				{Name: "Server", Value: "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"},
				{Name: "X-Powered-By", Value: "PHP/7.4.3-4ubuntu2.19"},
				{Name: "Set-Cookie", Value: "laravel_session=abc; path=/"},
				{Name: "CF-Ray", Value: "8a1b-AMS"},
				{Name: "Content-Type", Value: "text/html; charset=utf-8"},
			},
			Body: []byte(`<html><head><meta name="generator" content="WordPress 6.4.2"><script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script></head></html>`),
		}},
		2: {Status: 200, Message: capture.Message{Headers: []capture.Header{{Name: "Server", Value: "Google Frontend"}}}},
	}
	load := func(id uint64) (*capture.Exchange, error) {
		return &capture.Exchange{ID: id, HasResponse: true, Response: resp[id]}, nil
	}
	items := []capture.Summary{
		{ID: 1, Kind: "http", Host: "a.com", Status: 200, ContentType: "text/html"},
		{ID: 2, Kind: "http", Host: "b.com", Status: 200},
	}
	r := Build(context.Background(), items, "", 0, load)
	if len(r.Tech) != 2 {
		t.Fatalf("tech: %+v", r.Tech)
	}
	got := map[string]Tech{}
	for _, x := range r.Tech[0].Tech {
		got[x.Category+":"+x.Name] = x
	}
	for k, ver := range map[string]string{
		"Web server:Apache HTTP Server": "2.4.41", "OS:Ubuntu": "", "Library:OpenSSL": "1.1.1f",
		"Language:PHP": "7.4.3-4ubuntu2.19", "Framework:Laravel": "", "CDN:Cloudflare": "",
		"CMS:WordPress": "6.4.2", "JS library:jQuery": "3.7.1",
	} {
		x, ok := got[k]
		if !ok {
			t.Errorf("missing %s in %+v", k, r.Tech[0].Tech)
			continue
		}
		if ver != "" && (len(x.Versions) != 1 || x.Versions[0] != ver) {
			t.Errorf("%s versions %v, want %s", k, x.Versions, ver)
		}
		if x.Implied || x.ID != 1 || x.Count != 1 {
			t.Errorf("%s: %+v", k, x)
		}
	}
	if b := r.Tech[1].Tech; len(b) != 1 || b[0].Name != "Google Frontend" || b[0].Category != "Web server" {
		t.Errorf("b.com: %+v", b)
	}
}

func TestFingerprintAuth(t *testing.T) {
	const jwt = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2Rldi1hYmMudXMuYXV0aDAuY29tLyJ9.c2ln"
	const none = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
	ex := map[uint64]*capture.Exchange{
		1: {Request: capture.Request{URL: "https://app.com/api/me?api_key=supersecretvalue", Message: capture.Message{Headers: []capture.Header{
			{Name: "Authorization", Value: "Bearer " + jwt},
			{Name: "Cookie", Value: "session=" + none + "; XSRF-TOKEN=abc"},
		}}}, Response: capture.Response{Status: 200, Message: capture.Message{Headers: []capture.Header{{Name: "Content-Type", Value: "application/json"}}}}},
		2: {Request: capture.Request{URL: "http://app.com/admin", Message: capture.Message{Headers: []capture.Header{{Name: "Authorization", Value: "Basic dXNlcjpwYXNz"}}}},
			Response: capture.Response{Status: 401, Message: capture.Message{Headers: []capture.Header{{Name: "WWW-Authenticate", Value: `Basic realm="admin"`}}}}},
		3: {Request: capture.Request{URL: "https://dev-abc.us.auth0.com/authorize?response_type=code&client_id=x&scope=openid%20email&code_challenge=y&code_challenge_method=S256",
			Message: capture.Message{Headers: []capture.Header{{Name: "Referer", Value: "https://app.com/login"}}}},
			Response: capture.Response{Status: 302}},
		4: {Request: capture.Request{URL: "https://app.com/oauth/token", Message: capture.Message{
			Headers: []capture.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}, Body: []byte("grant_type=authorization_code&code=z")}},
			Response: capture.Response{Status: 200, Message: capture.Message{Headers: []capture.Header{{Name: "Content-Type", Value: "application/json"}},
				Body: []byte(`{"access_token":"x","id_token":"` + jwt + `","token_type":"Bearer"}`)}}},
	}
	load := func(id uint64) (*capture.Exchange, error) {
		e := ex[id]
		e.ID, e.HasResponse = id, true
		return e, nil
	}
	items := []capture.Summary{
		{ID: 1, Kind: "http", Host: "app.com", Path: "/api/me", Status: 200},
		{ID: 2, Kind: "http", Host: "app.com", Path: "/admin", Status: 401},
		{ID: 3, Kind: "http", Host: "dev-abc.us.auth0.com", Path: "/authorize", Status: 302},
		{ID: 4, Kind: "http", Host: "app.com", Path: "/oauth/token", Status: 200},
	}
	r := Build(context.Background(), items, "", 0, load)
	got := map[string]map[string]Tech{}
	for _, h := range r.Tech {
		got[h.Host] = map[string]Tech{}
		for _, x := range h.Tech {
			got[h.Host][x.Category+":"+x.Name] = x
		}
	}
	for host, want := range map[string][]string{
		"app.com": {"Auth:JWT", "Auth:Bearer auth", "Auth warning:Unsigned JWT (alg none)", "Auth warning:Credentials in URL",
			"Auth:CSRF token", "Auth:HTTP Basic", "Auth warning:Basic auth over plain HTTP", "Auth:OAuth 2.0", "Auth:OpenID Connect",
			"Identity provider:Auth0"},
		"dev-abc.us.auth0.com": {"Identity provider:Auth0", "Auth:OpenID Connect", "Auth:OAuth 2.0 PKCE"},
	} {
		for _, k := range want {
			if _, ok := got[host][k]; !ok {
				t.Errorf("%s: missing %s in %v", host, k, got[host])
			}
		}
	}
	if j := got["app.com"]["Auth:JWT"]; len(j.Versions) != 2 || j.Versions[0] != "RS256" || j.Versions[1] != "none" {
		t.Errorf("jwt algs: %+v", j)
	}
	for _, x := range got["app.com"] {
		if strings.Contains(x.Evidence, "supersecretvalue") || strings.Contains(x.Evidence, "dXNlcjpwYXNz") {
			t.Errorf("secret leaked in evidence: %s", x.Evidence)
		}
	}
}
