package analytics

import (
	"fmt"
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
	r := buildFrom(items, "", load)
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
	r := buildFrom(items, "", load)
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

// hitsOf fingerprints one exchange, as "Category:Name" → hit; direct evidence wins over implied.
func hitsOf(ex *capture.Exchange) map[string]Hit {
	ex.HasResponse = true
	hits, _, _ := techHits(ex)
	got := map[string]Hit{}
	for _, h := range hits {
		if old, ok := got[h.Cat+":"+h.Name]; !ok || old.Implied || old.Ver == "" && !h.Implied {
			got[h.Cat+":"+h.Name] = h
		}
	}
	return got
}

func msg(ct, body string, kv ...string) capture.Message {
	m := capture.Message{Headers: []capture.Header{{Name: "Content-Type", Value: ct}}, Body: []byte(body)}
	for i := 0; i < len(kv); i += 2 {
		m.Headers = append(m.Headers, capture.Header{Name: kv[i], Value: kv[i+1]})
	}
	return m
}

func TestSignatures(t *testing.T) {
	const js, json, html = "application/javascript", "application/json", "text/html"
	for _, c := range []struct {
		name     string
		url      string
		status   int
		req, res capture.Message
		tags     []string
		want     []string // "Category:Name[@version]", "~" prefix = implied
		not      []string
	}{
		{name: "graphql request", req: msg(json, `{"operationName":"Me","query":"query Me($id: ID!) {\n me { id } }"}`), want: []string{"API:GraphQL"}},
		{name: "search is not graphql", req: msg(json, `{"query":"query optimizer"}`), not: []string{"API:GraphQL"}},
		{name: "grpc-web", res: msg("application/grpc-web+proto", ""), want: []string{"API:gRPC-Web"}, not: []string{"API:gRPC"}},
		{name: "bundle", res: msg(js, `/*! jQuery v3.6.0 */ var x={reconcilerVersion:"18.2.0-next-9e3b772b8"};self.webpackChunk=[]`),
			want: []string{"JS library:jQuery@3.6.0", "JS library:React@18.2.0", "Build tool:webpack"}},
		{name: "html rules skip scripts", res: msg(js, `"/wp-content/x"`), not: []string{"CMS:WordPress"}},
		{name: "jetty version", res: msg(html, "", "Server", "Jetty(9.4.43.v20210629)"), want: []string{"App server:Jetty@9.4.43"}},
		{name: "hidden server", res: msg(html, "<hr><center>nginx/1.18.0</center>"), want: []string{"Web server:Nginx@1.18.0"}},
		{name: "all generators", res: msg(html, `<meta name="generator" content="WordPress 6.4.2"><meta name="generator" content="Elementor 3.18.3; features: x"><link href="/wp-content/plugins/contact-form-7/style.css?ver=6.4.2">`),
			want: []string{"CMS:WordPress@6.4.2", "CMS plugin:Elementor@3.18.3", "CMS plugin:contact-form-7 (plugin)"}},
		{name: "sent cookie is a hint", req: msg("", "", "Cookie", "a=1; PHPSESSID=x"), want: []string{"~Language:PHP"}},
		{name: "csp is a hint", res: msg(html, `<a href="https://js.stripe.com">`, "Content-Security-Policy", "script-src 'self' https://js.stripe.com:443 *.hotjar.com; report-uri https://o1.ingest.sentry.io/api"),
			want: []string{"~Payments:Stripe", "~Analytics:Hotjar", "~Monitoring:Sentry"}},
		{name: "loaded service", res: msg(html, `<script async src="//js.stripe.com/v3/">`), want: []string{"Payments:Stripe"}},
		{name: "path", url: "https://a.com/index.php?x=1", status: 200, want: []string{"Language:PHP"}},
		{name: "missing path", url: "https://a.com/index.php", status: 404, not: []string{"Language:PHP"}},
		{name: "probed path", url: "https://a.com/index.php", status: 200, tags: []string{"probe"}, not: []string{"Language:PHP"}},
		{name: "spring", res: msg(json, `{"timestamp":"2026-01-01T00:00:00Z","status":404,"error":"Not Found","path":"/x"}`), want: []string{"Framework:Spring Boot", "~Language:Java"}},
		{name: "elasticsearch", res: msg(json, `{"version" : {"number" : "8.11.1"}, "tagline" : "You Know, for Search"}`), want: []string{"Database:Elasticsearch@8.11.1"}},
		{name: "feed", res: msg("application/rss+xml", `<generator>https://wordpress.org/?v=6.4.2</generator>`), want: []string{"CMS:WordPress@6.4.2"}},
	} {
		ex := &capture.Exchange{ID: 1, Tags: c.tags, Request: capture.Request{URL: c.url, Message: c.req}, Response: capture.Response{Status: c.status, Message: c.res}}
		got := hitsOf(ex)
		for _, w := range c.want {
			w, implied := strings.CutPrefix(w, "~")
			k, ver, _ := strings.Cut(w, "@")
			if h, ok := got[k]; !ok || h.Implied != implied || h.Ver != ver {
				t.Errorf("%s: want %s (implied %v), got %+v", c.name, w, implied, got)
			}
		}
		for _, k := range c.not {
			if h, ok := got[k]; ok {
				t.Errorf("%s: unexpected %+v", c.name, h)
			}
		}
	}
	v := hitsOf(&capture.Exchange{Request: capture.Request{Message: msg("", "", "X-Vault-Token", "hvs.supersecretvalue")}})["DevOps:HashiCorp Vault"]
	if v.Name == "" || strings.Contains(v.Evidence, "supersecret") {
		t.Errorf("vault token: %+v", v)
	}
}

func TestServiceCreditedToApp(t *testing.T) {
	credited := func(url string, headers ...string) bool {
		items := []capture.Summary{{ID: 1, Kind: "http", Host: hostname(strings.Split(url, "/")[2]), Status: 200}, {ID: 2, Kind: "http", Host: "app.com", Status: 200}}
		r := buildFrom(items, "", func(id uint64) (*capture.Exchange, error) {
			ex := &capture.Exchange{HasResponse: true, Response: capture.Response{Status: 200}}
			if id == 1 {
				ex.Request = capture.Request{URL: url, Message: msg("", "", headers...)}
			}
			return ex, nil
		})
		for _, h := range r.Tech {
			if h.Host == "app.com" && len(h.Tech) == 1 {
				return true
			}
		}
		return false
	}
	if !credited("https://api.stripe.com/v1/tokens", "Origin", "https://app.com", "Sec-Fetch-Dest", "empty") {
		t.Error("API call not credited")
	}
	if credited("https://sentry.io/welcome/", "Referer", "https://app.com/", "Sec-Fetch-Dest", "document") {
		t.Error("a followed link was credited")
	}
	if !credited("https://dev-abc.us.auth0.com/authorize", "Referer", "https://app.com/", "Sec-Fetch-Dest", "document") {
		t.Error("sign-in page not credited")
	}
}

func TestEvidenceHidesSecretsAroundMatch(t *testing.T) {
	for _, ex := range []*capture.Exchange{
		{Request: capture.Request{Message: msg("application/json", `{"query":"mutation { login(password: \"hunter2\") { id } }"}`)}},
		{Response: capture.Response{Message: msg("application/json", `{"data":{"login":{"apiToken":"hunter2","__typename":"Auth"}}}`)}},
	} {
		if h := hitsOf(ex)["API:GraphQL"]; h.Name == "" || strings.Contains(h.Evidence, "hunter2") {
			t.Errorf("evidence %q", h.Evidence)
		}
	}
}

func TestWPPluginLimit(t *testing.T) {
	var b strings.Builder
	for i := range maxWPPlugins + 50 {
		fmt.Fprintf(&b, "/wp-content/plugins/p%d/x.js ", i)
	}
	n := 0
	for k := range hitsOf(&capture.Exchange{Response: capture.Response{Message: msg("text/html", b.String())}}) {
		if strings.HasPrefix(k, "CMS plugin:") {
			n++
		}
	}
	if n != maxWPPlugins {
		t.Errorf("%d plugins listed, want %d", n, maxWPPlugins)
	}
}

// A keyword the pattern does not need would hide matches.
func TestRuleKeywords(t *testing.T) {
	for _, r := range rules {
		if r.kw != "" && !strings.Contains(r.re.String(), r.kw) {
			t.Errorf("%s: keyword %q is not in %s", r.name, r.kw, r.re)
		}
	}
	for _, body := range []string{`<a hx-get="/x">`, `<div data-hx-target="#a">`, `<div wire:id="a">`, `<html q:container="paused">`,
		`<div data-phx-main>`, `<div id=a x-data="{}">`, "Error\n at f (/app/node_modules/express/lib/router.js:1:2)"} {
		if len(hitsOf(&capture.Exchange{Response: capture.Response{Message: msg("text/html", body)}})) == 0 {
			t.Errorf("nothing found in %s", body)
		}
	}
}
