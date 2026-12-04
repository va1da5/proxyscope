package security

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
)

// spaApp answers every unknown path with its index page (200), like a single-page app.
type spaApp struct {
	mu                sync.Mutex
	hits              map[string]int
	inFlight, maxSeen atomic.Int32
	total             atomic.Int32
	loggedOut         atomic.Bool
}

func (a *spaApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := a.inFlight.Add(1)
	defer a.inFlight.Add(-1)
	for m := a.maxSeen.Load(); n > m && !a.maxSeen.CompareAndSwap(m, n); m = a.maxSeen.Load() {
	}
	a.total.Add(1)
	time.Sleep(2 * time.Millisecond)
	a.mu.Lock()
	a.hits[r.URL.Path]++
	a.mu.Unlock()
	html := func(s string) { w.Header().Set("Content-Type", "text/html"); w.Write([]byte(s)) }
	switch r.URL.Path {
	case "/":
		html(`<a href="/about">About</a> <a href="/hidden-link?q=hello">x</a> <a href="https://elsewhere.example/x">out</a> <a href="/logout">Log out</a> <a href="/account/delete?id=1">Delete account</a>`)
	case "/logout", "/account/delete":
		a.loggedOut.Store(true) // the session (or the account) is gone
		html("<p>Bye</p>")
	case "/about":
		html("<h1>About us</h1><p>We sell shoes and boots to happy customers everywhere.</p>")
	case "/hidden-link":
		html("<p>Echo: " + r.URL.Query().Get("q") + "</p>")
	case "/app.js":
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte(`fetch("/api/v2/secret-report");const routes=[{path:"/users/:id"}];`))
	case "/api/v2/secret-report":
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"report":"q3","revenue":123456,"margin":"12%","regions":["north","south"]}`))
	case "/users/1":
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":1,"name":"alice","email":"alice@example.com","role":"admin"}`))
	case "/robots.txt":
		w.Write([]byte("User-agent: *\nDisallow: /private-area/\nSitemap: /sitemap-main.xml\n"))
	case "/sitemap-main.xml":
		w.Write([]byte(`<urlset><url><loc>` + "http://" + r.Host + `/from-sitemap</loc></url></urlset>`))
	case "/private-area/", "/private-area":
		html("<h1>Private area</h1><p>Internal tools and reports for staff members only.</p>")
	case "/from-sitemap":
		html("<h1>Sitemap page</h1><p>This page is only listed in the sitemap document.</p>")
	case "/backup.zip":
		w.Header().Set("Content-Type", "application/zip")
		w.Write([]byte("PK\x03\x04 pretend archive contents"))
	case "/admin/", "/admin":
		html("<h1>Admin</h1><p>Administration console: users, settings, audit log.</p>")
	case "/admin/config":
		html("<h1>Config</h1><p>Feature flags, SMTP relay and payment gateway keys.</p>")
	case "/custom-secret":
		html("<h1>Custom</h1><p>Only a project-specific wordlist knows about this page.</p>")
	default:
		html(`<!doctype html><div id="root"></div><script src="/app.js"></script>`)
	}
}

func discoveryCapture(base string) []*capture.Exchange {
	return []*capture.Exchange{
		ex{url: base + "/", status: 200, reqH: []string{"Cookie: sid=alice"}, respH: []string{"Content-Type: text/html"},
			body: `<a href="/about">About</a> <a href="/hidden-link?q=hello">x</a> <a href="https://elsewhere.example/x">out</a> <a href="/logout">Log out</a> <a href="/account/delete?id=1">Delete account</a>`}.build(),
		ex{url: base + "/app.js", status: 200, respH: []string{"Content-Type: application/javascript"},
			body: `fetch("/api/v2/secret-report");const routes=[{path:"/users/:id"},{path:"/sign-out"}];`}.build(),
	}
}

func TestDiscovery(t *testing.T) {
	app := &spaApp{hits: map[string]int{}}
	srv := httptest.NewServer(app)
	defer srv.Close()
	words := filepath.Join(t.TempDir(), "words.txt")
	os.WriteFile(words, []byte("# project paths\ncustom-secret\n"), 0o600)
	sess := capturedSession(t, discoveryCapture(srv.URL))
	set := ActiveSettings{Targets: []string{srv.URL}, RateLimit: 1000,
		Discovery: DiscoverySettings{Wordlist: words, Concurrency: 4}}
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()

	r := NewResult()
	if err := ActiveAll(t.Context(), sess, r, set, snd.Send); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{} // path → how
	xss := false
	for _, is := range r.Report(Settings{}).Issues {
		if is.Rule == "active-discovered-page" {
			found[is.Path] = is.Where
		}
		xss = xss || (is.Rule == "active-xss" && is.Path == "/hidden-link")
	}
	for p, how := range map[string]string{
		"/about": "link", "/hidden-link": "link", "/api/v2/secret-report": "JavaScript route", "/users/{id}": "JavaScript route",
		"/private-area/": "robots.txt", "/from-sitemap": "sitemap", "/backup.zip": "wordlist", "/admin": "wordlist",
		"/admin/config": "wordlist", "/custom-secret": "wordlist",
	} {
		if !strings.HasPrefix(found[p], how) {
			t.Errorf("%s: found via %q, want %s", p, found[p], how)
		}
	}
	for p := range found {
		if p == "/" || p == "/app.js" {
			t.Errorf("captured page %s reported as discovered", p)
		}
	}
	if _, both := found["/admin/"]; both && found["/admin"] != "" {
		t.Error("/admin and /admin/ reported as two pages")
	}
	if len(found) > 11 {
		t.Errorf("%d pages found: the catch-all page leaked through the not-found check: %v", len(found), found)
	}
	if app.loggedOut.Load() {
		t.Error("discovery or a probe requested /logout or /account/delete")
	}
	if !xss {
		t.Error("discovered page was not probed (XSS on /hidden-link)")
	}
	if app.maxSeen.Load() < 2 {
		t.Errorf("max parallel requests %d with concurrency 4", app.maxSeen.Load())
	}
	if !strings.Contains(strings.Join(r.ActiveFound, " "), "/from-sitemap") {
		t.Errorf("ActiveFound: %v", r.ActiveFound)
	}

	// Request limit: discovery stops and says so.
	app2 := &spaApp{hits: map[string]int{}}
	srv2 := httptest.NewServer(app2)
	defer srv2.Close()
	limit := 30
	set2 := ActiveSettings{Targets: []string{srv2.URL}, RateLimit: 1000, Concurrency: 1, Discovery: DiscoverySettings{Sources: []string{"wordlist"}, MaxRequests: &limit, Concurrency: 1}}
	r2 := NewResult()
	if err := ActiveAll(t.Context(), capturedSession(t, discoveryCapture(srv2.URL)), r2, set2, snd.Send); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r2.DiscoveryNotes, " "), "stopped at the limit of 30") {
		t.Errorf("limit note missing: %v", r2.DiscoveryNotes)
	}
	if app2.maxSeen.Load() != 1 {
		t.Errorf("concurrency 1 ran %d requests in parallel", app2.maxSeen.Load())
	}
}

func TestDiscoverySettingsValidate(t *testing.T) {
	neg := -1
	for _, d := range []DiscoverySettings{{Sources: []string{"spider"}}, {Depth: 11}, {MaxRequests: &neg}, {Concurrency: 33}, {DelayMs: -5}} {
		if (Settings{Active: ActiveSettings{Discovery: d}}).Validate() == nil {
			t.Errorf("accepted %+v", d)
		}
	}
	if got := (DiscoverySettings{}).sources(); len(got) != 4 {
		t.Errorf("default sources: %v", got)
	}
	if got := (DiscoverySettings{Sources: []string{}}).sources(); len(got) != 0 {
		t.Errorf("explicit empty sources must turn discovery off: %v", got)
	}
}
