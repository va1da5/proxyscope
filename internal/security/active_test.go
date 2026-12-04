package security

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/store"
)

// vulnApp is a deliberately vulnerable web app: one handler per active rule.
type vulnApp struct {
	expired atomic.Bool // every authenticated request gets 401 (session ended)
	posts   atomic.Int32
	mu      sync.Mutex
	paths   []string
	fresh   map[string]bool // raw queries seen with the refreshed cookie
}

func (a *vulnApp) user(r *http.Request) string {
	if a.expired.Load() {
		if c, _ := r.Cookie("sid"); c != nil && c.Value == "fresh" {
			return "alice"
		}
		return ""
	}
	if c, _ := r.Cookie("sid"); c != nil && (c.Value == "alice" || c.Value == "bob") {
		return c.Value
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		parts := strings.Split(tok, ".")
		if len(parts) == 3 { // signature never checked, alg none accepted
			var claims struct{ Sub string }
			b, _ := base64.RawURLEncoding.DecodeString(parts[1])
			if json.Unmarshal(b, &claims) == nil && claims.Sub != "" {
				return claims.Sub
			}
		}
	}
	return ""
}

func (a *vulnApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.paths = append(a.paths, r.Method+" "+r.URL.Path)
	if c, _ := r.Cookie("sid"); c != nil && c.Value == "fresh" && a.fresh != nil {
		for k := range r.URL.Query() {
			if strings.HasPrefix(k, "page") {
				a.fresh["page="+r.URL.Query().Get(k)] = true
			}
		}
	}
	a.mu.Unlock()
	if r.Method == http.MethodPost {
		a.posts.Add(1)
	}
	q := r.URL.Query()
	html := func(s string) { w.Header().Set("Content-Type", "text/html"); fmt.Fprint(w, s) }
	switch r.URL.Path {
	case "/api/orders/1": // IDOR: any logged-in user sees alice's order; CORS echoes any origin
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if a.user(r) == "" {
			http.Error(w, "login required", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"order":1,"owner":"alice","items":["laptop","mouse"],"address":"1 Main St, Springfield","total":1299.00}`)
	case "/api/me": // correct: each user sees their own data
		u := a.user(r)
		if u == "" {
			http.Error(w, "login required", 401)
			return
		}
		fmt.Fprintf(w, `{"user":%q,"email":"%s@example.com","plan":"pro","settings":{"theme":"dark"}}`, u, u)
	case "/api/keyed": // authenticates by API key only; the cookie is incidental
		if r.Header.Get("X-Api-Key") != "alice-key" {
			http.Error(w, "api key required", 401)
			return
		}
		fmt.Fprint(w, `{"owner":"alice","invoices":[101,102,103],"balance":"42.00 EUR"}`)
	case "/account/report": // forgot the auth check
		html("<html><h1>Quarterly report</h1><p>Revenue grew by twelve percent in the third quarter.</p></html>")
	case "/search":
		html("<p>Results for " + q.Get("q") + "</p>")
	case "/item":
		if strings.ContainsAny(q.Get("id"), `'"`) {
			http.Error(w, "You have an error in your SQL syntax; check the manual", 500)
			return
		}
		html("<p>item</p>")
	case "/greet":
		html("<p>Hello " + strings.ReplaceAll(q.Get("name"), "{{1337*1337}}", "1787569") + "</p>")
	case "/file":
		if strings.Contains(q.Get("path"), "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		fmt.Fprint(w, "file")
	case "/ping":
		fmt.Fprint(w, strings.ReplaceAll(q.Get("host"), "echo psx$((7*191))psx", "psx1337psx"))
	case "/go":
		http.Redirect(w, r, q.Get("next"), http.StatusFound)
	case "/lang": // writes the value into a header unfiltered (Go's server would sanitise it, so write raw)
		conn, buf, _ := w.(http.Hijacker).Hijack()
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Language: %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", q.Get("l"))
		buf.Flush()
		conn.Close()
	case "/reset":
		html(`<a href="https://` + cmpOr(r.Header.Get("X-Forwarded-Host"), r.Host) + `/reset?token=1">reset</a>`)
	case "/graphql": // introspection on; the user resolver builds SQL from its argument
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(req.Query, "__schema"):
			fmt.Fprint(w, gqlIntrospection)
		case strings.Contains(fmt.Sprint(req.Variables["name"]), "'"):
			fmt.Fprint(w, `{"errors":[{"message":"SQLSTATE[42000]: You have an error in your SQL syntax"}]}`)
		default:
			fmt.Fprint(w, `{"data":{"user":{"id":"1","name":"alice","email":"alice@example.com"}}}`)
		}
	case "/.env":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "DB_PASSWORD=hunter2\n")
	case "/away": // redirects off-target: must never be followed
		http.Redirect(w, r, q.Get("to"), http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

// capturedSession records exchanges as if browsed through the proxy.
func capturedSession(t *testing.T, exs []*capture.Exchange) *store.Session {
	mgr, err := store.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	rec, err := store.NewRecorder(mgr, store.NewHub(), 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	for _, x := range exs {
		x.ID = rec.NextID()
		rec.Submit(x)
	}
	sess := mgr.Live()
	for deadline := time.Now().Add(5 * time.Second); sess.Count() < len(exs); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("capture not committed")
		}
	}
	return sess
}

func jwtFor(sub string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"sub":"`+sub+`"}`)) + ".c2lnbmF0dXJl"
}

func appCapture(base, outside string) []*capture.Exchange {
	alice := []string{"Cookie: sid=alice"}
	return []*capture.Exchange{
		ex{url: base + "/api/orders/1", reqH: alice, status: 200, respH: []string{"Content-Type: application/json"}}.build(),
		ex{url: base + "/api/me", reqH: alice, status: 200}.build(),
		ex{url: base + "/api/orders/1?view=full", reqH: []string{"Authorization: Bearer " + jwtFor("alice")}, status: 200}.build(),
		ex{url: base + "/account/report", reqH: alice, status: 200, respH: []string{"Content-Type: text/html"}}.build(),
		ex{url: base + "/api/keyed", reqH: []string{"Cookie: sid=alice", "X-Api-Key: alice-key"}, status: 200}.build(),
		ex{url: base + "/search?q=shoes", status: 200, respH: []string{"Content-Type: text/html"}}.build(),
		ex{url: base + "/item?id=7", status: 200, respH: []string{"Content-Type: text/html"}}.build(),
		ex{url: base + "/greet?name=bob", status: 200, respH: []string{"Content-Type: text/html"}}.build(),
		ex{url: base + "/file?path=a.txt", status: 200}.build(),
		ex{url: base + "/ping?host=example.com", status: 200}.build(),
		ex{url: base + "/go?next=/home", status: 302}.build(),
		ex{url: base + "/lang?l=en", status: 200}.build(),
		ex{url: base + "/reset", status: 200, respH: []string{"Content-Type: text/html"}}.build(),
		ex{url: base + "/away?to=" + outside + "/collect", status: 302}.build(),
		ex{method: "POST", url: base + "/api/orders/1", reqH: alice, reqBody: "x=1", status: 200}.build(), // POST not allowed: never replayed
		ex{url: outside + "/secret?id=1", status: 200}.build(),                                            // not a target: never contacted
		ex{url: base + "/logout", reqH: alice, status: 200}.build(),                                       // ends the session: never replayed
	}
}

func TestActiveProbes(t *testing.T) {
	app := &vulnApp{}
	srv := httptest.NewServer(app)
	defer srv.Close()
	var outsideHits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideHits.Add(1) }))
	defer outside.Close()

	sess := capturedSession(t, appCapture(srv.URL, outside.URL))
	set := ActiveSettings{Targets: []string{srv.URL}, RateLimit: 1000,
		Profiles: map[string]map[string]string{"bob": {"Cookie": "sid=bob"}}}
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()

	r := NewResult()
	if err := ActiveAll(t.Context(), sess, r, set, snd.Send); err != nil {
		t.Fatal(err)
	}
	fired := map[string]Issue{}
	for _, is := range r.Report(Settings{}).Issues {
		fired[is.Rule] = is
	}
	for _, rule := range Rules {
		if isActiveRule(rule.ID) {
			if _, ok := fired[rule.ID]; !ok {
				t.Errorf("%s did not fire", rule.ID)
			}
		}
	}
	if _, ok := fired["exposed-sensitive-file"]; !ok {
		t.Error("host probe for /.env found nothing")
	}
	for _, is := range r.Report(Settings{}).Issues {
		if is.Rule == "active-access-control" && strings.Contains(is.Path, "/api/me") {
			t.Error("/api/me returns each user's own data: not an access-control bug")
		}
		if is.Rule == "active-auth-bypass" && !strings.Contains(is.Path, "/account/report") && is.Path != "/graphql" { // the app's GraphQL has no auth at all
			t.Errorf("auth bypass reported on %s", is.Path)
		}
	}

	// Safety: nothing off-target, no POST, no redirect followed.
	if n := outsideHits.Load(); n != 0 {
		t.Errorf("off-target host got %d requests", n)
	}
	if n := app.posts.Load(); n != 0 {
		t.Errorf("POST sent %d times although only GET/HEAD/OPTIONS are allowed", n)
	}
	app.mu.Lock()
	for _, p := range app.paths {
		if strings.HasSuffix(p, "/logout") || strings.Contains(p, "/delete") {
			t.Errorf("destructive path requested: %s", p)
		}
	}
	app.mu.Unlock()
	if r.ActiveSent == 0 {
		t.Error("ActiveSent not counted")
	}
}

func TestActiveRequiresTargets(t *testing.T) {
	sess := capturedSession(t, []*capture.Exchange{ex{url: "https://a.example/", status: 200}.build()})
	if err := ActiveAll(t.Context(), sess, NewResult(), ActiveSettings{}, nil); err != errNoTargets {
		t.Fatalf("no targets: %v", err)
	}
	if (Settings{Active: ActiveSettings{Targets: []string{"https://a.example"}, Primary: "nobody"}}).Validate() == nil {
		t.Error("undefined primary profile accepted")
	}
	if (Settings{Active: ActiveSettings{Methods: []string{"get"}}}).Validate() == nil {
		t.Error("lower-case method accepted")
	}
	if (Settings{Active: ActiveSettings{Profiles: map[string]map[string]string{"x": {"Cookie": "a\r\nInjected: 1"}}}}).Validate() == nil {
		t.Error("header injection in a profile accepted")
	}
}

func TestActiveExpiredCredentials(t *testing.T) {
	app := &vulnApp{}
	app.expired.Store(true)
	srv := httptest.NewServer(app)
	defer srv.Close()
	alice := []string{"Cookie: sid=alice"}
	var exs []*capture.Exchange
	for i := range 4 {
		exs = append(exs, ex{url: fmt.Sprintf("%s/api/orders/1?page=%d&n%d=1", srv.URL, i, i), reqH: alice, status: 200}.build())
	}
	sess := capturedSession(t, exs)
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()
	set := Settings{Active: ActiveSettings{Targets: []string{srv.URL}, RateLimit: 1000, Discovery: DiscoverySettings{Sources: []string{}}}}

	// CLI: nobody can refresh credentials, so it is an error.
	if err := ActiveAll(t.Context(), sess, NewResult(), set.Active, snd.Send); err != errExpired {
		t.Fatalf("CLI: %v, want errExpired", err)
	}

	// UI: the job pauses itself; a refreshed primary profile and resume finish the scan.
	var mu sync.Mutex
	settings := func() Settings { mu.Lock(); defer mu.Unlock(); return set }
	sc := &Scanner{Send: snd.Send, Settings: settings}
	if err := sc.Do(sess, "active"); err != nil {
		t.Fatal(err)
	}
	wait := func(want string) Report {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if rep := sc.Report(sess, settings()); rep.State == want {
				return rep
			} else if time.Now().After(deadline) {
				t.Fatalf("state %s, want %s (error %q)", rep.State, want, rep.Error)
			}
		}
	}
	if rep := wait(StatePaused); !strings.Contains(rep.Error, "expired") {
		t.Fatalf("pause reason: %q", rep.Error)
	}
	mu.Lock()
	set.Active.Profiles = map[string]map[string]string{"me": {"Cookie": "sid=fresh"}}
	set.Active.Primary = "me"
	mu.Unlock()
	app.mu.Lock()
	app.paths, app.fresh = nil, map[string]bool{}
	app.mu.Unlock()
	if err := sc.Do(sess, "resume"); err != nil {
		t.Fatal(err)
	}
	rep := wait(StateDone)
	app.mu.Lock()
	for i := range 4 { // endpoints refused before the pause are retried, not skipped
		if !app.fresh[fmt.Sprintf("page=%d", i)] {
			t.Errorf("endpoint page=%d was never retried with the refreshed credentials", i)
		}
	}
	app.mu.Unlock()
	if rep.Error != "" || rep.ActiveDone != rep.ActiveTotal || rep.ActiveTotal == 0 {
		t.Fatalf("after resume: done %d/%d, error %q", rep.ActiveDone, rep.ActiveTotal, rep.Error)
	}
	cors := false
	for _, is := range rep.Issues {
		cors = cors || is.Rule == "active-cors"
	}
	if !cors {
		t.Error("probes after resume found nothing")
	}

	// A passive rescan keeps the active findings.
	sc.Do(sess, "rescan")
	if got := wait(StateDone); got.ActiveDone != rep.ActiveDone {
		t.Errorf("passive rescan dropped active progress: %d → %d", rep.ActiveDone, got.ActiveDone)
	}
}

func TestActiveRescanKeepsPassiveFindings(t *testing.T) {
	r := NewResult()
	captured := ex{url: "https://a.example/.env", status: 200, respH: []string{"Content-Type: text/plain"}, body: "DB_PASSWORD=x\n"}.build()
	r.Add(captured, Check(captured)) // the developer really browsed to it
	probed := ex{url: "https://b.example/.env", status: 200, respH: []string{"Content-Type: text/plain"}, body: "DB_PASSWORD=x\n"}.build()
	r.Add(probed, []Finding{{Rule: "exposed-sensitive-file", Where: probeWhere}, {Rule: "active-cors"}})
	r.dropActive()
	var rules []string
	for _, g := range r.Groups {
		if g.Rule == "exposed-sensitive-file" || isActiveRule(g.Rule) {
			rules = append(rules, g.Rule+"@"+g.Host)
		}
	}
	if len(rules) != 1 || rules[0] != "exposed-sensitive-file@a.example" {
		t.Fatalf("after dropActive: %v (want only the captured finding)", rules)
	}
}

const gqlIntrospection = `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[
 {"kind":"OBJECT","name":"Query","fields":[
   {"name":"user","args":[{"name":"name","type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"String"}}}],"type":{"kind":"OBJECT","name":"User"}},
   {"name":"search","args":[{"name":"filter","type":{"kind":"NON_NULL","ofType":{"kind":"INPUT_OBJECT","name":"Filter"}}}],"type":{"kind":"OBJECT","name":"User"}}]},
 {"kind":"OBJECT","name":"Mutation","fields":[{"name":"deleteUser","args":[],"type":{"kind":"SCALAR","name":"Boolean"}}]},
 {"kind":"OBJECT","name":"User","fields":[{"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID"}},{"name":"name","args":[],"type":{"kind":"SCALAR","name":"String"}},
   {"name":"friends","args":[],"type":{"kind":"LIST","ofType":{"kind":"OBJECT","name":"User"}}}]}]}}}`

const openAPIDoc = `{"openapi":"3.0.3","servers":[{"url":"/"},{"url":"http://legacy.example.com"}],
 "components":{"securitySchemes":{"cookie":{"type":"apiKey","in":"cookie","name":"sid"}},
   "schemas":{"Order":{"type":"object","properties":{"owner":{"type":"string"},"card_number":{"type":"string"}}}}},
 "security":[{"cookie":[]}],
 "paths":{
  "/api/orders/{id}":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer","example":1}}],
    "get":{"responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"}}}}}},
    "post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"}}}},"responses":{"200":{}}}},
  "/api/users/{id}/delete":{"get":{"security":[],"parameters":[{"name":"id","in":"path","schema":{"type":"integer"}}],"responses":{"200":{}}}},
  "/search":{"get":{"security":[],"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}],"responses":{"200":{}}}}}}`

// The capture never touched these endpoints: everything comes from the OpenAPI file.
func TestSchemaOpenAPI(t *testing.T) {
	app := &vulnApp{}
	srv := httptest.NewServer(app)
	defer srv.Close()
	spec := t.TempDir() + "/openapi.json"
	os.WriteFile(spec, []byte(openAPIDoc), 0o600)
	sess := capturedSession(t, nil)
	set := ActiveSettings{Targets: []string{srv.URL}, RateLimit: 1000, Schemas: []string{spec}, Primary: "alice", Discovery: DiscoverySettings{Sources: []string{}},
		Profiles: map[string]map[string]string{"alice": {"Cookie": "sid=alice"}, "bob": {"Cookie": "sid=bob"}}}
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()
	r := NewResult()
	if err := ActiveAll(t.Context(), sess, r, set, snd.Send); err != nil {
		t.Fatal(err)
	}
	got := map[string]Issue{}
	for _, is := range r.Report(Settings{}).Issues {
		got[is.Rule] = is
	}
	for _, rule := range []string{"active-access-control", "active-xss", "schema-operation-no-auth", "schema-cleartext-server", "schema-sensitive-field"} {
		if _, ok := got[rule]; !ok {
			t.Errorf("%s not found (notes %v)", rule, r.ActiveNotes)
		}
	}
	if is := got["schema-sensitive-field"]; is.Where != "card_number" {
		t.Errorf("sensitive field where = %q", is.Where)
	}
	if n := app.posts.Load(); n != 0 {
		t.Errorf("POST operation sent %d times although POST is not allowed", n)
	}
	deleteFinding := false
	for _, is := range r.Report(Settings{}).Issues {
		deleteFinding = deleteFinding || (is.Rule == "schema-operation-no-auth" && strings.Contains(is.Path, "/delete"))
	}
	if !deleteFinding {
		t.Error("destructive schema operation lost its schema finding")
	}
	if len(r.ActiveNotes) != 1 || !strings.Contains(r.ActiveNotes[0], "8 operations, 3 inside") {
		t.Errorf("notes: %v", r.ActiveNotes) // 4 operations × 2 servers; legacy.example.com is not a target
	}
	// The UI path (scan job) finds the same, and a second run skips what's done.
	sc := &Scanner{Send: snd.Send, Settings: func() Settings { return Settings{Active: set} }}
	if err := sc.Do(sess, "active"); err != nil {
		t.Fatal(err)
	}
	var rep Report
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if rep = sc.Report(sess, Settings{Active: set}); rep.State == StateDone {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("job state %s", rep.State)
		}
	}
	jobRules := map[string]bool{}
	for _, is := range rep.Issues {
		jobRules[is.Rule] = true
	}
	for rule := range got {
		if !jobRules[rule] {
			t.Errorf("scan job missed %s", rule)
		}
	}
	if rep.ActiveTotal != 8 || rep.ActiveDone != 8 { // 4 operations × 2 servers
		t.Errorf("job items %d/%d, want 8/8", rep.ActiveDone, rep.ActiveTotal)
	}
	app.mu.Lock()
	for _, p := range app.paths {
		if strings.Contains(p, "/delete") {
			t.Errorf("destructive schema operation sent: %s", p)
		}
		if strings.Contains(p, "legacy") {
			t.Errorf("off-target server contacted: %s", p)
		}
	}
	app.mu.Unlock()
}

func TestSchemaGraphQLDiscovery(t *testing.T) {
	app := &vulnApp{}
	srv := httptest.NewServer(app)
	defer srv.Close()
	sess := capturedSession(t, []*capture.Exchange{ex{url: srv.URL + "/search?q=a", status: 200, respH: []string{"Content-Type: text/html"}}.build()})
	set := ActiveSettings{Targets: []string{srv.URL}, RateLimit: 1000, Methods: []string{"GET", "POST"}, Discovery: DiscoverySettings{Sources: []string{}}}
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()
	r := NewResult()
	if err := ActiveAll(t.Context(), sess, r, set, snd.Send); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.ActiveSpecs, srv.URL+"/graphql") {
		t.Fatalf("introspection endpoint not discovered: %v", r.ActiveSpecs)
	}
	var sqli bool
	for _, is := range r.Report(Settings{}).Issues {
		sqli = sqli || (is.Rule == "active-sqli" && is.Where == "gql-json name")
	}
	if !sqli {
		t.Errorf("SQL injection through the GraphQL variable not found; notes %v", r.ActiveNotes)
	}
	// One query (user); search needs an input object and mutations are never generated.
	if len(r.ActiveNotes) != 1 || !strings.Contains(r.ActiveNotes[0], ": 1 operations") {
		t.Errorf("notes: %v", r.ActiveNotes)
	}
}

func TestSwaggerOps(t *testing.T) {
	p := &prober{targets: rules.Scope{Include: []string{"https://shop.example"}}}
	ops, err := p.openAPIOps([]byte(`{"swagger":"2.0","host":"shop.example","basePath":"/v2","schemes":["https"],
	 "definitions":{"Pet":{"properties":{"name":{"type":"string","example":"rex"},"tags":{"type":"array","items":{"type":"string"}}}}},
	 "paths":{"/pets/{petId}":{"put":{"parameters":[{"name":"petId","in":"path","type":"string","format":"uuid"},
	   {"name":"body","in":"body","schema":{"$ref":"#/definitions/Pet"}},{"name":"dry","in":"query","type":"boolean"}]}}}}`), "")
	if err != nil || len(ops) != 1 {
		t.Fatalf("%v %+v", err, ops)
	}
	op := ops[0]
	if op.method != "PUT" || op.url != "https://shop.example/v2/pets/00000000-0000-4000-8000-000000000001?dry=true" {
		t.Errorf("request: %s %s", op.method, op.url)
	}
	if op.body != `{"name":"rex","tags":["test"]}` {
		t.Errorf("body: %s", op.body)
	}
}
