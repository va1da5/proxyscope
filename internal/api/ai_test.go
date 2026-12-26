package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"proxyscope/internal/ai"
	"proxyscope/internal/capture"
	"proxyscope/internal/config"
	"proxyscope/internal/intercept"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/scratch"
	"proxyscope/internal/scripts"
	"proxyscope/internal/security"
	"proxyscope/internal/store"
)

func newAIServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	mgr, err := store.NewManager(dir + "/captures")
	if err != nil {
		t.Fatal(err)
	}
	hub := store.NewHub()
	rec, err := store.NewRecorder(mgr, hub, 64)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := rules.Load(dir+"/settings.json", rules.LoadOptions{})
	sc, _ := scripts.New(dir + "/scripts")
	ic, _ := intercept.New(dir + "/intercept.json")
	pad, err := scratch.New(dir + "/scratchpad")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Cfg: &config.Config{DataDir: dir, UIListen: "127.0.0.1:1", Listen: ":2"}, Mgr: mgr, Rec: rec, Hub: hub, Rules: rs, Scripts: sc, Scratch: pad, Intercept: ic,
		Repeater: repeater.New(rec, 1<<20, false), Security: &security.Scanner{}}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); pad.Close(); rec.Close(); mgr.Close() })
	return s, ts
}

func put(t *testing.T, url, body string) string {
	t.Helper()
	req, _ := http.NewRequest("PUT", url, strings.NewReader(body))
	req.Header.Set("X-ProxyScope", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		t.Fatalf("PUT %s: %d %s", url, res.StatusCode, b)
	}
	return string(b)
}

func TestAIKeyStaysWithItsProvider(t *testing.T) {
	s, ts := newAIServer(t)
	out := put(t, ts.URL+"/api/ai/settings", `{"baseUrl":"https://one.example/v1","apiKey":"k-123","model":"m"}`)
	if b, err := os.ReadFile(s.auditLog().Path); err != nil || strings.Contains(string(b), "k-123") {
		t.Fatalf("audit log %v: %s", err, b)
	}
	if strings.Contains(out, "k-123") || !strings.Contains(out, `"hasKey":true`) {
		t.Fatalf("settings answer: %s", out)
	}
	put(t, ts.URL+"/api/ai/settings", `{"baseUrl":"https://one.example/v2","model":"m2"}`)
	if s.aiSettings().APIKey != "k-123" {
		t.Fatal("the key was lost on an unrelated change")
	}
	put(t, ts.URL+"/api/ai/settings", `{"baseUrl":"https://two.example/v1","model":"m2"}`)
	if s.aiSettings().APIKey != "" {
		t.Fatal("the key would be sent to another provider")
	}
}

func TestAIToolSchemas(t *testing.T) {
	s, _ := newAIServer(t)
	size, on := map[string]int{}, map[string]bool{}
	seen := map[string]bool{}
	for _, tl := range s.aiTools() {
		var v struct {
			Type       string
			Properties map[string]struct{ Type string }
		}
		if err := json.Unmarshal(tl.Params, &v); err != nil || v.Type != "object" {
			t.Errorf("%s: schema %s", tl.Name, tl.Params)
		}
		for name, p := range v.Properties {
			if !strings.Contains(" string integer boolean array object ", " "+p.Type+" ") {
				t.Errorf("%s.%s has type %q", tl.Name, name, p.Type)
			}
		}
		if seen[tl.Name] || tl.Label == "" || tl.Desc == "" || tl.Run == nil && tl.Prepare == nil || tl.Risky != (tl.Risk != "") {
			t.Errorf("%s is incomplete", tl.Name)
		}
		seen[tl.Name] = true
		n := (len(tl.Name) + len(tl.Desc) + len(tl.Params) + 40) / 4
		size[tl.Name], on[tl.Name] = n, !tl.Risky
	}
	used := map[string]bool{}
	for _, r := range aiRoles {
		some, all := 0, 0
		for _, name := range r.Tools {
			if !seen[name] {
				t.Errorf("%s has an unknown tool %s", r.Name, name)
			}
			used[name] = true
			if all += size[name]; on[name] {
				some += size[name]
			}
		}
		t.Logf("%s: %d tools, about %d tokens per request by default, %d with everything on", r.Name, len(r.Tools), some, all)
		if some > 1450 || all > 1850 {
			t.Errorf("the tools of %s grew to %d / %d tokens; they are sent with every request", r.Name, some, all)
		}
	}
	for name := range seen {
		if !used[name] {
			t.Errorf("no agent has the tool %s", name)
		}
	}
}

func TestAITools(t *testing.T) {
	s, ts := newAIServer(t)
	var mu sync.Mutex
	var got []string
	site := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			got = append(got, name+" "+r.Method+" "+r.URL.Path+" cookie="+r.Header.Get("Cookie")+" body="+string(b))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Security-Policy", "script-src js.stripe.com")
			w.Write([]byte(`{"token":"s3cret-token","items":[1,2]}`))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	app, other := site("app"), site("other")
	res := s.Repeater.Send(context.Background(), repeater.Request{Method: "POST", URL: app.URL + "/api/orders", Body: "password=hunter2&a=1", Record: true,
		Headers: []capture.Header{{Name: "Cookie", Value: "sid=s3cret"}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}})
	for deadline := time.Now().Add(5 * time.Second); s.Mgr.Live().Count() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("nothing recorded")
		}
	}
	tools := map[string]ai.Tool{}
	for _, tl := range s.aiTools() {
		tools[tl.Name] = tl
	}
	sid := s.Mgr.Live().ID
	run := func(name, args string) string {
		t.Helper()
		out, err := tools[name].Run(context.Background(), sid, json.RawMessage(args))
		if err != nil {
			return "error: " + err.Error()
		}
		return out
	}
	has := func(name, args string, want ...string) {
		t.Helper()
		out := run(name, args)
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s %s lacks %q:\n%s", name, args, w, out)
			}
		}
		for _, secret := range []string{"hunter2", "s3cret"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s %s leaks a secret:\n%s", name, args, out)
			}
		}
	}
	has("search_traffic", `{"q":"orders"}`, "[1-1 of 1, the end]", "#1\tPOST\t200", "/api/orders")
	has("search_traffic", `{"q":"(","regex":true}`, "error")
	has("get_exchange", `{"id":1}`, "Cookie: sid=[masked]", "password=[masked]&a=1", `"items":[1,2]`)
	has("get_exchange", `{"id":1,"grep":"items"}`, "of 1, the end")
	has("get_exchange", `{"id":1,"part":"response","offset":30}`, "[masked]")
	has("get_exchange", `{"id":99}`, "error")
	has("list_sessions", `{}`, sid, "(recording)")
	has("decode", `{"op":"base64_decode","text":"aGk"}`, "hi")
	has("highlight", `{"ids":[1],"color":"red","note":"look"}`)
	if m, _ := s.Mgr.Live().Mark(1); m.Color != "red" || m.Note != "look" {
		t.Errorf("mark %+v", m)
	}
	has("save_script", `{"name":"x","script":"async function run(){}"}`)
	has("scripts", `{"name":"x"}`, "async function run")
	has("set_scope", `{"include":["`+app.URL+`"],"exclude":[]}`, app.URL)
	has("set_scope", `{"include":["ftp://a b"],"exclude":[]}`, "error")
	has("set_scope", `{"include":[],"exclude":[]}`)
	has("set_security_settings", `{"settings":{"workers":3}}`)
	has("get_settings", `{"section":"security"}`, `"workers":3`)
	has("security_findings", `{}`, "scan idle")
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(run("analytics", `{"section":"body_params"}`), "×1"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not indexed")
		}
	}
	has("analytics", `{"section":"body_params"}`, "password ×1", "e.g. [masked]")
	has("analytics", `{"section":"tree"}`, "/api/orders 1")
	has("analytics", `{"section":"technologies"}`, "Payments:Stripe (inferred)")
	has("delete_session", `{"session":"../settings.json"}`, "error")

	// Captured credentials are reused on the same server only.
	if p := tools["send_request"].Preview(sid, json.RawMessage(`{"from":1,"url":"/api/me","method":"GET"}`)); !strings.Contains(p, "GET "+app.URL+"/api/me") || !strings.Contains(p, "captured in #1") {
		t.Errorf("preview %q", p)
	}
	mu.Lock()
	got = nil
	mu.Unlock()
	has("send_request", `{"from":1}`, "200 in", "recorded as #")
	has("send_request", `{"from":1,"url":"/api/me","method":"PUT","body":"x"}`, "200 in")
	has("send_request", `{"from":1,"headers":{"cookie":null}}`, "200 in")
	has("send_request", `{"from":1,"url":"`+other.URL+`/steal"}`, "200 in")
	want := []string{"app POST /api/orders cookie=sid=s3cret body=password=hunter2&a=1", "app PUT /api/me cookie=sid=s3cret body=x",
		"app POST /api/orders cookie= body=password=hunter2&a=1", "other POST /steal cookie= body="}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("sent:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if res.ExchangeID != 1 {
		t.Errorf("exchange %d", res.ExchangeID)
	}

	// ProxyScope's own API is off limits, by any local name.
	s.Cfg.UIListen = strings.TrimPrefix(ts.URL, "http://")
	port := s.Cfg.UIListen[strings.LastIndex(s.Cfg.UIListen, ":"):]
	for _, u := range []string{ts.URL, "http://localhost" + port, "http://0.0.0.0" + port} {
		has("send_request", `{"method":"GET","url":"`+u+`/api/ai"}`, "not allowed")
		has("send_raw", `{"target":"`+u+`","raw":"GET / HTTP/1.1\n\n"}`, "not allowed")
	}
}

func TestAIEndToEnd(t *testing.T) {
	s, ts := newAIServer(t)
	var asked bytes.Buffer
	n := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/models" {
			w.Write([]byte(`{"data":[{"id":"m","context_length":64000}]}`))
			return
		}
		io.Copy(&asked, r.Body)
		if n++; n == 1 {
			w.Write([]byte(`{"choices":[{"message":{"content":"","tool_calls":[{"id":"z","type":"function","function":{"name":"ask_agent","arguments":"{\"agent\":\"control\",\"task\":\"rename the live session to login\"}"}}]}}]}`))
			return
		} else if n == 2 {
			w.Write([]byte(`{"choices":[{"message":{"content":"","tool_calls":[{"id":"a","type":"function","function":{"name":"session_control","arguments":"{\"action\":\"rename\",\"session\":\"live\",\"name\":\"login\"}"}}]}}]}`))
			return
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"Renamed."}}]}`))
	}))
	defer provider.Close()
	put(t, ts.URL+"/api/ai/settings", `{"baseUrl":"`+provider.URL+`","model":"m","contextBudget":100000,"tools":{"session_control":true}}`)
	postOK(t, ts.URL+"/api/ai/send", map[string]any{"session": "live", "text": "name it", "note": "password=hunter2"})
	state := func(ok func(ai.State) bool) ai.State {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			var v struct{ Chat ai.State }
			getJSON(t, ts.URL+"/api/ai", &v)
			if ok(v.Chat) {
				return v.Chat
			}
			if time.Now().After(deadline) {
				t.Fatalf("%+v", v.Chat)
			}
		}
	}
	st := state(func(c ai.State) bool { return c.Waiting > 0 })
	if st.Window != 64000 || st.WindowFrom != "reported" || st.Context == 0 {
		t.Errorf("context %d of %d, %s", st.Context, st.Window, st.WindowFrom)
	}
	postOK(t, ts.URL+"/api/ai/decide", map[string]any{"n": st.Waiting, "decision": "allow"})
	st = state(func(c ai.State) bool { return !c.Busy })
	list, _ := s.Mgr.List()
	if st.Entries[len(st.Entries)-1].Text != "Renamed." || list[0].Name != "login" {
		t.Fatalf("%+v %+v", st, list)
	}
	if strings.Contains(asked.String(), "hunter2") {
		t.Error("attached secret was sent")
	}

	var log ai.AuditResult
	getJSON(t, ts.URL+"/api/ai/audit?q=rename&type=decision", &log)
	if log.Total != 1 || log.Records[0].Status != "approved" || len(log.Chats) != 1 || !strings.Contains(log.Chats[0].Title, "name it") {
		t.Errorf("audit %+v", log)
	}
	var rec ai.Record
	getJSON(t, fmt.Sprintf("%s/api/ai/audit/%d", ts.URL, log.Records[0].ID), &rec)
	if rec.Tool != "session_control" || !strings.Contains(rec.Calls[0].Args, "login") {
		t.Errorf("record %+v", rec)
	}
	res, err := http.Get(ts.URL + "/api/ai/audit/file")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	file, _ := io.ReadAll(res.Body)
	if strings.Contains(string(file), "hunter2") || !strings.Contains(string(file), `"type":"settings"`) {
		t.Errorf("file:\n%s", file)
	}
}

// Risky tools show what they will do, and a tool that needs no approval can't start their work.
func TestAIRiskyToolsShowTheirEffect(t *testing.T) {
	s, _ := newAIServer(t)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<a href="/next">n</a><a href="/logout">out</a>`))
	}))
	t.Cleanup(site.Close)
	s.Security = &security.Scanner{Settings: s.securitySettings, Send: func(ctx context.Context, _ repeater.Request) repeater.Result {
		<-ctx.Done()
		return repeater.Result{Error: "stopped"}
	}}
	s.Repeater.Send(context.Background(), repeater.Request{Method: "GET", URL: site.URL + "/?q=1", Record: true})
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("timed out: " + what)
			}
		}
	}
	until("recording", func() bool { return s.Mgr.Live().Count() == 1 })
	live := s.Mgr.Live()
	until("indexing", func() bool { return s.report(live, store.Filter{}, "").Pending == 0 })
	tools := map[string]ai.Tool{}
	for _, tl := range s.aiTools() {
		tools[tl.Name] = tl
	}
	run := func(name, args string) error {
		_, err := tools[name].Run(context.Background(), live.ID, json.RawMessage(args))
		return err
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	shows := func(name, args string, want ...string) {
		t.Helper()
		got := tools[name].Preview(live.ID, json.RawMessage(args))
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s %s shows %q, want %q in it", name, args, got, w)
			}
		}
	}
	host := strings.TrimPrefix(site.URL, "http://")

	shows("check_links", `{"action":"check"}`, "Requests 1 URLs", host+" (1)")

	shows("active_scan", `{"action":"start"}`, "No targets")
	must(run("set_security_settings", `{"settings":{"active":{"targets":["`+site.URL+`"]}}}`))
	shows("active_scan", `{"action":"start"}`, site.URL, "GET")
	must(run("active_scan", `{"action":"start"}`))
	state := func() string { return s.Security.Report(live, s.securitySettings()).State }
	if run("passive_scan", `{"action":"stop"}`) == nil || state() != security.StateRunning {
		t.Error("passive_scan controlled a running active scan")
	}
	must(run("active_scan", `{"action":"pause"}`))
	if run("passive_scan", `{"action":"start"}`) == nil || state() != security.StatePaused {
		t.Error("passive_scan continued a paused active scan")
	}
	must(run("active_scan", `{"action":"stop"}`))

	held := make(chan intercept.Decision, 1)
	hold := func() uint64 {
		go func() {
			held <- s.Intercept.Hold(context.Background(), &intercept.Item{Phase: intercept.PhaseRequest, Method: "POST", URL: "http://a.example/pay",
				Message: &intercept.Message{Head: "POST /pay HTTP/1.1\nHost: a.example", Body: "amount=1"}})
		}()
		until("holding", func() bool { return len(s.Intercept.List()) == 1 })
		return s.Intercept.List()[0].ID
	}
	id := fmt.Sprint(hold())
	shows("intercept_decide", `{"id":`+id+`,"action":"forward"}`, "forward", "POST http://a.example/pay")
	must(run("intercept_decide", `{"id":`+id+`,"action":"forward","head":"POST /pay HTTP/1.1\nHost: b.example"}`))
	if d := <-held; d.Action != "forward" || !strings.Contains(d.Head, "b.example") || d.Body != "amount=1" || !d.KeepBody {
		t.Errorf("changing the head only: %+v", d)
	}
	until("release", func() bool { return len(s.Intercept.List()) == 0 })
	id = fmt.Sprint(hold())
	must(run("intercept_decide", `{"id":`+id+`,"action":"forward","body":"amount=2"}`))
	if d := <-held; !strings.Contains(d.Head, "Host: a.example") || d.Body != "amount=2" || d.KeepBody {
		t.Errorf("changing the body only: %+v", d)
	}

	must(run("set_intercept", `{"enabled":true,"methods":["POST"]}`))
	if set := s.Intercept.Settings(); !set.Enabled || len(set.Methods) != 1 {
		t.Errorf("intercept settings %+v", set)
	}
	must(run("set_capture_rules", `{"ignoreMime":["image/*"],"mode":"drop"}`))
}

// The assistant gets exactly the rows, columns and values it asks for, and is told what is left.
func TestAIDataNavigation(t *testing.T) {
	s, _ := newAIServer(t)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/fail":
			w.WriteHeader(404)
		case "/list":
			var items []string
			for i := range 500 {
				items = append(items, fmt.Sprintf(`{"id":%d,"name":"user %d","password":"s3cret"}`, i, i))
			}
			fmt.Fprintf(w, `{"total":500,"items":[%s]}`, strings.Join(items, ","))
		default:
			fmt.Fprintf(w, `{"role":%q,"same":1,"token":"s3cret%s"}`, r.URL.Query().Get("as"), r.URL.RawQuery)
		}
	}))
	t.Cleanup(site.Close)
	for i, p := range []string{"/list", "/me?as=admin", "/me?as=guest", "/fail", "/fail"} {
		s.Repeater.Send(context.Background(), repeater.Request{Method: "GET", URL: site.URL + p, Record: true})
		for deadline := time.Now().Add(5 * time.Second); s.Mgr.Live().Count() != i+1; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("not recorded")
			}
		}
	}
	tools := map[string]ai.Tool{}
	for _, tl := range s.aiTools() {
		tools[tl.Name] = tl
	}
	for _, c := range []struct {
		tool, args string
		want, not  []string
	}{
		{"search_traffic", `{"limit":2,"fields":["path"]}`, []string{"id\tpath\n#5\t/fail\n#4\t/fail\n[1-2 of 5; next offset=2]"}, nil},
		{"search_traffic", `{"limit":2,"offset":4}`, []string{"#1\t", "[5-5 of 5, the end]"}, []string{"#2\t"}},
		{"search_traffic", `{"offset":9}`, []string{"past the end: 5 in all"}, nil},
		{"search_traffic", `{"status":"404","sort":"oldest","fields":["status"]}`, []string{"#4\t404\n#5\t404\n[1-2 of 2"}, nil},
		{"search_traffic", `{"sort":"largest","limit":1,"fields":["path"]}`, []string{"#1\t/list"}, nil},
		{"search_traffic", `{"after":1,"before":3}`, []string{"#2\t", "of 1, the end"}, nil},
		{"search_traffic", `{"minBytes":10000}`, []string{"#1\t", "of 1, the end"}, nil},
		{"search_traffic", `{"groupBy":"endpoint"}`, []string{"5 exchanges", "/fail\t2\t2\t", "/me\t2\t0\t"}, nil},
		{"search_traffic", `{"status":"4x"}`, []string{"error: unknown status"}, nil},
		{"search_traffic", `{"fields":["nope"]}`, []string{"error: unknown field", "reqBytes"}, nil},
		{"search_traffic", `{"max":3}`, []string{`error: bad arguments`, `"max"`}, nil},
		{"get_exchange", `{"id":1,"outline":true}`, []string{"{items:[500 items, first: {id:number, name:string, password:string}], total:number}"}, nil},
		{"get_exchange", `{"id":1,"jsonPath":"items[2:4].name"}`, []string{`["user 2","user 3"]`}, nil},
		{"get_exchange", `{"id":1,"jsonPath":"items[499].id"}`, []string{"499"}, nil},
		{"get_exchange", `{"id":1,"jsonPath":"items[0].password"}`, []string{"[masked]"}, nil},
		{"get_exchange", `{"id":1,"jsonPath":"items[0].nam"}`, []string{"error: no key", "id, name, password"}, nil},
		{"get_exchange", `{"id":1,"jsonPath":"items[500]"}`, []string{"error", "500 items"}, nil},
		{"get_exchange", `{"id":1,"section":"headers"}`, []string{"Content-Type"}, []string{"user 1"}},
		{"get_exchange", `{"id":1,"section":"body","offset":2,"limit":5}`, []string{"total\n[characters 2-7 of ", "next offset=7]"}, nil},
		{"get_exchange", `{"id":1,"part":"response","grep":"user 49\\d","limit":3,"offset":2,"context":0}`, []string{"user 492", "[3-5 of 10; next offset=5]"}, []string{"user 491"}},
		{"compare_exchanges", `{"a":2,"b":3}`, []string{"body role: admin → guest", "masked secrets"}, []string{"same", "token"}},
		{"compare_exchanges", `{"a":4,"b":5}`, []string{"no differences"}, nil},
		{"compare_exchanges", `{"a":2,"b":3,"part":"request"}`, []string{"as=admin", "as=guest"}, nil},
	} {
		out, err := tools[c.tool].Run(context.Background(), s.Mgr.Live().ID, json.RawMessage(c.args))
		if err != nil {
			out = "error: " + err.Error()
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s %s lacks %q:\n%.600s", c.tool, c.args, w, out)
			}
		}
		for _, n := range append(c.not, "s3cret") {
			if strings.Contains(out, n) {
				t.Errorf("%s %s should not have %q:\n%.600s", c.tool, c.args, n, out)
			}
		}
		if len(out) > 12_000 {
			t.Errorf("%s %s returned %d characters; the chat would cut it", c.tool, c.args, len(out))
		}
	}
}

// "No differences" and totals must be true: the assistant repeats them to the user.
func TestAIDataTellsTheWholeTruth(t *testing.T) {
	long := strings.Repeat("x", 250)
	for name, c := range map[string]struct{ a, b, want string }{
		"line 2 of NDJSON": {"{\"a\":1}\n{\"b\":1}", "{\"a\":1}\n{\"b\":2}", `only in b: {"b":2}`},
		"end of a value":   {`{"v":"` + long + `A"}`, `{"v":"` + long + `B"}`, "xA → …"},
		"empty list":       {`{"e":[]}`, `{"e":{}}`, "body e: [] → {}"},
		"missing list":     {`{"e":[]}`, `{}`, "body e: only in a: []"},
	} {
		if got := strings.Join(diffBodies(c.a, c.b), "\n"); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q lacks %q", name, got, c.want)
		}
	}
	if d := diffBodies(`{"v":["`+long+`",{}]}`, `{ "v": ["`+long+`", {}] }`); len(d) > 0 {
		t.Errorf("equal values differ: %q", d)
	}
	if _, err := parseJSON("{\"a\":1}\n{\"b\":2}"); err == nil {
		t.Error("only the first line of NDJSON was read")
	}
	if _, err := parseJSON("{\"a\":1}\n \n"); err != nil {
		t.Error(err)
	}
	if out, _ := grepText(strings.Repeat("ab ", 20_000), "ab", 0, 0, 1); !strings.Contains(out, "may be more") {
		t.Error(out)
	}

	s, _ := newAIServer(t)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Policy", strings.Repeat("y", 320)+r.URL.RawQuery)
		w.Header().Set("Etag", r.URL.RawQuery)
		w.Write([]byte{0xff, 0xfe, r.URL.RawQuery[0]})
	}))
	t.Cleanup(site.Close)
	for i, q := range []string{"1", "2"} {
		s.Repeater.Send(context.Background(), repeater.Request{Method: "GET", URL: site.URL + "/?" + q, Record: true})
		for deadline := time.Now().Add(5 * time.Second); s.Mgr.Live().Count() != i+1; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("not recorded")
			}
		}
	}
	out, err := s.aiCompare(context.Background(), s.Mgr.Live().ID, compareArgs{A: 1, B: 2})
	if err != nil || !strings.Contains(out, "y1 → …") || !strings.Contains(out, "body only in a: (3 binary bytes") || strings.Contains(out, "etag") {
		t.Errorf("%s, %v", out, err)
	}
}
