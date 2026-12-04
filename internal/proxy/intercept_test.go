package proxy

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/intercept"
	"proxyscope/internal/rules"
	"proxyscope/internal/store"
)

func withInterceptor(t *testing.T, e *env, s intercept.Settings) *intercept.Manager {
	t.Helper()
	m, err := intercept.New("")
	if err != nil {
		t.Fatal(err)
	}
	s.Enabled = true
	if _, err := m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	e.proxy.SetInterceptor(m)
	return m
}

// nextItem waits for a held item of the given phase.
func nextItem(t *testing.T, m *intercept.Manager, phase intercept.Phase) intercept.Item {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, it := range m.List() {
			if it.Phase == phase {
				full, ok := m.Get(it.ID)
				if ok {
					return full
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s item held", phase)
	return intercept.Item{}
}

type result struct {
	status int
	body   string
	hdr    http.Header
	err    error
}

func async(f func() (*http.Response, error)) chan result {
	ch := make(chan result, 1)
	go func() {
		res, err := f()
		if err != nil {
			ch <- result{err: err}
			return
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		ch <- result{status: res.StatusCode, body: string(b), hdr: res.Header}
	}()
	return ch
}

func echoServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/gz" {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			gz := gzip.NewWriter(w)
			io.WriteString(gz, `{"secret":false}`)
			gz.Close()
			return
		}
		w.Header().Set("X-Got-Edit", r.Header.Get("X-Edit"))
		w.Header().Set("X-Got-Host", r.Host)
		io.WriteString(w, r.Method+" "+r.URL.RequestURI()+" "+string(b))
	}))
}

func TestInterceptRequestEditAndResponseEdit(t *testing.T) {
	e := newEnv(t, nil)
	m := withInterceptor(t, e, intercept.DefaultSettings)
	up := echoServer()
	defer up.Close()

	ch := async(func() (*http.Response, error) {
		return e.client.Post(up.URL+"/a?x=1", "text/plain", strings.NewReader("orig"))
	})
	it := nextItem(t, m, intercept.PhaseRequest)
	if !strings.HasPrefix(it.Message.Head, "POST /a?x=1 HTTP/1.1\nHost: ") || it.Message.Body != "orig" {
		t.Fatalf("held request: %q body %q", it.Message.Head, it.Message.Body)
	}
	if strings.Contains(it.Message.Head, "Content-Length") {
		t.Fatal("Content-Length is set automatically and should not be shown")
	}
	head := strings.Replace(it.Message.Head, "POST /a?x=1", "PUT /b?y=2", 1) + "\nX-Edit: yes\nHost: virtual.test"
	head = strings.Replace(head, "\nHost: "+strings.TrimPrefix(up.URL, "http://"), "", 1)
	if err := m.Decide(it.ID, intercept.Decision{Action: "forward", Head: head, Body: "edited body", InterceptResponse: true}); err != nil {
		t.Fatal(err)
	}
	// Response is held because InterceptResponse was set for this request.
	rit := nextItem(t, m, intercept.PhaseResponse)
	if rit.Status != 200 || rit.Message.Body != "PUT /b?y=2 edited body" {
		t.Fatalf("held response: %d %q", rit.Status, rit.Message.Body)
	}
	if !strings.Contains(rit.Message.Head, "X-Got-Edit: yes") || !strings.Contains(rit.Message.Head, "X-Got-Host: virtual.test") {
		t.Fatalf("edited request headers did not reach upstream: %q", rit.Message.Head)
	}
	rhead := strings.Replace(rit.Message.Head, "HTTP/1.1 200 OK", "HTTP/1.1 418 I'm a teapot", 1)
	m.Decide(rit.ID, intercept.Decision{Action: "forward", Head: rhead, Body: "short and stout"})
	r := <-ch
	if r.err != nil || r.status != 418 || r.body != "short and stout" || r.hdr.Get("Content-Length") != "15" {
		t.Fatalf("client got %+v", r)
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 })
	tags := strings.Join(items[0].Tags, ",")
	for _, want := range []string{"intercepted", "intercept:edited", "intercepted-response", "intercept:response-edited"} {
		if !strings.Contains(tags, want) {
			t.Errorf("missing tag %s in %s", want, tags)
		}
	}
	ex, _ := e.mgr.Live().Exchange(items[0].ID)
	if ex.Request.Method != "PUT" || !strings.HasSuffix(ex.Request.URL, "/b?y=2") || string(ex.Request.Body) != "edited body" || ex.Response.Status != 418 {
		t.Fatalf("capture should record what was actually sent: %s %s %q -> %d", ex.Request.Method, ex.Request.URL, ex.Request.Body, ex.Response.Status)
	}
}

func TestInterceptResponseDecodedAndUnchanged(t *testing.T) {
	e := newEnv(t, nil)
	m := withInterceptor(t, e, intercept.Settings{InterceptResponses: true, TimeoutSec: 60})
	up := echoServer()
	defer up.Close()
	tr := e.client.Transport.(*http.Transport).Clone()
	tr.DisableCompression = true // see the wire encoding

	// 1. Forwarded unchanged: original gzip bytes pass through.
	ch := async(func() (*http.Response, error) { return (&http.Client{Transport: tr}).Get(up.URL + "/gz") })
	m.Decide(nextItem(t, m, intercept.PhaseRequest).ID, intercept.Decision{Action: "forward"})
	rit := nextItem(t, m, intercept.PhaseResponse)
	if rit.Message.DecodedFrom != "gzip" || rit.Message.Body != `{"secret":false}` || strings.Contains(rit.Message.Head, "Content-Encoding") {
		t.Fatalf("compressed body should be shown decoded: %+v", rit.Message)
	}
	m.Decide(rit.ID, intercept.Decision{Action: "forward", Head: rit.Message.Head, Body: rit.Message.Body})
	r := <-ch
	if r.hdr.Get("Content-Encoding") != "gzip" {
		t.Fatalf("unchanged response must keep its encoding, got %v", r.hdr)
	}

	// 2. Edited: body sent uncompressed with a correct length.
	ch = async(func() (*http.Response, error) { return (&http.Client{Transport: tr}).Get(up.URL + "/gz") })
	m.Decide(nextItem(t, m, intercept.PhaseRequest).ID, intercept.Decision{Action: "forward"})
	rit = nextItem(t, m, intercept.PhaseResponse)
	m.Decide(rit.ID, intercept.Decision{Action: "forward", Head: rit.Message.Head, Body: `{"secret":true}`})
	r = <-ch
	if r.body != `{"secret":true}` || r.hdr.Get("Content-Encoding") != "" || r.hdr.Get("Content-Length") != "15" {
		t.Fatalf("edited response: %q %v", r.body, r.hdr)
	}
}

func TestInterceptDropWithCustomResponse(t *testing.T) {
	e := newEnv(t, nil)
	m := withInterceptor(t, e, intercept.DefaultSettings)
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer up.Close()
	ch := async(func() (*http.Response, error) { return e.client.Get(up.URL + "/x") })
	it := nextItem(t, m, intercept.PhaseRequest)
	if err := intercept.Validate(intercept.PhaseRequest, intercept.Decision{Action: "drop", Response: &intercept.Message{Head: "nonsense"}}); err == nil {
		t.Fatal("invalid drop response head must be rejected")
	}
	m.Decide(it.ID, intercept.Decision{Action: "drop", Response: &intercept.Message{
		Head: "HTTP/1.1 451 Unavailable For Legal Reasons\nContent-Type: application/json", Body: `{"mock":true}`}})
	r := <-ch
	if r.status != 451 || r.body != `{"mock":true}` || r.hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("client got %+v", r)
	}
	if hits.Load() != 0 {
		t.Fatal("dropped request must not reach upstream")
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 })
	if !strings.Contains(strings.Join(items[0].Tags, ","), "intercept:dropped") || items[0].Status != 451 {
		t.Fatalf("recorded: %+v", items[0])
	}
}

func TestInterceptFiltersTimeoutAndRelease(t *testing.T) {
	e := newEnv(t, nil)
	m := withInterceptor(t, e, intercept.Settings{SkipStatic: true, Methods: []string{"post"}, URLMatch: `/\/api\//i`, TimeoutSec: 1})
	up := echoServer()
	defer up.Close()
	get := func(path string) result {
		return <-async(func() (*http.Response, error) { return e.client.Get(up.URL + path) })
	}
	// GET (method filter), static asset, and non-matching URL pass straight through.
	for _, p := range []string{"/API/x", "/app.js"} {
		if r := get(p); r.err != nil || r.status != 200 {
			t.Fatalf("%s should not be held: %+v", p, r)
		}
	}
	post := func(path string) chan result {
		return async(func() (*http.Response, error) {
			return e.client.Post(up.URL+path, "text/plain", strings.NewReader("b"))
		})
	}
	if r := <-post("/web/x"); r.status != 200 {
		t.Fatal("URL filter should skip /web/")
	}
	if len(m.List()) != 0 {
		t.Fatal("nothing should be held yet")
	}
	// Matching request times out after 1s and is forwarded unchanged.
	start := time.Now()
	r := <-post("/Api/x")
	if r.status != 200 || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("expected auto-forward after timeout: %+v after %s", r, time.Since(start))
	}
	// Out-of-scope requests are never held.
	e.rules.SetScope(rules.Scope{Include: []string{"elsewhere.test"}})
	if r := <-post("/api/out"); r.status != 200 {
		t.Fatal("out-of-scope request should pass")
	}
	e.rules.SetScope(rules.Scope{})

	// Disabling interception releases held requests; drop-all answers with 403.
	m.SetSettings(intercept.Settings{Enabled: true, TimeoutSec: 0})
	c1 := post("/api/1")
	nextItem(t, m, intercept.PhaseRequest)
	m.SetSettings(intercept.Settings{Enabled: false})
	if r := <-c1; r.status != 200 {
		t.Fatalf("disable should forward held requests: %+v", r)
	}
	m.SetSettings(intercept.Settings{Enabled: true})
	c2 := post("/api/2")
	nextItem(t, m, intercept.PhaseRequest)
	if n := m.ReleaseAll(intercept.Decision{Action: "drop", Reason: "bulk"}); n != 1 {
		t.Fatalf("released %d", n)
	}
	if r := <-c2; r.status != 403 {
		t.Fatalf("drop-all should answer 403: %+v", r)
	}
	time.Sleep(100 * time.Millisecond)
	tags := map[string]bool{}
	for _, s := range e.mgr.Live().List(store.Filter{}) {
		for _, tg := range s.Tags {
			tags[tg] = true
		}
	}
	for _, want := range []string{"intercept:timeout", "intercept:disabled", "intercept:bulk", "intercept:dropped"} {
		if !tags[want] {
			t.Errorf("missing tag %s (have %v)", want, tags)
		}
	}
}

func TestInterceptClientGone(t *testing.T) {
	e := newEnv(t, nil)
	m := withInterceptor(t, e, intercept.Settings{})
	up := echoServer()
	defer up.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", up.URL+"/x", nil)
	ch := async(func() (*http.Response, error) { return e.client.Do(req) })
	nextItem(t, m, intercept.PhaseRequest)
	cancel()
	<-ch
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && len(m.List()) > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if len(m.List()) != 0 {
		t.Fatal("item should be removed when the client disconnects")
	}
}
