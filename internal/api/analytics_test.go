package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/store"
)

func getJSON(t *testing.T, url string, v any) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("%s: status %d", url, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func postOK(t *testing.T, url string, body any) {
	t.Helper()
	res := post(t, url, body, true)
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		t.Fatalf("POST %s: status %d", url, res.StatusCode)
	}
}

func TestDeadLinkCheck(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path+" "+r.Header.Get("Cookie"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			w.Write([]byte(`<a href="/ok">1</a><a href="/gone">2</a><a href="/logout">3</a><a href="/busy">4</a><a href="http://elsewhere.invalid/">5</a>`))
		case "/ok":
			if r.Method == "HEAD" {
				w.WriteHeader(405)
			}
		case "/busy":
			w.WriteHeader(503)
		default:
			w.WriteHeader(404)
		}
	}))
	defer site.Close()
	ts, mgr := newTestServer(t)
	postOK(t, ts.URL+"/api/repeat/send", map[string]any{"requests": []repeater.Request{{Method: "GET", URL: site.URL + "/", Record: true,
		Headers: []capture.Header{{Name: "Cookie", Value: "sid=secret"}}}}})

	wait := func(what string, ok func(analyticsReport) bool) analyticsReport {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var r analyticsReport
			getJSON(t, ts.URL+"/api/sessions/live/analytics", &r)
			if ok(r) {
				return r
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v %+v", what, r.Links, r.Check)
			}
		}
	}
	r := wait("indexing", func(r analyticsReport) bool { return r.Total == 1 && r.Pending == 0 })
	if r.Links.Unvisited != 4 || r.Links.External != 1 || len(hits) != 1 {
		t.Fatalf("before the check: %+v, requests %v", r.Links, hits)
	}
	if h := r.LinkHosts; len(h) != 1 || h[0].New != 3 || h[0].All != 3 { // without /logout
		t.Errorf("would request %+v", h)
	}
	postOK(t, ts.URL+"/api/sessions/live/links/check", nil)
	r = wait("checking", func(r analyticsReport) bool { return !r.Check.Running })
	if len(r.Links.Broken) != 1 || !strings.HasSuffix(r.Links.Broken[0].URL, "/gone") || r.Links.Exists != 1 || r.Check.Skipped != 1 || r.Check.Unclear != 1 {
		t.Fatalf("after the check: %+v %+v", r.Links, r.Check)
	}
	if h := r.LinkHosts; len(h) != 1 || h[0].New != 1 || h[0].All != 3 { // only /busy is left
		t.Errorf("would request next %+v", h)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(store.IndexPath(mgr.Live().Path)); err == nil {
			break // saved while still recording, so a crash doesn't lose the results
		} else if time.Now().After(deadline) {
			t.Fatal("results were not saved")
		}
	}
	for _, h := range hits[1:] {
		if strings.Contains(h, "logout") || strings.Contains(h, "secret") {
			t.Errorf("check sent %q", h)
		}
	}
	if n := mgr.Live().Count(); n != 1 {
		t.Errorf("check requests were recorded: %d exchanges", n)
	}
}

func TestResumeSession(t *testing.T) {
	ts, mgr := newTestServer(t)
	site := httptest.NewServer(http.NotFoundHandler())
	defer site.Close()
	send := func(want int) {
		t.Helper()
		postOK(t, ts.URL+"/api/repeat/send", map[string]any{"requests": []repeater.Request{{Method: "GET", URL: site.URL, Record: true}}})
		for deadline := time.Now().Add(5 * time.Second); mgr.Live().Count() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("have %d exchanges, want %d", mgr.Live().Count(), want)
			}
		}
	}
	first := mgr.Live().ID
	send(1)
	postOK(t, ts.URL+"/api/sessions/live/rotate", nil)
	send(1)
	postOK(t, ts.URL+"/api/sessions/"+first+"/resume", nil)
	send(2)
	var list []store.SessionInfo
	getJSON(t, ts.URL+"/api/sessions", &list)
	if len(list) != 2 || mgr.Live().ID != first {
		t.Fatalf("live %s, sessions %+v", mgr.Live().ID, list)
	}
	res := post(t, ts.URL+"/api/sessions/capture-none.pxc/resume", nil, true)
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("resuming a missing capture: status %d", res.StatusCode)
	}
}
