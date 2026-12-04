package security

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
)

type countingApp struct {
	mu                sync.Mutex
	byPath            map[string]int
	inFlight, maxSeen atomic.Int32
}

func (a *countingApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := a.inFlight.Add(1)
	defer a.inFlight.Add(-1)
	for m := a.maxSeen.Load(); n > m && !a.maxSeen.CompareAndSwap(m, n); m = a.maxSeen.Load() {
	}
	time.Sleep(5 * time.Millisecond)
	a.mu.Lock()
	a.byPath[r.URL.Path]++
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/api/items": // ignores ?sort entirely
		fmt.Fprint(w, `{"items":[1,2,3]}`)
	case r.URL.Path == "/api/echo": // echoes ?x in JSON, never in HTML or headers
		fmt.Fprintf(w, `{"x":%q}`, r.URL.Query().Get("x"))
	default:
		fmt.Fprint(w, `{"ok":true}`)
	}
}

func TestCanaryCutsRequests(t *testing.T) {
	app := &countingApp{byPath: map[string]int{}}
	srv := httptest.NewServer(app)
	defer srv.Close()
	sess := capturedSession(t, []*capture.Exchange{
		ex{url: srv.URL + "/api/items?sort=name", status: 200, respH: []string{"Content-Type: application/json"}}.build(),
		ex{url: srv.URL + "/api/echo?x=a", status: 200, respH: []string{"Content-Type: application/json"}}.build(),
	})
	set := ActiveSettings{Targets: []string{srv.URL + "/api"}, RateLimit: 1000, Discovery: DiscoverySettings{Sources: []string{}}}
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()
	if err := ActiveAll(t.Context(), sess, NewResult(), set, snd.Send); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	// Ignored parameter: baseline + CORS + forwarded host + canary + 2 SQL quotes (was 12 before the canary).
	if n := app.byPath["/api/items"]; n != 6 {
		t.Errorf("/api/items got %d requests, want 6", n)
	}
	// Echoed in JSON: canary, SQL ×2, template, command ×4 (no XSS: not HTML; no CRLF: not in a header).
	if n := app.byPath["/api/echo"]; n != 1+2+1+2+1+4 {
		t.Errorf("/api/echo got %d requests, want 11", n)
	}
}

func TestParallelProbing(t *testing.T) {
	for _, conc := range []int{1, 4} {
		app := &countingApp{byPath: map[string]int{}}
		srv := httptest.NewServer(app)
		var exs []*capture.Exchange
		for i := range 8 {
			exs = append(exs, ex{url: fmt.Sprintf("%s/api/r%d?q=1", srv.URL, i), status: 200, respH: []string{"Content-Type: application/json"}}.build())
		}
		set := ActiveSettings{Targets: []string{srv.URL + "/api"}, RateLimit: 1000, Concurrency: conc, Discovery: DiscoverySettings{Sources: []string{}}}
		snd := repeater.New(nil, 1<<20, false)
		r := NewResult()
		if err := ActiveAll(t.Context(), capturedSession(t, exs), r, set, snd.Send); err != nil {
			t.Fatal(err)
		}
		if got := len(r.ActiveSeen); got != 8 {
			t.Errorf("concurrency %d: %d endpoints done, want 8", conc, got)
		}
		if m := app.maxSeen.Load(); (conc == 1 && m != 1) || (conc == 4 && m < 2) {
			t.Errorf("concurrency %d: up to %d requests in flight", conc, m)
		}
		snd.Close()
		srv.Close()
	}
}

func TestFitTimeout(t *testing.T) {
	for ms, want := range map[float64]time.Duration{50: 5 * time.Second, 2000: 10 * time.Second, 10000: 20 * time.Second} {
		if got := fitTimeout(ms); got != want {
			t.Errorf("fitTimeout(%v ms) = %v, want %v", ms, got, want)
		}
	}
	if !strings.Contains(fmt.Sprint(probeTimeout), "10s") {
		t.Errorf("default probe timeout %v", probeTimeout)
	}
}

// An endpoint that never answers costs one request, not one timeout per probe.
func TestHangingEndpointSkipped(t *testing.T) {
	old := probeTimeout
	probeTimeout = 200 * time.Millisecond
	defer func() { probeTimeout = old }()
	var hangs atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/hang" {
			hangs.Add(1)
			<-release
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	defer close(release)
	sess := capturedSession(t, []*capture.Exchange{ex{url: srv.URL + "/api/hang?q=1&page=2", status: 200, respH: []string{"Content-Type: application/json"}}.build()})
	set := ActiveSettings{Targets: []string{srv.URL + "/api"}, RateLimit: 1000, Discovery: DiscoverySettings{Sources: []string{}}}
	snd := repeater.New(nil, 1<<20, false)
	defer snd.Close()
	start := time.Now()
	if err := ActiveAll(t.Context(), sess, NewResult(), set, snd.Send); err != nil {
		t.Fatal(err)
	}
	if n := hangs.Load(); n != 1 {
		t.Errorf("hanging endpoint got %d requests, want 1 (the baseline)", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("scan took %v", d)
	}
}
