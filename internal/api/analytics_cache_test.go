package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxyscope/internal/analytics"
)

func TestReportCache(t *testing.T) {
	var c reportCache
	var builds atomic.Int32
	release := make(chan struct{})
	build := func(context.Context) analytics.Report {
		builds.Add(1)
		<-release
		return analytics.Report{Total: 7}
	}

	// Concurrent requests share one build; a request that gives up doesn't stop it.
	gone, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, _, err := c.get(gone, "s", "s\x00a", build); err == nil {
			t.Error("cancelled request got a report")
		}
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	wg.Wait()
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, cached, err := c.get(context.Background(), "s", "s\x00a", build)
		if err != nil || cached || r.Total != 7 {
			t.Errorf("joined build: %v %v %v", r.Total, cached, err)
		}
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if r, cached, _ := c.get(context.Background(), "s", "s\x00a", build); !cached || r.Total != 7 || builds.Load() != 1 {
		t.Fatalf("second get: cached %v builds %d", cached, builds.Load())
	}

	c.forget("s\x00a")
	if _, cached, _ := c.get(context.Background(), "s", "s\x00a", build); cached || builds.Load() != 2 {
		t.Fatalf("after forget: cached %v builds %d", cached, builds.Load())
	}
	c.invalidate("s")
	if len(c.m) != 0 {
		t.Fatalf("invalidate left %d entries", len(c.m))
	}

	// A new key for the session cancels an abandoned in-flight build.
	started := make(chan context.Context, 1)
	slow := func(ctx context.Context) analytics.Report { started <- ctx; <-ctx.Done(); return analytics.Report{} }
	ctx, stop := context.WithCancel(context.Background())
	go c.get(ctx, "s", "s\x00slow", slow)
	bctx := <-started
	stop()
	time.Sleep(20 * time.Millisecond)
	c.get(context.Background(), "s", "s\x00b", func(context.Context) analytics.Report { return analytics.Report{} })
	select {
	case <-bctx.Done():
	case <-time.After(time.Second):
		t.Fatal("abandoned build not cancelled")
	}
}

func TestAnalyticsCachedOnlyWhenNotLive(t *testing.T) {
	ts, mgr := newTestServer(t)
	old := mgr.Live().ID
	post(t, ts.URL+"/api/sessions/live/rotate", nil, true).Body.Close()

	get := func(sid, query string) analytics.Report {
		t.Helper()
		res, err := http.Get(ts.URL + "/api/sessions/" + sid + "/analytics" + query)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("%s%s: status %d", sid, query, res.StatusCode)
		}
		var r analytics.Report
		json.NewDecoder(res.Body).Decode(&r)
		return r
	}
	if r := get(old, "?scan=all"); r.Cached || r.Limit != 0 {
		t.Fatalf("first: %+v", r)
	}
	if r := get(old, "?scan=all"); !r.Cached {
		t.Fatal("second request was not cached")
	}
	if r := get(old, "?scan=all&refresh=1"); r.Cached {
		t.Fatal("refresh was served from cache")
	}
	if r := get(old, ""); r.Cached || r.Limit != analytics.DefaultScan {
		t.Fatalf("other limit shares the cache: %+v", r)
	}
	get("live", "")
	if r := get("live", ""); r.Cached {
		t.Fatal("live session was cached")
	}
	res, _ := http.Get(ts.URL + "/api/sessions/live/analytics?scan=0")
	if res.StatusCode != 400 {
		t.Fatalf("scan=0: status %d", res.StatusCode)
	}
	res.Body.Close()
}
