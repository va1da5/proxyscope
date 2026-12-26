package analytics

import (
	"slices"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

func page(url, referer, ct, body string) *capture.Exchange {
	return &capture.Exchange{Kind: capture.KindHTTP, HasResponse: true,
		Request:  capture.Request{Method: "GET", URL: url, Message: capture.Message{Headers: []capture.Header{{Name: "Referer", Value: referer}}}},
		Response: capture.Response{Status: 200, Message: capture.Message{Headers: []capture.Header{{Name: "Content-Type", Value: ct}}, Body: []byte(body), BodySize: int64(len(body))}}}
}

func TestExtractRefs(t *testing.T) {
	for name, c := range map[string]struct {
		ex   *capture.Exchange
		want []string
	}{
		"html": {page("https://a.com/docs/x", "", "text/html; charset=utf-8", `
			<link rel="preconnect" href="https://fonts.example/"><link rel=stylesheet href=/s.css>
			<!-- <a href="/commented">x</a> -->
			<a href="../old?a=1&amp;b=2#top">x</a> <a href="#frag">y</a> <a href="mailto:a@b.c">m</a>
			<img srcset="/i-1.png 1x, /i-2.png 2x"><form action='/save'></form>
			<script src="//cdn.com/app.js"></script><script>if (a < b) fetch("/api/list?x=1"); var s = "<a href='/markup-in-js'>"</script>`),
			[]string{"style https://a.com/s.css", "link https://a.com/old?a=1&b=2", "media https://a.com/i-1.png", "media https://a.com/i-2.png",
				"form https://a.com/save", "script https://cdn.com/app.js", "js https://a.com/api/list", "js https://a.com/markup-in-js"}},
		"base tag": {page("https://a.com/x", "", "text/html", `<base href="/v2/"><a href="p">x</a>`), []string{"link https://a.com/v2/p"}},
		"js": {page("https://cdn.com/js/app.js", "https://a.com/", "application/javascript",
			"get('/api/users');get('/api/'+id);r('/users/:id');x=`/t/{id}`;import('./chunk-1.js');s.replace('/g','');u='https://b.com/v1'"),
			[]string{"js https://a.com/api/users", "js https://b.com/v1", "js https://cdn.com/js/chunk-1.js"}},
		"css":  {page("https://a.com/css/s.css", "", "text/css", `@import "base.css"; a{background:url( '../i.png' )} b{src:url(data:x)}`), []string{"css https://a.com/css/base.css", "css https://a.com/i.png"}},
		"json": {page("https://a.com/x", "", "application/json", `{"next":"https:\/\/a.com\/p2","path":"/ignored","html":"<a href=\\"https://a.com/x\\">"}`), []string{"json https://a.com/p2"}},
	} {
		var got []string
		for _, r := range extractRefs(c.ex) {
			got = append(got, r.Kind+" "+r.URL)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
}

func TestLinkStates(t *testing.T) {
	home := page("https://a.com/", "", "text/html", `<a href="/gone">1</a><a href="/removed">2</a><a href="/new">3</a><a href="/ok?v=2">4</a>
		<a href="/checked">5</a><script src="/missing.js"></script><a href="https://ext.com/p">6</a><a href="https://nohost.a.com/p">7</a>
		<a href="https://A.com">home</a><a href="https://a.com:443/#top">home</a>`)
	sums := []capture.Summary{
		{ID: 1, Kind: "http", Method: "GET", URL: "https://a.com/", Host: "a.com", Path: "/", Status: 200, ContentType: "text/html"},
		{ID: 2, Kind: "http", Method: "GET", URL: "https://a.com/gone", Host: "a.com", Path: "/gone", Status: 404},
		{ID: 3, Kind: "http", Method: "GET", URL: "https://a.com/removed", Host: "a.com", Path: "/removed", Status: 200},
		{ID: 4, Kind: "http", Method: "GET", URL: "https://a.com/removed", Host: "a.com", Path: "/removed", Status: 410},
		{ID: 5, Kind: "http", Method: "GET", URL: "https://a.com/ok?v=1", Host: "a.com", Path: "/ok?v=1", Status: 200},
		{ID: 6, Kind: "http", Method: "POST", URL: "https://a.com/new", Host: "a.com", Path: "/new", Status: 404},
	}
	facts := map[uint64]*Facts{1: extract(home)}
	checks := map[string]Check{"https://a.com/checked": {Status: 200, HTML: true}, "https://a.com/missing.js": {Status: 200, HTML: true},
		"https://nohost.a.com/p": {Err: "no such host"}}
	r := Build(sums[:1], sums, "", nil, facts, checks) // filtered to the page: the rest still counts as captured
	got := map[string]string{}
	for _, b := range r.Links.Broken {
		got[b.URL] = b.State
		if len(b.Sources) != 1 || b.Sources[0].ID != 1 {
			t.Errorf("%s sources %+v", b.URL, b.Sources)
		}
	}
	want := map[string]string{"https://a.com/gone": LinkDead, "https://a.com/removed": LinkDead, "https://a.com/missing.js": LinkDead, "https://nohost.a.com/p": LinkUnreachable}
	if len(got) != len(want) {
		t.Fatalf("broken %v, want %v", got, want)
	}
	for u, st := range want {
		if got[u] != st {
			t.Errorf("%s is %q, want %q", u, got[u], st)
		}
	}
	if r.Links.Unvisited != 1 || r.Links.Exists != 1 || r.Links.External != 1 {
		t.Errorf("links %+v", r.Links)
	}
	// Only links to captured hosts would be requested, never the external one.
	if u := r.Links.URLs(); !slices.Equal(u, []string{"https://a.com/new", "https://a.com/checked", "https://a.com/missing.js"}) {
		t.Errorf("would check %v", u)
	}
	root := r.Tree[0]
	if root.Name != "a.com" || root.Count != 1 || root.Refs != 2 || root.Dead != 3 {
		t.Errorf("tree root %+v", root)
	}
	for _, c := range root.Children {
		if c.Name == "missing.js" && c.State != LinkDead || c.Name == "new" && c.State != LinkUnvisited {
			t.Errorf("node %+v", c)
		}
	}
}

func TestIndexIsSavedAndGrows(t *testing.T) {
	mgr, _ := store.NewManager(t.TempDir())
	rec, err := store.NewRecorder(mgr, store.NewHub(), 16)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	defer rec.Close()
	sess := mgr.Live()
	submit := func(body string) {
		n := sess.Count()
		ex := page("https://a.com/", "", "text/html", body)
		ex.ID = rec.NextID()
		rec.Submit(ex)
		for sess.Count() == n {
			time.Sleep(time.Millisecond)
		}
	}
	wait := func(x *Indexes) Report {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			ix := x.Get(sess)
			ix.Update(sess, true)
			items := sess.List(store.Filter{})
			r := ix.Report(items, items, "", nil)
			ix.mu.RLock()
			idle := ix.done == nil && !ix.dirty
			ix.mu.RUnlock()
			if r.Pending == 0 && idle {
				return r
			}
			if time.Now().After(deadline) {
				t.Fatalf("still %d pending", r.Pending)
			}
		}
	}
	var x Indexes
	submit(`<a href="/one">`)
	if r := wait(&x); r.Links.Unvisited != 1 {
		t.Fatalf("links %+v", r.Links)
	}
	submit(`<a href="/two">`)
	x.Get(sess).SetCheck("https://a.com/one", Check{Status: 404})
	if r := wait(&x); r.Links.Unvisited != 1 || len(r.Links.Broken) != 1 {
		t.Fatalf("after growing: %+v", r.Links)
	}

	// A new process reads the sidecar instead of the capture.
	reopened := openIndex(store.IndexPath(sess.Path))
	items := sess.List(store.Filter{})
	if r := reopened.Report(items, items, "", nil); r.Pending != 0 || len(r.Links.Broken) != 1 {
		t.Fatalf("reopened: pending %d links %+v", r.Pending, r.Links)
	}
}
