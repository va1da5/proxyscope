package security

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
	"proxyscope/internal/vulndb"
)

func TestBodyCacheReplaysFindings(t *testing.T) {
	st := newScanState(nil, nil)
	page := func(extra ...string) *capture.Exchange {
		return ex{url: "https://a.example/err", status: 500, respH: append([]string{"Content-Type: text/html"}, extra...),
			body: "Traceback (most recent call last)\n  File app.py"}.build()
	}
	first, _ := st.process(page())
	again, _ := st.process(page())
	if !reflect.DeepEqual(rulesOf(first), rulesOf(again)) {
		t.Fatalf("cached result differs:\n%v\n%v", rulesOf(first), rulesOf(again))
	}
	if _, hit := check(page(), &st.cache); !hit {
		t.Fatal("identical response not served from the cache")
	}
	// Same body, different headers: header rules are still decided per response.
	ok := func(extra ...string) *capture.Exchange {
		return ex{url: "https://a.example/", status: 200, respH: append(append([]string{}, goodHTML...), extra...), body: "<p>same</p>"}.build()
	}
	without := ok()
	without.Response.Headers = slicesDelete(without.Response.Headers, "Referrer-Policy")
	st.process(ok())
	fs, _ := st.process(without)
	if !contains(rulesOf(fs), "referrer-policy-missing|") {
		t.Error("header rule skipped for a cached body")
	}
}

func slicesDelete(hs []capture.Header, name string) []capture.Header {
	var out []capture.Header
	for _, h := range hs {
		if h.Name != name {
			out = append(out, h)
		}
	}
	return out
}

func rulesOf(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule+"|"+f.Where)
	}
	return out
}

// Parallel workers must not change the result: same issues, same counts, same examples.
func TestParallelScanMatchesSequential(t *testing.T) {
	var exs []*capture.Exchange
	for i := range 60 {
		switch i % 4 {
		case 0:
			exs = append(exs, ex{url: fmt.Sprintf("https://a.example/p/%d?token=t", i), status: 200, respH: []string{"Content-Type: text/html"}, body: "<p>x</p>"}.build())
		case 1:
			exs = append(exs, ex{url: "https://b.example/poll", status: 500, respH: []string{"Content-Type: text/plain"}, body: "You have an error in your SQL syntax"}.build())
		case 2:
			exs = append(exs, ex{url: "https://b.example/login", status: 200, respH: []string{"Set-Cookie: sessionid=abc; Path=/", "Server: nginx/1.18.0"}}.build())
		default:
			exs = append(exs, ex{url: fmt.Sprintf("https://c.example/item/%d", i), status: 200, respH: []string{"Content-Type: application/json"}, body: `{"upstream":"10.0.0.5"}`}.build())
		}
	}
	sess := capturedSession(t, exs)
	seq, par := NewResult(), NewResult()
	if err := ScanAll(t.Context(), sess, seq, nil, 1); err != nil {
		t.Fatal(err)
	}
	if err := ScanAll(t.Context(), sess, par, nil, 4); err != nil {
		t.Fatal(err)
	}
	if seq.Done != 60 || par.Done != 60 {
		t.Fatalf("done %d / %d", seq.Done, par.Done)
	}
	if !reflect.DeepEqual(seq.Groups, par.Groups) {
		for k, g := range seq.Groups {
			if p := par.Groups[k]; p == nil || p.Count != g.Count || !reflect.DeepEqual(p.Examples, g.Examples) {
				t.Errorf("%s: sequential %+v, parallel %+v", k, g, p)
			}
		}
		t.Fatal("parallel scan differs from sequential")
	}
	if g := seq.Groups["sql-error|b.example|GET|/poll|MySQL"]; g == nil || g.Count != 15 {
		t.Errorf("cached repeats must still be counted: %+v", g)
	}
	if !reflect.DeepEqual(seq.Components, par.Components) {
		t.Error("components differ between sequential and parallel scans")
	}
}

// Which pages get the body fingerprint and which script copy gets retire.js is fixed by capture
// order, so parallel scans report the same components every run.
func TestParallelComponentsDeterministic(t *testing.T) {
	var exs []*capture.Exchange
	for i := range 60 {
		body := "<p>page</p>"
		if i >= 49 && i <= 52 { // only these carry the version marker; #49 is within the first 50
			body = `<meta name="generator" content="WordPress 5.8.1"><p>page</p>`
		}
		exs = append(exs, ex{url: fmt.Sprintf("https://d.example/p/%d", i), status: 200, respH: []string{"Content-Type: text/html"}, body: body}.build())
	}
	// The same script URL twice, with different contents: only the first copy is matched.
	exs = append(exs,
		ex{url: "https://d.example/lib.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: "/*! jQuery v1.8.3 */"}.build(),
		ex{url: "https://d.example/lib.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: "/*! jQuery v3.5.0 */"}.build())
	sess := capturedSession(t, exs)
	rj, err := vulndb.ParseRetire([]byte(`{"jquery":{"extractors":{"filecontent":["/\\*!? jQuery v(§§version§§)"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	scan := func(workers int) *Result {
		r := NewResult()
		st := newScanState(rj, sess.List(store.Filter{}))
		if err := scanItems(t.Context(), sess, sess.List(store.Filter{}), 0, workers, st, func(context.Context) error { return nil },
			func(i int, ex *capture.Exchange, fs []Finding, cs []Component) {
				if ex != nil {
					r.Add(ex, fs)
					r.addComponents(ex.ID, cs)
				}
				r.Done = i + 1
			}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	want := scan(1)
	names := map[string]bool{}
	for _, c := range want.Components {
		names[c.Name+" "+c.Version] = true
	}
	if !names["WordPress 5.8.1"] || !names["jquery 1.8.3"] || names["jquery 3.5.0"] {
		t.Fatalf("components: %v", names)
	}
	for range 6 {
		if got := scan(8); !reflect.DeepEqual(got.Components, want.Components) {
			t.Fatalf("parallel scan found different components:\n%v\nwant\n%v", got.Components, want.Components)
		}
	}
}
