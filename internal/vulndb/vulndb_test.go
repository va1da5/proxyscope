package vulndb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const retireFixture = `{
 "retire-example": {"extractors": {}},
 "jquery": {
  "extractors": {
   "filename": ["jquery-(§§version§§)(\\.min)?\\.js"],
   "filecontent": ["/\\*!? jQuery v(§§version§§)", "(?<=lookbehind)(§§version§§)"]
  },
  "vulnerabilities": [
   {"below": "1.9.0b1", "severity": "medium", "identifiers": {"summary": "Selector as HTML", "CVE": ["CVE-2012-6708"]}},
   {"atOrAbove": "1.2.0", "below": "3.5.0", "severity": "medium", "identifiers": {"summary": "XSS in htmlPrefilter", "CVE": ["CVE-2020-11022"]}}
  ]
 }
}`

const nvdFixture = `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2021-23017",
 "descriptions":[{"lang":"es","value":"x"},{"lang":"en","value":"Resolver off-by-one"}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.7,"baseSeverity":"HIGH"}}],"cvssMetricV2":[{"cvssData":{"baseScore":6.8},"baseSeverity":"MEDIUM"}]},
 "configurations":[{"nodes":[{"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*","versionEndExcluding":"1.19.3.2"},
   {"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*","versionEndExcluding":"1.20.1"}]}]}]}}]}`

const eolFixture = `{"result":{"name":"nginx","identifiers":[{"type":"purl","id":"pkg:generic/nginx"},{"type":"cpe","id":"cpe:2.3:a:f5:nginx"}],
 "releases":[{"name":"1.27","isEol":false,"latest":{"name":"1.27.4"}},{"name":"1.18","isEol":true,"eolFrom":"2021-04-20","latest":{"name":"1.18.0"}},{"name":"1","isEol":true}]}}`

func testDB(t *testing.T, h http.HandlerFunc) (*DB, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	d := New(t.TempDir())
	d.RetireURL, d.KEVURL = srv.URL+"/retire", srv.URL+"/kev"
	d.EOLProductsURL, d.EOLProductURL = srv.URL+"/eol", srv.URL+"/eol/%s"
	d.NVDURL, d.NVDDelay = srv.URL+"/nvd", 0
	return d, &hits
}

func TestRetire(t *testing.T) {
	r, err := ParseRetire([]byte(retireFixture))
	if err != nil {
		t.Fatal(err)
	}
	det := r.Detect("https://cdn.example/js/jquery-1.8.3.min.js?v=2", "")
	if len(det) != 1 || det[0].Name != "jquery" || det[0].Version != "1.8.3" {
		t.Fatalf("filename detection: %+v", det)
	}
	if det = r.Detect("https://a.example/bundle.js", "/*! jQuery v3.4.1 | (c) OpenJS"); len(det) != 1 || det[0].Version != "3.4.1" {
		t.Fatalf("content detection: %+v", det)
	}
	if got := len(r.Vulns("jquery", "1.8.3")); got != 2 {
		t.Errorf("1.8.3 vulns = %d, want 2", got)
	}
	if got := len(r.Vulns("jquery", "3.4.1")); got != 1 {
		t.Errorf("3.4.1 vulns = %d, want 1", got)
	}
	if got := len(r.Vulns("jquery", "3.5.0")); got != 0 {
		t.Errorf("3.5.0 vulns = %d, want 0 (below is exclusive)", got)
	}
	if got := len(r.Vulns("jquery", "1.1.0")); got != 1 {
		t.Errorf("1.1.0 vulns = %d, want 1 (atOrAbove)", got)
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.9.0b1", "1.9.0", -1}, {"1.9.0", "1.9.1", -1}, {"1.10", "1.9", 1}, {"1.9.0", "1.9", 0}, {"1.9.1", "1.9", 1},
		{"1.9", "1.9.0b1", 1}, {"2.0.0-rc.1", "2.0.0", -1}, {"2.0.0-alpha", "2.0.0-beta", -1},
		{"1.2.3", "1.2.3", 0}, {"01.2", "1.2", 0}, {"3.5.0", "3.4.1", 1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFetchCacheAndFallback(t *testing.T) {
	up := true
	d, hits := testDB(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !up:
			http.Error(w, "down", http.StatusBadGateway)
		case r.URL.Path == "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-23017"}]}`))
		case r.URL.Path == "/eol/nginx":
			w.Write([]byte(eolFixture))
		default:
			http.NotFound(w, r)
		}
	})
	ctx := context.Background()
	kev, warn, err := d.KEV(ctx)
	if err != nil || warn != "" || !kev["CVE-2021-23017"] {
		t.Fatalf("KEV: %v %q %v", kev, warn, err)
	}
	d.KEV(ctx)
	if hits.Load() != 1 {
		t.Fatalf("cache not used: %d requests", hits.Load())
	}

	// Unknown product: 404 is cached too.
	if _, _, err := d.EOL(ctx, "nosuch"); err != ErrNotFound {
		t.Fatalf("unknown product: %v", err)
	}
	d.EOL(ctx, "nosuch")
	if hits.Load() != 2 {
		t.Fatalf("404 not cached: %d requests", hits.Load())
	}
	if _, _, err := d.EOL(ctx, "../etc"); err != ErrNotFound {
		t.Fatal("bad slug reached the network")
	}

	p, _, err := d.EOL(ctx, "nginx")
	if err != nil || p.CPE != "cpe:2.3:a:f5:nginx" {
		t.Fatalf("EOL: %+v %v", p, err)
	}
	if r := p.Release("1.18.0"); r == nil || r.Name != "1.18" || !r.IsEol {
		t.Fatalf("release 1.18.0: %+v", r)
	}
	if r := p.Release("1.27.4"); r == nil || r.IsEol {
		t.Fatalf("release 1.27.4: %+v", r)
	}
	if r := p.Release("2.0"); r != nil {
		t.Fatalf("release 2.0 should be unknown: %+v", r)
	}

	// Expired cache + source down: stale data with a warning.
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(filepath.Join(d.Dir, "kev.json"), old, old)
	up = false
	kev, warn, err = d.KEV(ctx)
	if err != nil || !kev["CVE-2021-23017"] || !strings.Contains(warn, "using cached") {
		t.Fatalf("stale fallback: %v %q %v", kev, warn, err)
	}
	// No cache + source down: an error, never silent empty data.
	if _, _, err := d.Products(ctx); err == nil {
		t.Fatal("missing data reported as success")
	}
}

func TestNVD(t *testing.T) {
	var query string
	d, hits := testDB(t, func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query().Get("virtualMatchString")
		w.Write([]byte(nvdFixture))
	})
	d.NVDDelay = 50 * time.Millisecond
	ctx := context.Background()
	cves, _, err := d.NVD(ctx, "cpe:2.3:a:f5:nginx", "1.18.0")
	if err != nil || len(cves) != 1 {
		t.Fatalf("NVD: %+v %v", cves, err)
	}
	c := cves[0]
	if query != "cpe:2.3:a:f5:nginx:1.18.0" || c.Score != 7.7 || c.Summary != "Resolver off-by-one" || c.FixedIn != "1.20.1" || c.Severity != "high" {
		t.Fatalf("parsed %+v (query %q)", c, query)
	}
	start := time.Now()
	d.NVD(ctx, "cpe:2.3:a:f5:nginx", "1.18.0") // cached: no wait, no request
	d.NVD(ctx, "cpe:2.3:a:f5:nginx", "1.19.0")
	if hits.Load() != 2 {
		t.Fatalf("requests = %d, want 2", hits.Load())
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Fatal("NVD requests not spaced out")
	}
	if _, _, err := d.NVD(ctx, "cpe:2.3:a:f5:nginx", "1:2"); err != ErrNotFound {
		t.Fatal("injected version reached the network")
	}
}
