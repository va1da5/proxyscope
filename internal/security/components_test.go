package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"proxyscope/internal/vulndb"
)

const (
	retireJSON = `{"jquery":{"extractors":{"filename":["jquery-(§§version§§)(\\.min)?\\.js"]},
	  "vulnerabilities":[{"below":"3.5.0","severity":"medium","identifiers":{"summary":"XSS in htmlPrefilter","CVE":["CVE-2020-11022"]}}]}}`
	kevJSON      = `{"vulnerabilities":[{"cveID":"CVE-2021-23017"}]}`
	productsJSON = `{"result":[{"name":"nginx"},{"name":"jquery"}]}`
	nginxEOL     = `{"result":{"name":"nginx","identifiers":[{"type":"cpe","id":"cpe:2.3:a:f5:nginx"}],
	  "releases":[{"name":"1.27","isEol":false,"latest":{"name":"1.27.4"}},{"name":"1.18","isEol":true,"eolFrom":"2021-04-20"}]}}`
	nvdJSON = `{"vulnerabilities":[{"cve":{"id":"CVE-2021-23017","descriptions":[{"lang":"en","value":"Resolver off-by-one"}],
	  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.7,"baseSeverity":"HIGH"}}]}}},
	  {"cve":{"id":"CVE-2009-0001","descriptions":[{"lang":"en","value":"Old bug"}],"metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":5.0},"baseSeverity":"MEDIUM"}]}}}]}`
)

func vulnServer(t *testing.T, up *bool) *vulndb.DB {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !*up {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		body := map[string]string{"/retire": retireJSON, "/kev": kevJSON, "/eol": productsJSON, "/eol/nginx": nginxEOL, "/nvd": nvdJSON}[r.URL.Path]
		if body == "" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	d := vulndb.New(t.TempDir())
	d.RetireURL, d.KEVURL, d.EOLProductsURL, d.EOLProductURL, d.NVDURL, d.NVDDelay =
		srv.URL+"/retire", srv.URL+"/kev", srv.URL+"/eol", srv.URL+"/eol/%s", srv.URL+"/nvd", 0
	return d
}

func TestComponentMatching(t *testing.T) {
	up := true
	db := vulnServer(t, &up)
	ctx := context.Background()
	rj, _, rerr := loadRetire(ctx, db)
	if rerr != "" {
		t.Fatal(rerr)
	}

	r := NewResult()
	server := ex{url: "https://shop.example/", status: 200, respH: []string{"Server: nginx/1.18.0 (Ubuntu)", "Content-Type: text/html"}, body: "<p>"}.build()
	script := ex{url: "https://shop.example/js/jquery-3.4.1.min.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: "x"}.build()
	script.ID = 2
	page := ex{url: "https://shop.example/home", status: 200, respH: []string{"Content-Type: text/html"}, body: `<script src="/js/jquery-3.4.1.min.js"></script>`}.build()
	page.ID = 3
	r.addComponents(server.ID, detectComponents(server, rj))
	r.addComponents(script.ID, detectComponents(script, rj))
	r.addComponents(page.ID, detectComponents(page, rj)) // the same jQuery, seen by the fingerprinter
	if len(r.Components) != 3 {
		t.Fatalf("components: %+v", r.Components)
	}
	r.applyMatch(matchComponents(ctx, db, rj, r.componentList()), "", "")
	if r.VulnError != "" {
		t.Fatal(r.VulnError)
	}

	rep := r.Report(Settings{})
	got := map[string]Issue{}
	for _, is := range rep.Issues {
		got[is.Rule+" "+is.Where] = is
	}
	ng, ok := got["vulnerable-component Nginx 1.18.0"]
	if !ok {
		t.Fatalf("nginx not reported vulnerable: %v", got)
	}
	if ng.Severity != Critical || !strings.Contains(ng.Evidence, "KNOWN EXPLOITED") || !strings.Contains(ng.Evidence, "Distribution build") {
		t.Errorf("KEV should make it critical and the distro note should show:\n%s", ng.Evidence)
	}
	if strings.Index(ng.Evidence, "CVE-2021-23017") > strings.Index(ng.Evidence, "CVE-2009-0001") {
		t.Error("advisories not sorted by severity")
	}
	if _, ok := got["eol-component Nginx 1.18.0"]; !ok {
		t.Error("nginx 1.18 is end of life")
	}
	jq, ok := got["vulnerable-component jquery 3.4.1"]
	if !ok || jq.Severity != Medium || !strings.Contains(jq.Evidence, "fixed in 3.5.0") {
		t.Errorf("jquery: %+v", jq)
	}
	for k := range got {
		if strings.Contains(k, "jQuery") {
			t.Errorf("library reported twice: %s", k)
		}
	}
	if rep.Components != 3 {
		t.Errorf("report components = %d", rep.Components)
	}

	// A rerun replaces earlier component findings instead of piling up.
	r.applyMatch(matchComponents(ctx, db, rj, r.componentList()), "", "")
	if n := len(r.Report(Settings{}).Issues); n != len(rep.Issues) {
		t.Errorf("rerun changed issue count %d → %d", len(rep.Issues), n)
	}

	// Sources down with nothing cached: the result says the check is incomplete.
	up = false
	db2 := vulnServer(t, &up)
	rj2, _, rerr2 := loadRetire(ctx, db2)
	r.applyMatch(matchComponents(ctx, db2, rj2, r.componentList()), "", rerr2)
	if r.VulnError == "" || !strings.Contains(r.VulnError, "retire.js") {
		t.Fatalf("outage not reported: %q", r.VulnError)
	}
}

func TestVersionCleanup(t *testing.T) {
	x := ex{url: "https://a.example/", status: 200, respH: []string{"X-Powered-By: PHP/7.4.3-4ubuntu2", "Content-Type: text/html"}, body: "<p>"}.build()
	cs := detectComponents(x, nil)
	if len(cs) != 1 || cs[0].Version != "7.4.3" || !cs[0].Distro {
		t.Fatalf("components: %+v", cs)
	}
}

func TestDistroFromServerComment(t *testing.T) {
	for _, os := range []string{"Red Hat Enterprise Linux", "Rocky Linux", "AlmaLinux", "Alpine", "CentOS"} {
		x := ex{url: "https://a.example/", status: 200, respH: []string{"Server: Apache/2.4.37 (" + os + ")"}}.build()
		if cs := detectComponents(x, nil); len(cs) != 1 || !cs[0].Distro {
			t.Errorf("%s: %+v", os, cs)
		}
	}
}
