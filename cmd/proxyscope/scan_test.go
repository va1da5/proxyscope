package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHAR = `{"log":{"version":"1.2","entries":[
 {"startedDateTime":"2026-01-01T00:00:00Z","time":1,
  "request":{"method":"GET","url":"https://shop.example/login?password=hunter2","httpVersion":"HTTP/1.1","headers":[]},
  "response":{"status":200,"httpVersion":"HTTP/1.1","headers":[{"name":"Content-Type","value":"text/html"}],
   "content":{"size":3,"text":"<p>"}},"timings":{"send":0,"wait":0}}]}}`

func TestScanCommand(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "run.har")
	os.WriteFile(in, []byte(testHAR), 0o600)
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)

	// Default gate is high: nothing high here (sensitive-data-in-url is medium), so it passes.
	out := filepath.Join(dir, "report.json")
	if code := runScan([]string{"-vuln=false", "-data", data, "-format", "json", "-out", out, in}); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), `"sensitive-data-in-url"`) {
		t.Fatalf("finding missing from report: %s", b)
	}

	// The gate comes from settings.json; -fail-on overrides it.
	os.WriteFile(filepath.Join(data, "settings.json"), []byte(`{"security":{"failOn":"medium"}}`), 0o600)
	if code := runScan([]string{"-vuln=false", "-data", data, "-out", filepath.Join(dir, "x.txt"), in}); code != 1 {
		t.Fatalf("settings gate: exit %d, want 1", code)
	}
	if code := runScan([]string{"-vuln=false", "-data", data, "-fail-on", "none", "-out", filepath.Join(dir, "x.txt"), in}); code != 0 {
		t.Fatalf("-fail-on none: exit %d, want 0", code)
	}

	// Issues already in the baseline don't fail the build.
	if code := runScan([]string{"-vuln=false", "-data", data, "-baseline", out, "-out", filepath.Join(dir, "x.txt"), in}); code != 0 {
		t.Fatalf("baseline: exit %d, want 0", code)
	}

	// SARIF is valid JSON with results.
	sarif := filepath.Join(dir, "r.sarif")
	runScan([]string{"-vuln=false", "-data", data, "-format", "sarif", "-out", sarif, in})
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	b, _ = os.ReadFile(sarif)
	if err := json.Unmarshal(b, &doc); err != nil || doc.Version != "2.1.0" || len(doc.Runs[0].Results) == 0 {
		t.Fatalf("bad SARIF (%v): %s", err, b)
	}

	// Bad input is exit code 2, not a silent pass.
	if code := runScan([]string{"-vuln=false", "-data", data, filepath.Join(dir, "missing.pxc")}); code != 2 {
		t.Fatalf("missing file: exit %d, want 2", code)
	}
	os.WriteFile(filepath.Join(data, "settings.json"), []byte(`{"security":{"disabled":["typo-rule"]}}`), 0o600)
	if code := runScan([]string{"-vuln=false", "-data", data, in}); code != 2 {
		t.Fatalf("bad settings: exit %d, want 2", code)
	}
}

// The vulnerability cache is fresh, so the scan runs fully offline from these files.
func TestScanCommandMatchesComponents(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "run.har")
	os.WriteFile(in, []byte(`{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":1,
	 "request":{"method":"GET","url":"https://shop.example/","httpVersion":"HTTP/1.1","headers":[]},
	 "response":{"status":200,"httpVersion":"HTTP/1.1","headers":[{"name":"Server","value":"nginx/1.18.0"},{"name":"Content-Type","value":"text/html"}],
	  "content":{"size":3,"text":"<p>"}},"timings":{"send":0,"wait":0}}]}}`), 0o600)
	cache := filepath.Join(dir, "vulndb")
	os.MkdirAll(filepath.Join(cache, "nvd"), 0o700)
	for name, body := range map[string]string{
		"retire.json":                `{}`,
		"kev.json":                   `{"vulnerabilities":[{"cveID":"CVE-2021-23017"}]}`,
		"eol-products.json":          `{"result":[{"name":"nginx"}]}`,
		"eol-nginx.json":             `{"result":{"name":"nginx","identifiers":[{"type":"cpe","id":"cpe:2.3:a:f5:nginx"}],"releases":[{"name":"1.18","isEol":true}]}}`,
		"nvd/a_f5_nginx_1.18.0.json": `[{"id":"CVE-2021-23017","score":7.7,"summary":"Resolver off-by-one"}]`,
	} {
		os.WriteFile(filepath.Join(cache, name), []byte(body), 0o600)
	}
	out := filepath.Join(dir, "r.txt")
	if code := runScan([]string{"-data", filepath.Join(dir, "data"), "-vulndb", cache, "-out", out, in}); code != 1 {
		t.Fatalf("exit %d, want 1 (known-exploited CVE is critical)", code)
	}
	b, _ := os.ReadFile(out)
	for _, want := range []string{"Component with known vulnerabilities", "CVE-2021-23017", "KNOWN EXPLOITED", "Component past end of life"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("report lacks %q:\n%s", want, b)
		}
	}
}

func TestScanActiveNeedsTargets(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "run.har")
	os.WriteFile(in, []byte(testHAR), 0o600)
	if code := runScan([]string{"-vuln=false", "-active", "-data", dir, "-out", filepath.Join(dir, "x"), in}); code != 2 {
		t.Fatalf("-active without targets: exit %d, want 2", code)
	}
}
