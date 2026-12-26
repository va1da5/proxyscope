package api

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/config"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/scripts"
	"proxyscope/internal/store"
)

func newTestServer(t *testing.T) (*httptest.Server, *store.Manager) {
	t.Helper()
	dir := t.TempDir()
	mgr, err := store.NewManager(filepath.Join(dir, "captures"))
	if err != nil {
		t.Fatal(err)
	}
	hub := store.NewHub()
	rec, err := store.NewRecorder(mgr, hub, 256)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := rules.Load("", rules.LoadOptions{})
	sc, err := scripts.New(filepath.Join(dir, "scripts"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Cfg: &config.Config{UIListen: "127.0.0.1:1"}, Mgr: mgr, Rec: rec, Hub: hub, Rules: rs, Scripts: sc, Repeater: repeater.New(rec, 1<<20, false)}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); rec.Close(); mgr.Close() })
	return ts, mgr
}

func post(t *testing.T, url string, body any, withHeader bool) *http.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if withHeader {
		req.Header.Set("X-ProxyScope", "1")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestStateChangingRequestsNeedHeader(t *testing.T) {
	ts, _ := newTestServer(t)
	res := post(t, ts.URL+"/api/repeat/send", map[string]any{"requests": []any{}}, false)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-ProxyScope header, got %d", res.StatusCode)
	}
	res, _ = http.Get(ts.URL + "/api/scripts")
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("GET must not need the header, got %d", res.StatusCode)
	}
}

type line struct {
	I      int             `json:"i"`
	Result repeater.Result `json:"result"`
}

func TestRepeatSendBatch(t *testing.T) {
	ts, mgr := newTestServer(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Got-Host", r.Host)
			w.Header().Set("X-Got-Auth", r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			w.Write(b)
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			io.WriteString(gz, "decompressed!")
			gz.Close()
		case "/redirect":
			http.Redirect(w, r, "/echo", http.StatusFound)
		case "/slow":
			time.Sleep(300 * time.Millisecond)
			io.WriteString(w, "late")
		}
	}))
	defer up.Close()

	body := map[string]any{"requests": []map[string]any{
		{"method": "POST", "url": up.URL + "/echo", "body": `{"id":1}`, "record": true, "runId": "r1",
			"headers": []map[string]string{{"name": "Authorization", "value": "Bearer x"}, {"name": "Host", "value": "custom.test"}, {"name": "Content-Length", "value": "999"}}},
		{"method": "GET", "url": up.URL + "/gzip", "headers": []map[string]string{{"name": "Accept-Encoding", "value": "gzip"}}},
		{"method": "GET", "url": up.URL + "/redirect"},
		{"method": "GET", "url": up.URL + "/redirect", "followRedirects": true},
		{"method": "GET", "url": up.URL + "/slow", "timeoutMs": 50},
		{"method": "GET", "url": "ftp://nope"},
	}}
	res := post(t, ts.URL+"/api/repeat/send", body, true)
	defer res.Body.Close()
	if res.StatusCode != 200 {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	got := map[int]repeater.Result{}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		got[l.I] = l.Result
	}
	if len(got) != 6 {
		t.Fatalf("got %d results", len(got))
	}
	echo := got[0]
	hdr := func(r repeater.Result, n string) string {
		for _, h := range r.Headers {
			if strings.EqualFold(h.Name, n) {
				return h.Value
			}
		}
		return ""
	}
	if echo.Status != 200 || echo.Body != `{"id":1}` || hdr(echo, "X-Got-Host") != "custom.test" || hdr(echo, "X-Got-Auth") != "Bearer x" {
		t.Fatalf("echo: %+v", echo)
	}
	if echo.ExchangeID == 0 {
		t.Fatal("recorded request should report its exchange id")
	}
	if got[1].Body != "decompressed!" {
		t.Fatalf("gzip body should be decoded for scripts: %q", got[1].Body)
	}
	if got[2].Status != 302 || got[3].Status != 200 {
		t.Fatalf("redirect handling: no-follow=%d follow=%d", got[2].Status, got[3].Status)
	}
	if !strings.Contains(got[4].Error, "timed out") {
		t.Fatalf("timeout error: %q", got[4].Error)
	}
	if !strings.Contains(got[5].Error, "invalid URL") {
		t.Fatalf("invalid URL error: %q", got[5].Error)
	}

	// Only the request with record:true is captured, with repeater tags.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && mgr.Live().Count() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	items := mgr.Live().List(store.Filter{})
	if len(items) != 1 || strings.Join(items[0].Tags, ",") != "repeater,run:r1" {
		t.Fatalf("recorded: %+v", items)
	}
}

func TestScriptsCRUD(t *testing.T) {
	ts, _ := newTestServer(t)
	put := func(name string, doc string) *http.Response {
		req, _ := http.NewRequest("PUT", ts.URL+"/api/scripts/"+name, strings.NewReader(doc))
		req.Header.Set("X-ProxyScope", "1")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := put("login%20flow", `{"script":"x"}`); res.StatusCode != 200 {
		t.Fatalf("put: %d", res.StatusCode)
	}
	if res := put("..%2Fescape", `{}`); res.StatusCode != 400 {
		t.Fatalf("path traversal name must be rejected, got %d", res.StatusCode)
	}
	res, _ := http.Get(ts.URL + "/api/scripts/login%20flow")
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != `{"script":"x"}` {
		t.Fatalf("get: %s", b)
	}
	res, _ = http.Get(ts.URL + "/api/scripts")
	var list []scripts.Info
	json.NewDecoder(res.Body).Decode(&list)
	res.Body.Close()
	if len(list) != 1 || list[0].Name != "login flow" {
		t.Fatalf("list: %+v", list)
	}
	req, _ := http.NewRequest("DELETE", ts.URL+"/api/scripts/login%20flow", nil)
	req.Header.Set("X-ProxyScope", "1")
	res, _ = http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatalf("delete: %d", res.StatusCode)
	}
}
