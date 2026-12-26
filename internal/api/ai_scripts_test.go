package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/store"
)

func postCtx(t *testing.T, ctx context.Context, url string, body any) (int, *http.Response) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	req.Header.Set("X-ProxyScope", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res
}

// The test plays the browser tab, one that doesn't care about limits.
func TestAIScriptStaysWithinWhatWasApproved(t *testing.T) {
	s, ts := newAIServer(t)
	hits := []string{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "http://other.example/", http.StatusFound)
		}
	}))
	defer site.Close()
	host := strings.TrimPrefix(site.URL, "http://")
	s.Repeater.Send(context.Background(), repeater.Request{Method: "GET", URL: site.URL + "/login", Record: true, Headers: []capture.Header{{Name: "Authorization", Value: "Bearer real"}}})
	for deadline := time.Now().Add(5 * time.Second); s.Mgr.Live().Count() != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not recorded")
		}
	}
	sid := s.Mgr.Live().ID
	for name, args := range map[string]string{
		"both":     `{"script":"x","name":"y","hosts":["a"],"maxRequests":1}`,
		"no hosts": `{"script":"x","maxRequests":1}`,
		"wildcard": `{"script":"x","hosts":["*.a"],"maxRequests":1}`,
		"path":     `{"script":"x","hosts":["a/b"],"maxRequests":1}`,
		"too many": `{"script":"x","hosts":["a"],"maxRequests":501}`,
	} {
		if _, _, err := s.prepareScript(sid, json.RawMessage(args)); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	args := fmt.Sprintf(`{"script":"function data(){return [1]}\nasync function run(){}","hosts":[%q,"127.0.0.1:1"],"maxRequests":3}`, host)
	text, run, err := s.prepareScript(sid, json.RawMessage(args))
	if err != nil || !strings.Contains(text, "function data()") || !strings.Contains(text, "At most 3 requests") || !strings.Contains(text, "127.0.0.1:1 (⚠ not in") || strings.Contains(text, host+" (⚠") {
		t.Fatalf("%v: %s", err, text)
	}
	s.Scripts.Put("cleanup", json.RawMessage(`{"version":2,"mode":"script","script":"async function run(item){await send(item)}","data":{"source":"json","text":"","fileText":"[{\"method\":\"DELETE\"}]"}}`))
	if text, _, err := s.prepareScript(sid, json.RawMessage(`{"name":"cleanup","hosts":["a"],"maxRequests":5}`)); err != nil || !strings.Contains(text, "DELETE") {
		t.Errorf("the user isn't shown the saved data: %v %s", err, text)
	}
	type outcome struct {
		out string
		err error
	}
	events, unsub := s.Hub.Subscribe()
	defer unsub()
	start := func(ctx context.Context) (string, chan outcome) {
		done := make(chan outcome, 1)
		go func() { out, err := run(ctx); done <- outcome{out, err} }()
		for e := range events {
			if e.Type == "ai-script" {
				return ts.URL + "/api/ai/scripts/" + e.Data.(map[string]string)["id"], done
			}
		}
		return "", nil
	}
	at, done := start(context.Background())
	code, res := postCtx(t, context.Background(), at+"/run", nil)
	line := make([]byte, 4096)
	n, _ := res.Body.Read(line)
	if code != 200 || !strings.Contains(string(line[:n]), `"source":"script"`) {
		t.Fatalf("%d %s", code, line[:n])
	}
	if code, _ := postCtx(t, context.Background(), at+"/run", nil); code != http.StatusConflict {
		t.Errorf("a second tab ran it, too: %d", code)
	}
	sendURL := ts.URL + "/api/repeat/send?script=" + url.QueryEscape(at[strings.LastIndex(at, "/")+1:])
	send := func(rq map[string]any) string {
		_, res := postCtx(t, context.Background(), sendURL, map[string]any{"requests": []any{rq}})
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if out := send(map[string]any{"url": "http://other.example/", "method": "GET"}); !strings.Contains(out, "approved only these hosts") {
		t.Error(out)
	}
	if out := send(map[string]any{"url": "http://127.0.0.1:1/api/ai/settings", "method": "PUT"}); !strings.Contains(out, "ProxyScope") {
		t.Errorf("reached ProxyScope itself: %s", out)
	}
	send(map[string]any{"from": 1, "url": "/again"})
	if out := send(map[string]any{"url": site.URL + "/away", "method": "GET", "followRedirects": true}); !strings.Contains(out, `"status":302`) {
		t.Errorf("followed a redirect: %s", out)
	}
	send(map[string]any{"url": site.URL + "/3", "method": "GET", "record": false})
	if out := send(map[string]any{"url": site.URL + "/4", "method": "GET"}); !strings.Contains(out, "limit of 3") {
		t.Errorf("more than approved: %s", out)
	}
	if got := strings.Join(hits, ","); got != "/login Bearer real,/again Bearer real,/away ,/3 " {
		t.Errorf("sent %s", got)
	}
	postCtx(t, context.Background(), at+"/result", map[string]any{"status": "done", "total": 1, "failed": 1, "logs": []string{"hello"},
		"rows": []any{map[string]any{"item": "1", "status": 200, "exchangeId": 4, "checks": []string{"toBe(2)"}}}})
	o := <-done
	if o.err != nil || !strings.Contains(o.out, "3 of 3 requests used") || !strings.Contains(o.out, "log: hello") || !strings.Contains(o.out, "1. FAILED item 1, status 200") {
		t.Errorf("%+v", o)
	}
	if code, _ := postCtx(t, context.Background(), sendURL, map[string]any{"requests": []any{map[string]any{"url": site.URL}}}); code != http.StatusConflict {
		t.Errorf("sending after the end: %d", code)
	}
	if out, err := s.aiScriptOutput(context.Background(), sid, struct {
		Run, Offset, Limit int
		Match              string
	}{Run: 1, Match: "failed"}); err != nil || !strings.Contains(out, "of 1, the end") {
		t.Errorf("%s %v", out, err)
	}

	// The tab goes away.
	_, run, _ = s.prepareScript(sid, json.RawMessage(args))
	at, done = start(context.Background())
	tab, closeTab := context.WithCancel(context.Background())
	postCtx(t, tab, at+"/run", nil)
	closeTab()
	if o := <-done; o.err == nil || !strings.Contains(o.err.Error(), "closed or reloaded") {
		t.Errorf("%+v", o)
	}
	// No tab at all.
	s.scriptWait = 10 * time.Millisecond
	_, run, _ = s.prepareScript(sid, json.RawMessage(args))
	if _, err := run(context.Background()); err == nil || !strings.Contains(err.Error(), "none is open") {
		t.Error(err)
	}
}

func TestAllNotesReachTheAssistant(t *testing.T) {
	s, _ := newAIServer(t)
	live := s.Mgr.Live()
	n := 0
	for ; n < 1000; n++ {
		if _, err := live.SetNote(store.Note{Text: strings.Repeat("x", 300), AI: true}); err != nil {
			break
		}
	}
	if size := n * (300 + len("note 35 (user, IMPORTANT): \n")); n == 0 || size > 11_800 {
		t.Errorf("%d notes make %d characters, more than the 12,000 the assistant gets", n, size)
	}
}
