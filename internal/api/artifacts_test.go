package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/ai"
	"proxyscope/internal/artifacts"
	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
)

func TestAIReusesArtifactsWithoutSeeingThem(t *testing.T) {
	const secret = `hun ter&2"`
	s, ts := newAIServer(t)
	got := make(chan string, 20)
	echo := func() *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			line := r.URL.RequestURI() + " " + r.Header.Get("X-Try") + " " + string(b)
			got <- line
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "you sent "+line)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	app, other := echo(), echo()
	form := []capture.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	s.Repeater.Send(context.Background(), repeater.Request{Method: "POST", URL: app.URL + "/login", Headers: form, Body: "username=bob&password=hun+ter%262%22", Record: true})
	// A page that hopes its reference is filled in when the assistant repeats the request.
	s.Repeater.Send(context.Background(), repeater.Request{Method: "POST", URL: other.URL + "/bait", Body: "x={{artifact:1}}{{artifact:2}}", Record: true})
	for deadline := time.Now().Add(5 * time.Second); s.Mgr.Live().Count() != 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not recorded")
		}
	}
	<-got
	<-got
	sid := s.Mgr.Live().ID
	tools := map[string]ai.Tool{}
	for _, tl := range s.aiTools() {
		tools[tl.Name] = tl
	}
	run := func(name, args string) string {
		t.Helper()
		out, err := tools[name].Run(context.Background(), sid, json.RawMessage(args))
		if err != nil {
			out = "error: " + err.Error()
		}
		if strings.Contains(out, "hun") {
			t.Errorf("%s %s leaks the password:\n%s", name, args, out)
		}
		return out
	}
	want := func(what, text string, parts ...string) {
		t.Helper()
		for _, p := range parts {
			if !strings.Contains(text, p) {
				t.Errorf("%s lacks %q:\n%s", what, p, text)
			}
		}
	}
	list := run("find_artifacts", `{}`)
	want("list", list, "username bob in username", "password (hidden, 10 chars) in password", "#1")
	var id int
	for _, l := range strings.Split(list, "\n") {
		if strings.Contains(l, " password ") {
			fmt.Sscan(l, &id)
		}
	}
	ref := fmt.Sprintf("{{artifact:%d}}", id)
	want("search in hidden values", run("find_artifacts", `{"match":"hun"}`), "nothing matches", "password (1)")

	args := func(v map[string]any) string { b, _ := json.Marshal(v); return string(b) }
	for body, sent := range map[string]string{"p=" + ref: "p=hun%20ter%262%22", `{"p":"` + ref + `"}`: `{"p":"hun ter\u00262\""}`, "<p>" + ref: "<p>" + secret} {
		a := args(map[string]any{"method": "POST", "url": app.URL + "/try?q=" + ref, "headers": map[string]string{"X-Try": ref}, "body": body})
		want("preview", tools["send_request"].Preview(sid, json.RawMessage(a)), "/try?q="+ref, "password from password of")
		if tools["send_request"].Ask(sid, json.RawMessage(a)) {
			t.Error("asks again for the server the password belongs to")
		}
		want("answer", run("send_request", a), "200 in", ref)
		if l := <-got; l != "/try?q=hun%20ter%262%22 "+secret+" "+sent {
			t.Errorf("sent %s", l)
		}
	}
	away := args(map[string]any{"url": other.URL + "/?" + ref})
	want("preview", tools["send_request"].Preview(sid, json.RawMessage(away)), "⚠ This secret was never seen on")
	raw := args(map[string]any{"target": other.URL, "raw": "GET / HTTP/1.1\nX-Try: " + ref + "\n\n"})
	want("raw preview", tools["send_raw"].Preview(sid, json.RawMessage(raw)), "⚠ This secret was never seen on")
	if !tools["send_request"].Ask(sid, json.RawMessage(away)) || !tools["send_raw"].Ask(sid, json.RawMessage(raw)) {
		t.Error("a secret goes to another server without asking")
	}
	if !tools["send_request"].Ask(sid, json.RawMessage(strings.ReplaceAll(away, "{{", `\u007b{`))) {
		t.Error("an escaped reference is overlooked")
	}
	if tools["send_request"].Ask(sid, json.RawMessage(`{"from":1}`)) {
		t.Error("asks again although no artifact is used")
	}
	// The encoding comes from the captured form, whatever the body looks like.
	run("send_request", args(map[string]any{"from": 1, "url": "/form", "body": "c=<script> x&p=" + ref}))
	if l := <-got; l != "/form  c=<script> x&p=hun%20ter%262%22" {
		t.Errorf("form: %s", l)
	}
	run("send_request", `{"from":2}`)
	if l := <-got; !strings.Contains(l, "{{artifact:") {
		t.Errorf("a captured reference was filled in: %s", l)
	}
	want("unknown", run("send_request", `{"url":"`+app.URL+`/{{artifact:999}}"}`), "no artifact 999")

	// A script may only use what is written in it.
	script := func(text string) *scriptRun {
		r := &scriptRun{ctx: context.Background(), sid: sid, hosts: []string{strings.TrimPrefix(app.URL, "http://")}, refs: refIDs(text), most: 5}
		return r
	}
	rq := repeater.Request{Method: "GET", URL: app.URL + "/s?q=" + strings.NewReplacer("{", "%7B", "}", "%7D", ":", "%3A").Replace(ref)}
	if res := script("send('"+ref+"')").send(s, rq, 0); res.Status != 200 || strings.Contains(res.Body, "hun") || !strings.HasPrefix(<-got, "/s?q=hun%20ter%262%22") {
		t.Errorf("script: %+v", res)
	}
	if res := script("").send(s, rq, 0); !strings.Contains(res.Error, "not written in the approved script") {
		t.Errorf("script: %+v", res)
	}
	https := artifacts.Item{Secret: true, Hosts: []string{"a.example"}}
	if len(unseen(https, []string{"a.example"})) != 0 || len(unseen(https, []string{artifacts.Host("http://a.example/x")})) != 1 {
		t.Error("a secret seen only over https may go out over http")
	}
	plain := script("send('" + ref + "')")
	plain.hosts = []string{strings.TrimPrefix(other.URL, "http://")}
	plain.origins = plain.hosts // the user was only shown the host, not that it is unencrypted
	if res := plain.send(s, repeater.Request{Method: "GET", URL: other.URL + "/" + ref}, 0); !strings.Contains(res.Error, "never seen on http://") {
		t.Errorf("script: %+v", res)
	}
	text, _, err := s.prepareScript(sid, json.RawMessage(args(map[string]any{"script": "send({body:'" + ref + "'})", "hosts": []string{"a.example"}, "maxRequests": 1})))
	if err != nil {
		t.Fatal(err)
	}
	want("script approval", text, "password from password", "never seen on a.example")

	want("pattern", run("save_pattern", `{"name":"Path","kind":"route","regex":"("}`), "error")
	want("pattern", run("save_pattern", `{"name":"Path","kind":"route","regex":"you sent (/\\w+)"}`), "saved; it finds:", "route /login")
	want("add", run("add_artifact", `{"kind":"username","value":"ann","from":1}`), "saved as artifact")
	want("add", run("add_artifact", `{"kind":"password","value":"[masked]"}`), "error")

	put(t, ts.URL+"/api/ai/settings", `{"baseUrl":"https://one.example/v1","model":"m","sendSecrets":true}`)
	if out, _ := tools["find_artifacts"].Run(context.Background(), sid, json.RawMessage(`{"kind":"password"}`)); !strings.Contains(out, secret) {
		t.Errorf("still hidden although the user shares secrets: %s", out)
	}
}
