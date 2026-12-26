package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"proxyscope/internal/ai"
	"proxyscope/internal/scratch"
)

func TestScratchpadAPIAndTools(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	s, ts := newAIServer(t)
	at := ts.URL + "/api/scratchpad/scripts/hello"
	put(t, at, `{"code":"#!/bin/sh\necho \"hi $PARAM_WHO\"; echo '<b>' > page.html","description":"Greets.","params":[{"name":"who"}],"tool":true}`)
	res := post(t, at+"/run", map[string]any{"params": map[string]string{"who": "you"}}, true)
	var started struct{ ID int }
	json.NewDecoder(res.Body).Decode(&started)
	s.Scratch.Wait(started.ID)
	if _, out, err := s.Scratch.Output(started.ID); err != nil || out != "hi you\n" {
		t.Fatalf("%v %q", err, out)
	}
	if res := post(t, at+"/run", map[string]any{}, false); res.StatusCode != http.StatusForbidden {
		t.Errorf("another site can run scripts: %d", res.StatusCode)
	}
	res, _ = http.Get(at + "/files/page.html")
	if b, _ := io.ReadAll(res.Body); string(b) != "<b>\n" || !strings.HasPrefix(res.Header.Get("Content-Disposition"), "attachment") {
		t.Errorf("%s %v", b, res.Header)
	}

	tools := map[string]ai.Tool{}
	for _, x := range append(s.aiTools(), s.scriptTools()...) {
		tools[x.Name] = x
	}
	own := tools["tool_hello"]
	if !own.Risky || !(ai.Settings{}).Enabled(own) || !strings.Contains(string(own.Params), `"who"`) {
		t.Fatalf("%+v", own)
	}
	text, run, err := own.Prepare("live", json.RawMessage(`{"who":"AI"}`))
	if err != nil || !strings.Contains(text, "who = AI") || !strings.Contains(text, "echo") {
		t.Fatalf("%v %s", err, text)
	}
	// What was approved is what runs, even when the script changes meanwhile.
	old, _ := s.Scratch.Get("hello")
	if _, _, err := tools["scratch_save"].Prepare("live", json.RawMessage(`{"name":"hello","code":"#!/bin/sh"}`)); err == nil {
		t.Error("the AI replaced a script without saying so")
	}
	_, store, err := tools["scratch_save"].Prepare("live", json.RawMessage(`{"name":"hello","replace":true,"code":"#!/bin/sh\necho changed $PARAM_WHO","params":["who*: name"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out, err := run(context.Background()); err != nil || !strings.Contains(out, "done, exit code 0") || !strings.HasSuffix(out, "hi AI\n") {
		t.Errorf("%v %s", err, out)
	}
	if _, err := store(context.Background()); err == nil {
		t.Error("saved over a version that the user wasn't shown")
	}
	if sc, _ := s.Scratch.Get("hello"); !sc.AI || !sc.Params[0].Required || sc.Modified == old.Modified {
		t.Errorf("%+v", sc)
	}
	for args, want := range map[string]string{`{}`: "hello: ", `{"name":"hello"}`: "echo changed", `{"name":"hello","file":"page.html"}`: "<b>", `{"run":1}`: "hi you", `{"manual":true}`: "Scratchpad"} {
		if out, err := tools["scratch_read"].Run(context.Background(), "live", json.RawMessage(args)); err != nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v %s", args, err, out)
		}
	}
	s.Scratch.Off = "off"
	if len(s.scriptTools()) != 0 {
		t.Error("offers scripts that can't run")
	}
}

// The AI reads a script with its secrets hidden, and gives only what it wants to change.
func TestAIChangeKeepsTheRest(t *testing.T) {
	s, _ := newAIServer(t)
	head := "#!/bin/sh\npassword=hunter2hunter2\ntoken=$(cat ~/.tok)\n"
	old := scratch.Script{Name: "x", Code: head + "echo 1", Description: "Counts.", Tool: true, Timeout: 3600, Params: []scratch.Param{{Name: "host", Required: true}}}
	if _, err := s.Scratch.Save(old, 0); err != nil {
		t.Fatal(err)
	}
	save := func(code, more string) (string, error) {
		b, _ := json.Marshal(code)
		text, run, err := s.prepareScratchSave("live", json.RawMessage(`{"name":"x","replace":true,"code":`+string(b)+more+`}`))
		if err == nil {
			_, err = run(context.Background())
		}
		return text, err
	}
	text, err := save(ai.Redact(head)+"echo 2", "")
	now, _ := s.Scratch.Get("x")
	if err != nil || now.Code != head+"echo 2" || now.Description != old.Description || !now.Tool || now.Timeout != 3600 || len(now.Params) != 1 || !now.Params[0].Required {
		t.Errorf("%v %+v", err, now)
	}
	if strings.Contains(text, "hunter2") || !strings.Contains(text, "keep the values") {
		t.Errorf("the approval says %s", text)
	}
	if _, err := save("#!/bin/sh\nexport password=[masked]", ""); err == nil {
		t.Error("a secret was replaced by its mask")
	}
	if _, err := save("#!/bin/sh", `,"description":"","tool":false,"timeout":5,"params":[]`); err != nil {
		t.Error(err)
	}
	if now, _ := s.Scratch.Get("x"); now.Description != "" || now.Tool || now.Timeout != 5 || len(now.Params) != 0 {
		t.Errorf("%+v", now)
	}
	// Two lines that look the same to the AI.
	if _, err := unmask("password=[masked]", "password=firstsecret\npassword=othersecret"); err == nil {
		t.Error("guessed which secret is meant")
	}
}

func TestWorkspaceFileRoutes(t *testing.T) {
	_, ts := newAIServer(t)
	at := ts.URL + "/api/scratchpad/scripts/x"
	put(t, at, `{"code":"#!/bin/sh"}`)
	do := func(want int, method, url, body string) string {
		t.Helper()
		req, _ := http.NewRequest(method, at+url, strings.NewReader(body))
		req.Header.Set("X-ProxyScope", "1")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Errorf("%s %s: %d %s", method, url, res.StatusCode, b)
		}
		return string(b)
	}
	var f struct{ Modified int64 }
	json.Unmarshal([]byte(do(200, "PUT", "/files/d/a.txt", "one")), &f)
	do(409, "PUT", "/files/d/a.txt", "lost") // without the version it replaces
	do(409, "PUT", fmt.Sprintf("/files/d/a.txt?modified=%d", f.Modified-1), "lost")
	do(200, "PUT", fmt.Sprintf("/files/d/a.txt?modified=%d", f.Modified), "two")
	do(204, "POST", "/folder", `{"path":"e"}`)
	do(204, "POST", "/move", `{"path":"d/a.txt","to":"e/b.txt"}`)
	do(404, "GET", "/files/d/a.txt", "")
	if got := do(200, "GET", "/files/e/b.txt", ""); got != "two" {
		t.Errorf("%q", got)
	}
	do(204, "DELETE", "/files/e?dir=1", "")
	do(404, "GET", "/files/e/b.txt", "")
	do(200, "PUT", "/files/c.txt", "")
	do(204, "DELETE", "/files/c.txt", "")
	do(404, "GET", "/files/c.txt", "")
}

func TestRunTextShowsTheEnd(t *testing.T) {
	out := runText(scratch.Run{ID: 1, Status: "failed", Exit: 1}, strings.Repeat("x", 5000)+"Error: no", 0, 100)
	if !strings.HasSuffix(out, "Error: no") || len(out) > 300 {
		t.Error(out)
	}
}

func TestReboundHostIsRefused(t *testing.T) {
	_, ts := newAIServer(t)
	for host, want := range map[string]int{"evil.example:8081": 403, "localhost:5173": 200, "127.0.0.1": 200, "[::1]:8081": 200} {
		req, _ := http.NewRequest("PUT", ts.URL+"/api/scratchpad/scripts/x", bytes.NewReader([]byte(`{"code":"#!/bin/sh"}`)))
		if want == 200 {
			req, _ = http.NewRequest("GET", ts.URL+"/api/scratchpad", nil)
		}
		req.Host = host
		req.Header.Set("X-ProxyScope", "1")
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != want {
			t.Errorf("%s: %v %v", host, res.StatusCode, err)
		}
	}
}
