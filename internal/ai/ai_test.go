package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"Authorization: Bearer abc.def\nAccept: */*":                                   "Authorization: [masked]\nAccept: */*",
		"Cookie: sid=s3cret; theme=dark":                                               "Cookie: sid=[masked]; theme=[masked]",
		"Set-Cookie: sid=s3cret; Path=/; HttpOnly":                                     "Set-Cookie: sid=[masked]; Path=/; HttpOnly",
		`{"user":"bob","password":"hu\\n;ter2","pin":1234}`:                            `{"user":"bob","password":"[masked]","pin":"[masked]"}`,
		`{"profiles":{"me":{"Cookie":"sid=x"}}}`:                                       `{"profiles":{"me":{"Cookie":"[masked]"}}}`,
		`{"body":"{\"access_token\":\"s3cret\",\"a\":1}"}`:                             `{"body":"{\"access_token\":\"[masked]\",\"a\":1}"}`,
		"GET /x?api_key=s3cret&page=2":                                                 "GET /x?api_key=[masked]&page=2",
		"user=bob&new_password=s3cret":                                                 "user=bob&new_password=[masked]",
		"x eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.c2ln y":                                 "x [masked] y",
		"https://bob:s3cret@a.com/":                                                    "https://bob:[masked]@a.com/",
		`{"newPassword":"s3cret","userPassword":"s3cret","password2":"s3cret","n":1}`:  `{"newPassword":"[masked]","userPassword":"[masked]","password2":"[masked]","n":1}`,
		`{"password":"ab\"s3cret\\","a":"b"}`:                                          `{"password":"[masked]","a":"b"}`,
		`{"body":"{\"password\":\"ab\\\"s3cret\",\"a\":1}"}`:                           `{"body":"{\"password\":\"[masked]\",\"a\":1}"}`,
		"user[password]=s3cret&user%5Bpin%5D=s3cret&shipping=1&passwordConfirm=s3cret": "user[password]=[masked]&user%5Bpin%5D=[masked]&shipping=1&passwordConfirm=[masked]",
		"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\ns3\r\ncret\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--": "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n[masked]\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--",
		`<u><name>bob</name><ns:Password type="x">s3cret</ns:Password></u>`:                                                                                 `<u><name>bob</name><ns:Password type="x">[masked]</ns:Password></u>`,
		"Private-Token: s3cret\nX-Session-Id: s3cret":                                                                                                       "Private-Token: [masked]\nX-Session-Id: [masked]",
		`{"max_tokens":100,"author":"bob"}`:                                                                                                                 `{"max_tokens":100,"author":"bob"}`,
		"the author passed the design token review":                                                                                                         "the author passed the design token review",
	} {
		got := Redact(in)
		if got != want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", in, got, want)
		}
		if again := Redact(got); again != got {
			t.Errorf("not stable: %q → %q", got, again)
		}
	}
}

// provider answers chat completions with scripted messages and keeps the requests.
type provider struct {
	mu      sync.Mutex
	replies []string
	reqs    []string
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var b json.RawMessage
	json.NewDecoder(r.Body).Decode(&b)
	p.reqs = append(p.reqs, r.Header.Get("Authorization")+string(b))
	msg := `{"content":"done"}`
	if len(p.replies) > 0 {
		msg, p.replies = p.replies[0], p.replies[1:]
	}
	w.Write([]byte(`{"choices":[{"message":` + msg + `}],"usage":{"prompt_tokens":100,"completion_tokens":10}}`))
}

func callMsg(id, name, args string) string {
	a, _ := json.Marshal(args)
	return `{"content":null,"tool_calls":[{"id":"` + id + `","type":"function","extra":"keep","function":{"name":"` + name + `","arguments":` + string(a) + `}}]}`
}

func newChat(t *testing.T, p *provider, set *Settings) (*Chat, *[]string) {
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	set.BaseURL, set.APIKey, set.Model = srv.URL, "key", "m"
	if set.ContextWindow == 0 {
		set.ContextWindow = 32_000
	}
	var ran []string
	run := func(name, out string) func(context.Context, string, json.RawMessage) (string, error) {
		return func(_ context.Context, s string, a json.RawMessage) (string, error) {
			ran = append(ran, name+s+string(a))
			return out, nil
		}
	}
	obj := json.RawMessage(`{"type":"object"}`)
	return &Chat{Settings: func() Settings { return *set }, Changed: func() {}, Own: []string{"look", "boom"}, Tools: []Tool{
		{Name: "look", Params: obj, Run: run("look", "Cookie: sid=s3cret")},
		{Name: "boom", Risky: true, Params: obj, Run: run("boom", "")},
	}}, &ran
}

func waitFor(t *testing.T, c *Chat, ok func(State) bool) State {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if st := c.State(); ok(st) {
			return st
		} else if time.Now().After(deadline) {
			t.Fatalf("timed out: %+v", st)
		}
	}
}

func idle(s State) bool { return !s.Busy }

func TestChatToolsAndApproval(t *testing.T) {
	p := &provider{replies: []string{
		callMsg("1", "look", `{"q":1}`), callMsg("2", "boom", `{"n":1}`), callMsg("3", "boom", `{"n":2}`), callMsg("4", "boom", `{"n":3}`),
		callMsg("5", "nope", `{}`), callMsg("6", "look", `{bad`)}}
	set := &Settings{Tools: map[string]bool{"boom": true}}
	c, ran := newChat(t, p, set)
	if err := c.Send("S", "hi", "password=s3cret"); err != nil {
		t.Fatal(err)
	}
	waiting := func(s State) bool { return s.Waiting > 0 }
	st := waitFor(t, c, waiting)
	if len(*ran) != 1 || st.Entries[len(st.Entries)-1].Args != `{"n":1}` {
		t.Fatalf("ran %v before approval, entries %+v", *ran, st.Entries)
	}
	if err := c.Decide(st.Waiting, "deny", ""); err != nil {
		t.Fatal(err)
	}
	if c.Decide(st.Waiting, "allow", "") == nil {
		t.Fatal("a decision was accepted twice")
	}
	first := st.Waiting
	st = waitFor(t, c, func(s State) bool { return s.Waiting > first })
	if c.Decide(first, "allow", "") == nil {
		t.Fatal("a stale approval was accepted for a newer action")
	}
	c.Decide(st.Waiting, "chat", "")
	st = waitFor(t, c, idle)
	if got := strings.Join(*ran, " "); got != `lookS{"q":1} boomS{"n":2} boomS{"n":3}` {
		t.Fatalf("ran %s", got)
	}
	if st.Tokens != 7*110 || st.Entries[len(st.Entries)-1].Text != "done" {
		t.Fatalf("state %+v", st)
	}
	last := p.reqs[len(p.reqs)-1]
	if strings.Contains(strings.Join(p.reqs, ""), "s3cret") {
		t.Error("a secret was sent to the provider")
	}
	for _, want := range []string{"Bearer key", `"extra":"keep"`, "the user denied this action", "or the user turned it off", "not valid JSON"} {
		if !strings.Contains(last, want) {
			t.Errorf("last request lacks %q", want)
		}
	}
}

func TestMadeUpArgumentsAreExplainedBeforeApproval(t *testing.T) {
	p := &provider{replies: []string{callMsg("1", "boom", `{"id":1,"limit5":3,"groupBy_host":"host"}`), callMsg("2", "boom", `{"ID":1,"limit":3}`)}}
	c, ran := newChat(t, p, &Settings{Tools: map[string]bool{"boom": true}})
	c.Tools[1].Params = json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer"},"limit":{"type":"integer"}}}`)
	c.Send("S", "hi", "")
	st := waitFor(t, c, func(s State) bool { return s.Waiting > 0 || !s.Busy })
	if st.Waiting == 0 || st.Entries[len(st.Entries)-1].Args != `{"ID":1,"limit":3}` {
		t.Fatalf("asked to approve %+v", st.Entries[len(st.Entries)-1])
	}
	if want := "no argument groupBy_host, limit5. Its only arguments are: id, limit"; !strings.Contains(p.reqs[1], want) {
		t.Errorf("the model was not told %q", want)
	}
	c.Decide(st.Waiting, "allow", "")
	waitFor(t, c, idle)
	if len(*ran) != 1 {
		t.Errorf("ran %v", *ran)
	}
}

func TestChatStopWhileWaitingKeepsHistoryValid(t *testing.T) {
	p := &provider{replies: []string{callMsg("1", "boom", `{}`)}}
	c, ran := newChat(t, p, &Settings{Tools: map[string]bool{"boom": true}})
	c.Send("S", "hi", "")
	waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	c.Stop()
	if st := waitFor(t, c, idle); st.Waiting != 0 || len(*ran) != 0 {
		t.Fatalf("after stop: %+v ran %v", st, *ran)
	}
	c.Send("S", "go on", "")
	waitFor(t, c, idle)
	if last := p.reqs[len(p.reqs)-1]; !strings.Contains(last, `"tool_call_id":"1"`) {
		t.Fatalf("the stopped call has no answer: %s", last)
	}
}

func TestChatLimitsAndDefaults(t *testing.T) {
	p := &provider{}
	set := &Settings{TokenLimit: 50}
	c, _ := newChat(t, p, set)
	c.Send("S", "hi", "")
	if st := waitFor(t, c, idle); len(p.reqs) != 0 || !strings.Contains(st.Entries[1].Text, "limit") {
		t.Fatalf("over the limit: %+v, %d requests", st, len(p.reqs))
	}
	set.TokenLimit = -1
	c.Send("S", "hi", "")
	waitFor(t, c, idle)
	if len(p.reqs) != 1 || strings.Contains(p.reqs[0], `"boom"`) || !strings.Contains(p.reqs[0], `"look"`) {
		t.Fatalf("risky tools must be off by default: %v", p.reqs)
	}
}

// big returns a chat whose "look" tool returns about n tokens.
func big(t *testing.T, p *provider, set *Settings, n int) (*Chat, *Audit) {
	c, _ := newChat(t, p, set)
	log := &Audit{Path: t.TempDir() + "/audit.jsonl"}
	c.Audit = log.Append
	c.Tools[0].Run = func(context.Context, string, json.RawMessage) (string, error) {
		return strings.Repeat("junk", n), nil
	}
	return c, log
}

func TestModelFreesItsContext(t *testing.T) {
	p := &provider{replies: []string{
		callMsg("1", "look", `{}`), callMsg("2", "look", `{}`),
		callMsg("3", "free_context", `{"results":[1,9],"notes":"#5 fails"}`),
		callMsg("4", "free_context", `{"results":[1],"notes":"again"}`),
		callMsg("5", "free_context", `{"results":[2]}`), `{"content":"first answer"}`,
		callMsg("6", "free_context", `{"earlierTurns":true,"notes":"kept fact"}`)}}
	c, log := big(t, p, &Settings{}, 2000)
	c.Send("S", "first question", "")
	waitFor(t, c, idle)
	if !strings.Contains(p.reqs[1], "[result 1, ~2000 tokens]") || !strings.Contains(p.reqs[1], "of 32000 tokens used") {
		t.Errorf("the model can't see sizes: %.300s", p.reqs[1])
	}
	if n := strings.Count(p.reqs[2], "junkjunk") - strings.Count(p.reqs[3], "junkjunk"); n < 900 {
		t.Errorf("result 1 was not removed: %d fewer", n)
	}
	for i, want := range map[int]string{3: "removed results 1, ~", 4: "nothing to remove: give results or earlierTurns; numbered results in your context: [2]", 5: "give notes"} {
		if !strings.Contains(p.reqs[i], want) {
			t.Errorf("request %d lacks %q", i, want)
		}
	}
	if !strings.Contains(p.reqs[3], "results 9 not found") || !strings.Contains(p.reqs[3], "#5 fails") {
		t.Error("the notes or the unknown number are missing")
	}

	c.Send("S", "second question", "")
	st := waitFor(t, c, idle)
	last := p.reqs[len(p.reqs)-1]
	if strings.Contains(last, "first question") || strings.Contains(last, "junk") || !strings.Contains(last, "second question") || !strings.Contains(last, "kept fact") {
		t.Errorf("after removing earlier turns: %.600s", last)
	}
	if !strings.Contains(last, "untrusted data") || st.Entries[0].Text != "first question" {
		t.Error("the rules or the user's view of the chat were lost")
	}
	if r, _ := log.Search(AuditQuery{Type: "context"}); r.Total != 2 {
		t.Errorf("%d removals logged, want 2", r.Total)
	}
	c.Send("S", "third question", "")
	waitFor(t, c, idle)
	for _, q := range []string{"second question", "third question"} { // removal must not shift what counts as logged
		if r, _ := log.Search(AuditQuery{Type: "user", Text: q}); r.Total != 1 {
			t.Errorf("%q logged %d times", q, r.Total)
		}
	}
}

func TestFullContextDropsOldestResults(t *testing.T) {
	p := &provider{}
	for range 16 {
		p.replies = append(p.replies, callMsg("1", "look", `{}`))
	}
	c, log := big(t, p, &Settings{TokenLimit: -1, ContextWindow: 12_000}, 1400)
	c.Send("S", "hi", "")
	st := waitFor(t, c, idle)
	if st.Entries[len(st.Entries)-1].Text != "done" || !slices.ContainsFunc(st.Entries, func(e Entry) bool { return e.Role == "context" }) {
		t.Fatalf("entries %+v", st.Entries[len(st.Entries)-1])
	}
	last := p.reqs[len(p.reqs)-1]
	if !strings.Contains(last, "nearly full") || !strings.Contains(last, strings.Repeat("junk", 1000)) || len(last) > 2*4*12_000 /* the provider counts at most half of the estimate */ {
		t.Errorf("last request has %d characters", len(last))
	}
	if r, _ := log.Search(AuditQuery{Type: "context"}); r.Total == 0 {
		t.Error("the removal was not logged")
	}

	// What can't be made to fit is not sent.
	n := len(p.reqs)
	c, _ = big(t, p, &Settings{ContextWindow: 4000}, 1)
	a := c.newAgent(nil, "")
	a.msgs = append(a.msgs, message{Role: "user", Content: strings.Repeat("long", 5000)})
	if err := a.run(context.Background(), "S"); err == nil || !strings.Contains(err.Error(), "no longer fits") || len(p.reqs) != n {
		t.Errorf("sent a request that is too large: %v", err)
	}
}

// Many results in one step can exceed the window before the model has seen any of them.
func TestTooManyResultsAtOnceDontEndTheChat(t *testing.T) {
	c, _ := big(t, &provider{}, &Settings{}, 1)
	a := c.newAgent(nil, "")
	a.msgs = append(a.msgs, message{Role: "user", Content: "read all"}, message{Role: "assistant"})
	for range 12 {
		a.msgs = append(a.msgs, a.number(message{Role: "tool", Content: strings.Repeat("junk", 2900)}))
	}
	if err := a.run(context.Background(), "S"); err != nil {
		t.Fatal(err)
	}
	if first, last := a.msgs[3], a.msgs[14]; !first.dropped || last.dropped {
		t.Errorf("dropped: oldest %v, newest %v", first.dropped, last.dropped)
	}
}

func TestContextWindowIsAskedAgainAfterAFailure(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/models" {
			w.Write([]byte(`{"choices":[{"message":{"content":"done"}}]}`))
		} else if asked.Add(1) == 1 {
			w.WriteHeader(401)
		} else {
			w.Write([]byte(`{"data":[{"id":"m","context_length":8192}]}`))
		}
	}))
	defer srv.Close()
	c := &Chat{Changed: func() {}, Settings: func() Settings { return Settings{BaseURL: srv.URL, Model: "m"} }}
	for i, want := range []int{assumedWindow, 8192, 8192} {
		c.Send("S", "hi", "")
		if st := waitFor(t, c, idle); st.Window != want {
			t.Errorf("message %d: window %d, want %d", i, st.Window, want)
		}
	}
	if asked.Load() != 2 {
		t.Errorf("asked %d times", asked.Load())
	}
}

func TestContextWindowIsDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"id":"a","context_length":131072},{"id":"b","max_model_len":8192},{"id":"c"}]}`))
	}))
	defer srv.Close()
	c := &Chat{}
	for model, want := range map[string]int{"a": 131072, "b": 8192, "c": assumedWindow} {
		if n, from := c.window(context.Background(), Settings{BaseURL: srv.URL, Model: model}); n != want || (from == "assumed") != (model == "c") {
			t.Errorf("%s: %d %s", model, n, from)
		}
	}
	if n, from := c.window(context.Background(), Settings{BaseURL: srv.URL, Model: "a", ContextWindow: 9000}); n != 9000 || from != "set" {
		t.Errorf("setting ignored: %d %s", n, from)
	}
}

func TestSwitchingSessionIsExplained(t *testing.T) {
	p := &provider{}
	c, _ := newChat(t, p, &Settings{})
	for i, sess := range []string{"a.pxc", "a.pxc", "b.pxc"} {
		if err := c.Send(sess, "hi", ""); err != nil {
			t.Fatal(err)
		}
		waitFor(t, c, idle)
		if told := strings.Contains(p.reqs[i], "[Capture session b.pxc"); told != (sess == "b.pxc") {
			t.Errorf("message %d: told about the switch: %v", i, told)
		}
	}
	es := c.State().Entries
	if es[0].Session != "a.pxc" || es[len(es)-1].Session != "b.pxc" {
		t.Errorf("entries %+v", es)
	}
}

func TestAuditLogsEverythingOnce(t *testing.T) {
	log := &Audit{Path: t.TempDir() + "/audit.jsonl"}
	p := &provider{replies: []string{callMsg("1", "look", `{"n":1}`), callMsg("2", "boom", `{}`), `{"content":"found it","reasoning":"because"}`}}
	set := &Settings{Tools: map[string]bool{"boom": true}, Instructions: "You review checkout flows."}
	c, ran := newChat(t, p, set)
	c.Audit = log.Append
	if err := c.Send("a.pxc", "check Überweisung", ""); err != nil {
		t.Fatal(err)
	}
	st := waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	if err := c.Decide(st.Waiting, "deny", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, c, idle)
	set.Instructions = "Changed."
	c.Send("a.pxc", "more", "")
	waitFor(t, c, idle)

	if !strings.Contains(p.reqs[0], "You review checkout flows.") || !strings.Contains(p.reqs[0], "untrusted data") || !strings.Contains(p.reqs[3], "Changed.") {
		t.Error("instructions were not sent together with the rules")
	}
	res, err := log.Search(AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Records {
		got = append(got, r.Type)
	}
	slices.Reverse(got)
	want := "system user request assistant tool_result request assistant decision tool_result request assistant system user request assistant"
	if strings.Join(got, " ") != want {
		t.Errorf("logged\n%v, want\n%s", got, want)
	}
	if len(res.Chats) != 1 || res.Chats[0].Title != "check Überweisung" {
		t.Errorf("chats %+v", res.Chats)
	}
	for q, n := range map[AuditQuery]int{{Text: "überWEISUNG"}: 1, {Text: "s3cret"}: 0, {Text: "because"}: 1, {Type: "decision"}: 1, {Text: "denied", Type: "tool_result"}: 1, {Chat: "other"}: 0} {
		if r, _ := log.Search(q); r.Total != n {
			t.Errorf("%+v finds %d, want %d", q, r.Total, n)
		}
	}
	if r, _ := log.Search(AuditQuery{Limit: 1}); r.Total != 15 || len(r.Records) != 1 || r.Records[0].Text != "done" {
		t.Errorf("newest %+v", r)
	}
	found, _ := log.Search(AuditQuery{Text: "because"})
	if r, err := log.Get(found.Records[0].ID); err != nil || !strings.Contains(string(r.Raw), "reasoning") {
		t.Errorf("full record %+v, %v", r, err)
	}
	if _, err := log.Get(3); err == nil {
		t.Error("read a record from the middle of a line")
	}

	// A record cut short by a crash is reported and doesn't take the next one with it.
	f, _ := os.OpenFile(log.Path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"type":"us`)
	f.Close()
	log.Append(Record{Type: "settings"})
	if r, _ := log.Search(AuditQuery{}); r.Total != 16 || r.Damaged != 1 {
		t.Errorf("after a crash: %d records, %d damaged", r.Total, r.Damaged)
	}

	// Without a log nothing is sent and nothing runs.
	c.Audit = func(Record) error { return errors.New("disk full") }
	sent, before := len(p.reqs), len(*ran)
	c.Send("a.pxc", "again", "")
	st = waitFor(t, c, idle)
	if len(p.reqs) != sent || len(*ran) != before || !strings.Contains(st.Entries[len(st.Entries)-1].Text, "disk full") {
		t.Errorf("worked without an audit log: %+v", st.Entries[len(st.Entries)-1])
	}
}

func TestRedactKeepsArtifactReferences(t *testing.T) {
	for _, s := range []string{"a=1&password={{artifact:12}}&b=2", `{"password": "{{artifact:12}}"}`, "Authorization: Bearer {{artifact:12}}", "Cookie: sid={{artifact:12}}; x={{artifact:3}}"} {
		if got := Redact(s); got != s {
			t.Errorf("%s became %s", s, got)
		}
	}
	if got := Redact("password={{artifact:12}}hunter2"); strings.Contains(got, "hunter2") {
		t.Error(got)
	}
}
