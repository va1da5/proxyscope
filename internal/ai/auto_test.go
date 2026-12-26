package ai

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/store"
)

func TestTaskRunsUntilFinished(t *testing.T) {
	p := &provider{replies: []string{
		callMsg("1", saveProgress, `{"record":"plan: look, then boom"}`),
		callMsg("2", "boom", `{"n":1}`),
		`{"content":"I think I am done."}`,
		callMsg("3", askUser, `{"question":"Which one?","options":["a","b"]}`),
		callMsg("4", finishTask, `{"complete":true,"summary":"too early"}`),
		callMsg("5", finishTask, `{"complete":true,"summary":"all checked, note 1 is harmless"}`),
	}}
	set := &Settings{Tools: map[string]bool{"boom": true}, TokenLimit: 2800}
	c, ran := newChat(t, p, set)
	c.Notes = func(string) ([]store.Note, error) {
		return []store.Note{{ID: 1, Text: "open door", Important: true, Time: time.Now().Add(time.Hour).UnixMilli()}}, nil
	}
	told := make(chan string, 10)
	c.Notify = func(title, _ string) { told <- title }
	if c.Work("S", "x", "", Task{Budget: 100}) == nil {
		t.Error("accepted a tiny budget")
	}
	if c.Work("S", "x", "", Task{Budget: minTask, Grants: []string{"look"}}) == nil {
		t.Error("granted a tool that isn't risky")
	}
	if err := c.Work("S", "do it", "", Task{Budget: minTask, Grants: []string{"boom"}}); err != nil {
		t.Fatal(err)
	}
	st := waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	if len(*ran) != 1 || st.Approval.Tool != askUser || st.Approval.Text != "Which one?" || len(st.Approval.Options) != 2 || st.Task == nil || st.Progress == "" {
		t.Fatalf("ran %v, state %+v, approval %+v", *ran, st, st.Approval)
	}
	if c.Decide(st.Waiting, "allow", "") == nil || c.Decide(st.Waiting, "answer", " ") == nil {
		t.Error("a question was approved, or answered with nothing")
	}
	if err := c.Decide(st.Waiting, "answer", "b, password=hunter2"); err != nil {
		t.Fatal(err)
	}
	st = waitFor(t, c, idle)
	if last := st.Entries[len(st.Entries)-1]; last.Role != "assistant" || !strings.HasPrefix(last.Text, "all checked") {
		t.Errorf("ended with %+v", last)
	}
	if st.Agents[0].Status != "done" || st.Task != nil {
		t.Errorf("status %s, task %+v", st.Agents[0].Status, st.Task)
	}
	all := strings.Join(p.reqs, "\n")
	for _, want := range []string{"goes on until you call finish_task", "The user answered: b, password=hunter2", "plan: look, then boom", "not finished yet"} {
		if !strings.Contains(all, want) {
			t.Errorf("the model was not told %q", want)
		}
	}
	if a, b := <-told, <-told; !strings.Contains(a, "waiting") || !strings.Contains(b, "finished") {
		t.Errorf("the user was told %q and %q", a, b)
	}

	// The grant ends with the task, whose tokens don't count for the limit of the chat.
	p.mu.Lock()
	p.replies = []string{callMsg("6", "boom", `{"n":2}`)}
	p.mu.Unlock()
	if err := c.Send("S", "again", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	c.Stop()
	waitFor(t, c, idle)
}

func TestTaskAsksForMoreTokens(t *testing.T) {
	p := &provider{}
	big := func(tokens int, msg string) string {
		return fmt.Sprintf(`{"choices":[{"message":%s}],"usage":{"prompt_tokens":%d}}`, msg, tokens)
	}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		switch n {
		case 1:
			w.Write([]byte(big(minTask, callMsg("1", "look", `{}`))))
		case 2, 5:
			w.Write([]byte(big(10, `{"content":"half done"}`)))
		case 3: // the provider is busy for a moment
			http.Error(w, "busy", http.StatusServiceUnavailable)
		default:
			w.Write([]byte(big(minTask, callMsg("2", "look", `{}`))))
		}
	}))
	defer srv.Close()
	defer func(old []time.Duration) { retryAfter = old }(retryAfter)
	retryAfter = []time.Duration{time.Millisecond}
	set := &Settings{}
	c, _ := newChat(t, p, set)
	set.BaseURL = srv.URL
	if err := c.Work("S", "do it", "", Task{Budget: minTask}); err != nil {
		t.Fatal(err)
	}
	st := waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	if st.Approval.Tool != extendTask || !strings.Contains(st.Approval.Text, "20000 more") {
		t.Fatalf("%+v", st.Approval)
	}
	c.Decide(st.Waiting, "allow", "")
	st = waitFor(t, c, func(s State) bool { return s.Waiting > 1 })
	if st.Task.Budget < 2*minTask || !slices.ContainsFunc(st.Entries, func(e Entry) bool { return strings.Contains(e.Text, "Trying again") }) {
		t.Errorf("budget %+v, entries %+v", st.Task, st.Entries)
	}
	c.Decide(st.Waiting, "deny", "")
	st = waitFor(t, c, idle)
	if st.Agents[0].Status != "done" || n != 5 {
		t.Errorf("%s after %d requests", st.Agents[0].Status, n)
	}
}

func TestCompactKeepsTheTask(t *testing.T) {
	c := &Chat{}
	a := &agent{c: c, question: 2, seen: map[int]string{1: "x"}, msgs: []message{{Role: "system"}, {Role: "user", Content: strings.Repeat("old", 3000), question: 1}, {Role: "user", Content: "the task", question: 2}}}
	for i := range 20 {
		a.msgs = append(a.msgs, message{Role: "assistant", ToolCalls: []toolCall{{id: "a"}, {id: "b"}}, question: 2},
			message{Role: "tool", ToolCallID: "a", Content: strings.Repeat("r", 1500), question: 2}, message{Role: "tool", ToolCallID: "b", Content: fmt.Sprint(i), question: 2})
	}
	if !a.compact(nil, 8000) || a.size(nil) > 4000 {
		t.Fatalf("still %d tokens", a.size(nil))
	}
	if a.msgs[0].Role != "system" || a.msgs[1].Content != "the task" || a.msgs[2].Role != "assistant" || a.msgs[len(a.msgs)-1].Content != "19" {
		t.Errorf("kept %+v", a.msgs)
	}
	if a.compact(nil, 8000) {
		t.Error("removed more than needed")
	}
}

func TestSpecialistShareOfTask(t *testing.T) {
	c := &Chat{auto: &autoRun{Task: Task{Budget: 300_000}, budget: 300_000}, spent: 60_000}
	a := &agent{c: c, role: &Role{}, tokens: 40_000}
	for limit, want := range map[int]int{150_000: 60_000, 600_000: 160_000, -1: 240_000} {
		if own, _ := a.left(Settings{QuestionLimit: limit}); own != want {
			t.Errorf("question limit %d: %d tokens left, want %d", limit, own, want)
		}
	}
	c.spent = 290_000
	if own, _ := a.left(Settings{QuestionLimit: 150_000}); own != 10_000 {
		t.Errorf("%d tokens left, more than the task has", own)
	}
}

func TestWhichFailuresAreTemporary(t *testing.T) {
	for reply, want := range map[string]bool{
		`cut off`: true,
		`{"error":{"code":502,"message":"upstream died"}}`:         true,
		`{"error":{"code":400,"message":"bad request"}}`:           false,
		`{"error":{"code":"invalid_key","message":"who are you"}}`: false,
		`{}`: false,
	} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if reply == "cut off" {
				w.Header().Set("Content-Length", "500")
			}
			w.Write([]byte(reply))
		}))
		_, _, err := complete(t.Context(), Settings{BaseURL: ts.URL, Model: "m"}, nil, nil, false)
		ts.Close()
		if err == nil || temporary(err) != want {
			t.Errorf("%s: %v, temporary %v", reply, err, !want)
		}
	}
}
