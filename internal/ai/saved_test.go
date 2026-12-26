package ai

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reopened returns a chat as a new process would have it.
func reopened(t *testing.T, old *Chat) *Chat {
	t.Helper()
	c := &Chat{Tools: old.Tools, Roles: old.Roles, Own: old.Own, Settings: old.Settings, Changed: old.Changed, Audit: old.Audit, Dir: old.Dir}
	if err := c.Open(""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChatSurvivesARestart(t *testing.T) {
	c, p, _ := newTeam(t, &Settings{Tools: map[string]bool{"boom": true}}, func(who string, n int, _ string) string {
		switch {
		case who == "lead" && n == 1:
			return callMsg("1", "ask_agent", `{"agent":"traffic","task":"find it"}`)
		case who == "Traffic" && n == 1:
			return callMsg("2", "look", `{}`)
		case who == "Traffic" && n == 3:
			return callMsg("4", "boom", `{}`)
		case who == "lead" && n == 4:
			return callMsg("3", "ask_agent", `{"agent":"traffic","task":"wait"}`)
		}
		return `{"content":"answer of ` + who + `"}`
	})
	c.Dir = filepath.Join(t.TempDir(), "chats")
	c.Send("S", "first question", "")
	before, _ := json.Marshal(waitFor(t, c, idle))
	c = reopened(t, c)
	if after, _ := json.Marshal(c.State()); string(after) != string(before) {
		t.Fatalf("before %s\nafter  %s", before, after)
	}
	if es, ok := c.AgentEntries(1); !ok || len(es) != 2 {
		t.Errorf("steps of the specialist: %+v", es)
	}
	c.Send("S", "second", "")
	waitFor(t, c, idle)
	if r := p.reqs["lead"][2]; !strings.Contains(r, "first question") || !strings.Contains(r, "answer of Traffic") {
		t.Error("the model doesn't know the earlier conversation")
	}
	files, _ := filepath.Glob(filepath.Join(c.Dir, "*"))
	if st, err := os.Stat(files[0]); err != nil || len(files) != 1 || st.Mode().Perm() != 0o600 {
		t.Errorf("%v %v %v", files, st.Mode(), err)
	}

	// The process ends in the middle of work: the approval is gone, and no call is left without a result.
	c.Send("S", "third", "")
	waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	next := reopened(t, c)
	c.Stop()
	waitFor(t, c, idle)
	st := next.State()
	if st.Busy || st.Waiting != 0 || st.Agents[0].Status != "stopped" || st.Question != 3 {
		t.Errorf("%+v", st)
	}
	next.Send("S", "fourth", "")
	waitFor(t, next, idle)
	var req struct{ Messages []message }
	json.Unmarshal([]byte(p.reqs["lead"][4]), &req)
	for i, m := range req.Messages {
		if len(m.ToolCalls) > 0 && req.Messages[i+1].Role != "tool" {
			t.Errorf("message %d has a call without a result", i)
		}
	}
}

func TestUserDecidesWhatStays(t *testing.T) {
	tick := func() { time.Sleep(2 * time.Millisecond) } // chats are ordered by milliseconds
	p := &provider{}
	set := &Settings{}
	c, _ := newChat(t, p, set)
	c.Dir = t.TempDir()
	for _, q := range []string{"alpha", "beta", "gamma"} {
		c.Send("S", q, "")
		waitFor(t, c, idle)
	}
	last := func() string { return p.reqs[len(p.reqs)-1] }
	if c.LeaveOut(2, false) == nil || c.LeaveOut(4, true) == nil || c.LeaveOut(0, true) == nil {
		t.Error("accepted a question that isn't there")
	}
	if err := c.LeaveOut(2, true); err != nil {
		t.Fatal(err)
	}
	c = reopened(t, c)
	st := c.State()
	if len(st.Entries) != 6 || !st.Questions[1].LeftOut || st.Questions[1].Tokens == 0 || st.Questions[0].LeftOut {
		t.Errorf("%+v", st)
	}
	c.Send("S", "delta", "")
	waitFor(t, c, idle)
	if r := last(); strings.Contains(r, "beta") || !strings.Contains(r, "alpha") || !strings.Contains(r, "gamma") {
		t.Errorf("sent %s", r)
	}
	c.LeaveOut(2, false)
	c.Send("S", "epsilon", "")
	waitFor(t, c, idle)
	if r := last(); strings.Index(r, "alpha") > strings.Index(r, "beta") || strings.Index(r, "beta") > strings.Index(r, "gamma") || !strings.Contains(r, "beta") {
		t.Errorf("not put back in its place: %s", r)
	}

	main := c.State().ID
	tick()
	if err := c.Branch(2); err != nil {
		t.Fatal(err)
	}
	c.Send("S", "zeta", "")
	st = waitFor(t, c, idle)
	if r := last(); strings.Contains(r, "gamma") || !strings.Contains(r, "beta") || st.ID == main || st.Question != 3 {
		t.Errorf("branch %+v sent %s", st, r)
	}
	if l := c.List(); len(l) != 2 || l[1].ID != main || l[1].Question != 5 || l[0].Title != "alpha (branch)" {
		t.Errorf("chats %+v", l)
	}
	tick()
	if err := c.Open(main); err != nil || len(c.State().Entries) != 10 {
		t.Errorf("the original changed: %v", err)
	}
	for _, id := range []string{"", "../settings", "20260101-000000.000"} {
		if id != "" && c.Open(id) == nil || id != "20260101-000000.000" && c.Delete(id) == nil {
			t.Errorf("accepted chat %q", id)
		}
	}
	if err := c.Delete(main); err != nil || c.State().ID != "" || len(c.List()) != 1 {
		t.Errorf("not deleted: %v", err)
	}
	c.Reset()
	tick()
	c.Send("S", "newer", "")
	waitFor(t, c, idle)
	newer := c.State().ID
	tick()
	c.Open(c.List()[1].ID)
	if c = reopened(t, c); c.State().ID == newer {
		t.Error("the chat used last didn't open")
	}
	c.Delete(newer)
	c.Reset()
	tick()
	if len(c.List()) != 1 {
		t.Error("a new chat deleted the last one")
	}

	set.SendSecrets = true
	c.Send("S", "with secrets", "")
	waitFor(t, c, idle)
	set.SendSecrets = false
	if c = reopened(t, c); c.Send("S", "more", "") == nil {
		t.Error("secrets are sent again although masking is on")
	}
}

func TestLeavingOutWhenTheAssistantFreedIt(t *testing.T) {
	c, _ := newChat(t, &provider{}, &Settings{})
	c.Send("S", "one", "")
	waitFor(t, c, idle)
	c.Send("S", "two", "")
	waitFor(t, c, idle)
	if _, err := c.agents[0].free(context.Background(), "S", json.RawMessage(`{"earlierTurns":true,"notes":"done"}`)); err != nil {
		t.Fatal(err)
	}
	if st := c.State(); st.Questions[0].Tokens != 0 || c.LeaveOut(1, true) == nil || c.LeaveOut(2, true) != nil {
		t.Errorf("%+v", st.Questions)
	}
}

// A question can fail before it is sent, and go out with the next one.
func TestLateMessagesAreLogged(t *testing.T) {
	for how, between := range map[string]func(*Chat) *Chat{
		"restart":  func(c *Chat) *Chat { return reopened(t, c) },
		"put back": func(c *Chat) *Chat { c.LeaveOut(1, true); c.LeaveOut(1, false); return c },
	} {
		set := &Settings{TokenLimit: 100}
		p := &provider{}
		c, _ := newChat(t, p, set)
		log := &Audit{Path: t.TempDir() + "/audit.jsonl"}
		c.Audit, c.Dir = log.Append, t.TempDir()
		c.Send("S", "too early", "")
		waitFor(t, c, idle)
		if len(p.reqs) != 0 {
			t.Fatal("sent over the limit")
		}
		set.TokenLimit = 0
		c = between(c)
		for _, q := range []string{"second", "third"} {
			c.Send("S", q, "")
			waitFor(t, c, idle)
			c = between(c)
		}
		for _, q := range []string{"too early", "second", "third"} {
			if r, _ := log.Search(AuditQuery{Type: "user", Text: q}); r.Total != 1 {
				t.Errorf("%s: %q logged %d times", how, q, r.Total)
			}
		}
	}
}
