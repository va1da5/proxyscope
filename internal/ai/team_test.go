package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"proxyscope/internal/store"
)

// team answers for each agent by the name in its instructions.
type team struct {
	mu    sync.Mutex
	reqs  map[string][]string
	reply func(agent string, n int, body string) string // n counts the agent role's requests from 1
}

func (p *team) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var b json.RawMessage
	json.NewDecoder(r.Body).Decode(&b)
	who := "lead"
	for _, role := range []string{"Traffic", "Security"} {
		if strings.Contains(string(b), "You are the "+role+" specialist") {
			who = role
		}
	}
	p.mu.Lock()
	p.reqs[who] = append(p.reqs[who], string(b))
	n := len(p.reqs[who])
	p.mu.Unlock()
	fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"prompt_tokens":%d,"completion_tokens":10}}`, p.reply(who, n, string(b)), len(b)/4)
}

func newTeam(t *testing.T, set *Settings, reply func(string, int, string) string) (*Chat, *team, *Audit) {
	p := &team{reqs: map[string][]string{}, reply: reply}
	c, _ := newChat(t, &provider{}, set)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	set.BaseURL = srv.URL
	c.Own = nil
	c.Roles = []Role{{Name: "traffic", Label: "Traffic", Tools: []string{"look", "boom"}}, {Name: "security", Label: "Security", Tools: []string{"boom"}}}
	log := &Audit{Path: t.TempDir() + "/audit.jsonl"}
	c.Audit = log.Append
	return c, p, log
}

func calls(cs ...string) string {
	var raw []string
	for _, c := range cs {
		var m struct {
			ToolCalls []json.RawMessage `json:"tool_calls"`
		}
		json.Unmarshal([]byte(c), &m)
		raw = append(raw, string(m.ToolCalls[0]))
	}
	return `{"content":null,"tool_calls":[` + strings.Join(raw, ",") + `]}`
}

func TestTeamWorksInParallelInSeparateContexts(t *testing.T) {
	both := make(chan struct{}, 2)
	c, p, log := newTeam(t, &Settings{}, func(who string, n int, _ string) string {
		switch {
		case who == "lead" && n == 1:
			return calls(callMsg("1", "ask_agent", `{"agent":"traffic","task":"find failures"}`), callMsg("2", "ask_agent", `{"agent":"security","task":"rate them"}`))
		case who == "lead":
			return `{"content":"all good"}`
		case who == "Traffic" && n == 1:
			return callMsg("3", "look", `{}`)
		case n == 1 || who == "Traffic" && n == 2: // each waits until the other is at work, too
			both <- struct{}{}
			for deadline := time.Now().Add(3 * time.Second); len(both) < 2; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					return `{"content":"alone"}`
				}
			}
		}
		return `{"content":"report of ` + who + `"}`
	})
	c.Notes = func(string) ([]store.Note, error) {
		return []store.Note{{ID: 1, Text: "shop uses #7 for login"}}, nil
	}
	c.Tools[0].Run = func(context.Context, string, json.RawMessage) (string, error) {
		return strings.Repeat("rawdata ", 300), nil
	}
	c.Send("S", "what fails?", "")
	st := waitFor(t, c, idle)
	last := p.reqs["lead"][1]
	if !strings.Contains(last, "report of Traffic") || !strings.Contains(last, "report of Security") {
		t.Fatalf("the coordinator lacks the reports, or they ran one after the other: %s", last)
	}
	if strings.Contains(last, "rawdata") || strings.Contains(last, `"look"`) {
		t.Error("the specialists' data or tools are in the coordinator's context")
	}
	if strings.Contains(p.reqs["Security"][0], `"name":"look"`) || strings.Contains(p.reqs["Traffic"][0], "what fails?") || strings.Contains(p.reqs["Traffic"][0], `"ask_agent"`) {
		t.Error("a specialist got more than its own tools and task")
	}
	for who, reqs := range p.reqs {
		if !strings.Contains(reqs[0], "shop uses #7") {
			t.Errorf("%s doesn't know the case notes", who)
		}
	}
	sum := 0
	for _, a := range st.Agents {
		sum += a.Tokens
		if a.Role != "traffic" { // agents asked together start in any order
			continue
		}
		if a.Status != "done" || a.Task != "find failures" || a.Steps != 2 {
			t.Errorf("agent %+v", a)
		}
		if es, ok := c.AgentEntries(a.ID); !ok || len(es) != 2 || es[0].Tool != "look" {
			t.Errorf("steps %+v", es)
		}
		if r, _ := log.Search(AuditQuery{Type: "task", Text: a.Name}); r.Total != 1 {
			t.Errorf("%d tasks logged for %s", r.Total, a.Name)
		}
	}
	if len(st.Agents) != 3 || sum != st.Tokens {
		t.Errorf("%d agents used %d, the chat %d", len(st.Agents), sum, st.Tokens)
	}

	c.Send("S", "thanks", "")
	waitFor(t, c, idle)
	c.Notes = func(string) ([]store.Note, error) { return nil, nil }
	if n := strings.Count(p.reqs["lead"][2], "shop uses #7"); n != 1 {
		t.Errorf("unchanged notes were sent %d times", n)
	}
	c.Send("S", "and now?", "")
	waitFor(t, c, idle)
	if !strings.Contains(p.reqs["lead"][3], "note 1 was removed") {
		t.Error("the coordinator doesn't know that the notes were removed")
	}
}

func TestManySpecialistsNeedAPlan(t *testing.T) {
	ask := callMsg("a", "ask_agent", `{"agent":"traffic","task":"x"}`)
	plan := callMsg("p", "propose_plan", `{"steps":[{"agent":"traffic","task":"count"},{"agent":"security","task":"check"}]}`)
	c, p, _ := newTeam(t, &Settings{QuestionLimit: 150_000}, func(who string, n int, _ string) string {
		if who != "lead" {
			return `{"content":"ok"}`
		}
		return []string{calls(ask, ask, ask), plan, plan, calls(ask, ask), `{"content":"end"}`}[n-1]
	})
	c.Send("S", "big question", "")
	st := waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	if n := len(p.reqs["Traffic"]); n != 2 || !strings.Contains(p.reqs["lead"][1], "use propose_plan") {
		t.Fatalf("%d specialists ran without a plan", n)
	}
	if a := st.Approval; a.Tool != "propose_plan" || !strings.Contains(a.Text, "2. Security: check") || !strings.Contains(a.Text, "Expected: about") || !strings.Contains(a.Text, "At most: about 100000") {
		t.Errorf("approval %+v", a)
	}
	if c.Decide(st.Waiting, "chat", "") == nil {
		t.Error("plans were allowed for the whole chat")
	}
	if c.Decide(st.Waiting, "change", " ") == nil {
		t.Error("a change without saying what")
	}
	c.Decide(st.Waiting, "change", "skip security")
	first := st.Waiting
	st = waitFor(t, c, func(s State) bool { return s.Waiting > first })
	if !strings.Contains(p.reqs["lead"][2], "skip security") {
		t.Error("the coordinator doesn't know what to change")
	}
	if e := st.Entries[len(st.Entries)-2]; e.Status != "changed" {
		t.Errorf("the first plan is shown as %s", e.Status)
	}
	c.Decide(st.Waiting, "allow", "")
	waitFor(t, c, idle)
	if n := len(p.reqs["Traffic"]); n != 4 {
		t.Errorf("%d specialists ran, want 4", n)
	}
}

func TestRefusedPlanStopsTheQuestion(t *testing.T) {
	ask := callMsg("a", "ask_agent", `{"agent":"traffic","task":"x"}`)
	c, p, _ := newTeam(t, &Settings{}, func(who string, n int, _ string) string {
		return []string{callMsg("p", "propose_plan", `{"steps":[{"agent":"traffic","task":"count"}]}`), ask, `{"content":"end"}`, ask, `{"content":"end"}`}[n-1]
	})
	c.Send("S", "one", "")
	c.Decide(waitFor(t, c, func(s State) bool { return s.Waiting > 0 }).Waiting, "deny", "")
	waitFor(t, c, idle)
	if len(p.reqs["Traffic"]) != 0 {
		t.Error("a specialist worked although the user refused")
	}
	c.Send("S", "two", "")
	waitFor(t, c, idle)
	if len(p.reqs["Traffic"]) == 0 {
		t.Error("the refusal also stopped the next question")
	}
	if (Settings{BaseURL: "http://localhost:1", QuestionLimit: minQuestion - 1}).Validate() == nil {
		t.Error("accepted a question limit that leaves no room for a step")
	}
}

func TestQuestionLimitEndsWithAnAnswer(t *testing.T) {
	c, p, _ := newTeam(t, &Settings{QuestionLimit: 30_000}, func(who string, n int, body string) string {
		if strings.Contains(body, `"tool_choice":"none"`) {
			return `{"content":"partial ` + who + `"}`
		}
		if who == "lead" {
			return callMsg(fmt.Sprint(n), "ask_agent", `{"agent":"traffic","task":"never ends"}`)
		}
		return callMsg(fmt.Sprint(n), "look", `{}`)
	})
	c.Tools[0].Run = func(context.Context, string, json.RawMessage) (string, error) {
		return strings.Repeat("junk ", 1000), nil
	}
	c.Send("S", "go", "")
	st := waitFor(t, c, idle)
	if e := st.Entries[len(st.Entries)-1]; e.Text != "partial lead" {
		t.Errorf("last entry %+v", e)
	}
	if st.Agents[1].Status != "done" || st.Agents[1].Tokens > 30_000/agentShare || st.Tokens > 32_000 {
		t.Errorf("agent used %d, all %d", st.Agents[1].Tokens, st.Tokens)
	}
	if !strings.Contains(p.reqs["lead"][1], "partial Traffic") {
		t.Error("the unfinished work was lost")
	}
}

func TestOneApprovalAtATimeAcrossAgents(t *testing.T) {
	c, _, _ := newTeam(t, &Settings{Tools: map[string]bool{"boom": true}}, func(who string, n int, _ string) string {
		if who == "lead" && n == 1 {
			return calls(callMsg("1", "ask_agent", `{"agent":"traffic","task":"x"}`), callMsg("2", "ask_agent", `{"agent":"security","task":"y"}`))
		}
		if who != "lead" && n == 1 {
			return callMsg("b"+who, "boom", `{}`)
		}
		return `{"content":"end"}`
	})
	c.Send("S", "go", "")
	st := waitFor(t, c, func(s State) bool { return s.Waiting > 0 })
	first := st.Approval
	if first.Name != st.Agents[first.Agent].Name || st.Agents[first.Agent].Status != "waiting" {
		t.Errorf("approval %+v, agents %+v", first, st.Agents)
	}
	c.Decide(first.N, "deny", "")
	st = waitFor(t, c, func(s State) bool { return s.Waiting > first.N })
	if st.Approval.Agent == first.Agent {
		t.Error("the same agent asked twice")
	}
	c.Stop()
	st = waitFor(t, c, idle)
	if st.Approval != nil || st.Agents[0].Status != "stopped" {
		t.Errorf("after stop %+v", st)
	}
}
