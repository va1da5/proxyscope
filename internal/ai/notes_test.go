package ai

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"proxyscope/internal/store"
)

// board is a set of case notes with the add_note tool.
type board struct {
	mu    sync.Mutex
	notes []store.Note
}

func (b *board) add(text string, important bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.notes = append(b.notes, store.Note{ID: len(b.notes) + 1, Text: text, AI: true, Important: important, Time: time.Now().UnixMilli()})
}

func (b *board) use(c *Chat) {
	c.Notes = func(string) ([]store.Note, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return append([]store.Note{}, b.notes...), nil
	}
	c.Tools = append(c.Tools, Tool{Name: addNote, Params: json.RawMessage(`{"type":"object"}`), Run: func(_ context.Context, _ string, raw json.RawMessage) (string, error) {
		var in struct {
			Text      string
			Important bool
		}
		json.Unmarshal(raw, &in)
		b.add(in.Text, in.Important)
		return "saved", nil
	}})
	for i := range c.Roles {
		c.Roles[i].Tools = append(c.Roles[i].Tools, addNote)
	}
}

func TestNotesReachAgentsAtWork(t *testing.T) {
	b := &board{}
	written := make(chan struct{})
	c, p, _ := newTeam(t, &Settings{Tools: map[string]bool{"boom": true}}, func(who string, n int, _ string) string {
		switch {
		case who == "lead" && n == 1:
			return calls(callMsg("1", "ask_agent", `{"agent":"traffic","task":"x"}`), callMsg("2", "ask_agent", `{"agent":"security","task":"y"}`))
		case who == "Traffic" && n == 1:
			return callMsg("3", "add_note", `{"text":"login is #7"}`)
		case who == "Traffic" && n == 2:
			close(written)
		case who == "Security" && n == 1:
			<-written
			return callMsg("4", "add_note", `{"text":"cookie lacks HttpOnly"}`)
		}
		return `{"content":"done"}`
	})
	b.use(c)
	c.Send("S", "go", "")
	waitFor(t, c, idle)
	if r := p.reqs["Security"]; strings.Contains(r[0], "login is #7") || !strings.Contains(r[1], "note 1 (AI): login is #7") {
		t.Error("a note didn't reach the agent that was already working")
	}
	if strings.Contains(p.reqs["Traffic"][1], notesHead[2:]) {
		t.Error("the author was told its own note")
	}
	if r := p.reqs["lead"][1]; !strings.Contains(r, "note 1 (AI)") || !strings.Contains(r, "note 2 (AI)") {
		t.Error("the coordinator lacks the notes")
	}
}

func TestNotesComeBackWithDroppedResults(t *testing.T) {
	b := &board{}
	b.add("keep this", false)
	c, p, _ := newTeam(t, &Settings{}, func(who string, n int, _ string) string {
		if who == "lead" {
			return []string{callMsg("1", "ask_agent", `{"agent":"traffic","task":"x"}`), `{"content":"end"}`}[n-1]
		}
		if n == 1 {
			return callMsg("2", "look", `{}`)
		}
		if n == 2 {
			return callMsg("3", "free_context", `{"results":[1],"notes":"n"}`)
		}
		return `{"content":"done"}`
	})
	b.use(c)
	c.Tools[0].Run = func(context.Context, string, json.RawMessage) (string, error) {
		b.add("newer", false)
		return strings.Repeat("data ", 200), nil
	}
	c.Send("S", "go", "")
	waitFor(t, c, idle)
	if r := p.reqs["Traffic"][2]; strings.Count(r, "note 2 (AI)") != 1 || strings.Contains(r, "data data") {
		t.Errorf("a note left the context together with a result: %s", r)
	}
}

func TestImportantNotesAreNotIgnored(t *testing.T) {
	for name, lead := range map[string][]string{
		"mentioned at once": {`{"content":"fine, and note 2 needs no action because it is a test key"}`},
		"after a reminder":  {`{"content":"fine"}`, callMsg("5", "ask_agent", `{"agent":"security","task":"check note 2"}`), `{"content":"rated"}`},
		"never":             {`{"content":"fine"}`, `{"content":"as I said"}`},
	} {
		b := &board{}
		b.add("old one", true) // of an earlier question
		b.notes[0].Time -= 60_000
		c, p, _ := newTeam(t, &Settings{}, func(who string, n int, _ string) string {
			switch {
			case who == "lead" && n == 1:
				return callMsg("1", "ask_agent", `{"agent":"traffic","task":"x"}`)
			case who == "lead":
				return lead[n-2]
			case who == "Traffic" && n == 1:
				return callMsg("2", "add_note", `{"text":"API key in #9","important":true}`)
			}
			return `{"content":"done"}`
		})
		b.use(c)
		c.Send("S", "go", "")
		st := waitFor(t, c, idle)
		if n := len(p.reqs["lead"]) - 1; n != len(lead) {
			t.Errorf("%s: %d requests after the note, want %d", name, n, len(lead))
		}
		if !strings.Contains(p.reqs["lead"][1], "note 2 (AI, IMPORTANT): API key in #9") || st.Agents[1].Important != 1 {
			t.Errorf("%s: not marked: %+v", name, st.Agents[1])
		}
		last := st.Entries[len(st.Entries)-1]
		if told := strings.Contains(last.Text, "not followed up: note 2"); told != (name == "never") {
			t.Errorf("%s: the user sees %+v", name, last)
		}
		for _, r := range p.reqs["lead"] {
			if i := strings.Index(r, "still open"); i > 0 && strings.Contains(r[i:], "old one") {
				t.Errorf("%s: reminded of a note from an earlier question", name)
			}
		}
	}
}
