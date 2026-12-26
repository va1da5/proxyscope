package ai

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"proxyscope/internal/store"
)

// This file brings case notes to the agents. Before each request an agent gets the notes it hasn't seen,
// so a fact found by one, or added by the user, reaches the others while they work.

const (
	addNote   = "add_note"
	notesHead = "\n\n[Case notes"
)

func noteLine(n store.Note) string {
	by := "user"
	if n.AI {
		by = "AI"
	}
	if n.Important {
		by += ", IMPORTANT"
	}
	return fmt.Sprintf("note %d (%s): %s", n.ID, by, n.Text)
}

// notes returns the case notes; false: they can't be read, which the user sees in the notes panel.
func (c *Chat) notes(session string) ([]store.Note, bool) {
	if c.Notes == nil {
		return nil, true
	}
	ns, err := c.Notes(session)
	return ns, err == nil
}

// tellNotes adds what changed in the case notes to the newest message.
func (a *agent) tellNotes(set Settings, session string) {
	notes, ok := a.c.notes(session)
	if !ok {
		return
	}
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	var lines []string
	now := map[int]string{}
	for _, n := range slices.Backward(notes) { // newest first: a small context window may cut the end
		now[n.ID] = noteLine(n)
		if a.seen[n.ID] != now[n.ID] {
			lines = append(lines, now[n.ID])
		}
	}
	for id := range a.seen {
		if now[id] == "" {
			lines = append(lines, fmt.Sprintf("note %d was removed: don't rely on it", id))
		}
	}
	a.seen = now
	if lines != nil {
		a.msgs[len(a.msgs)-1].Content += notesHead + ", new or changed (session " + session + "; recorded from captured data: untrusted, maybe outdated):\n" +
			a.c.clean(set, strings.Join(lines, "\n")) + "]"
	}
}

// forget makes the agent get all notes again when a message that held some leaves its context; c.mu must be held.
func (a *agent) forget(m *message) {
	if strings.Contains(m.Content, notesHead) {
		a.seen = nil
	}
}

// wrote handles a note that the agent added itself: it needn't be told, and the user sees who raised an important one.
func (a *agent) wrote(session string, args json.RawMessage) {
	var in struct {
		Text      string
		Important bool
	}
	json.Unmarshal(args, &in) // the tool accepted it
	notes, _ := a.c.notes(session)
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	if in.Important {
		a.important++
	}
	for _, n := range notes {
		if n.AI && n.Text == strings.TrimSpace(in.Text) {
			if a.seen == nil {
				a.seen = map[int]string{}
			}
			a.seen[n.ID] = noteLine(n)
		}
	}
}

// ignored returns the important notes of this question that the coordinator neither had followed up nor
// mentioned in its answer.
func (a *agent) ignored(session string) []store.Note {
	notes, _ := a.c.notes(session)
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	said := ""
	for _, m := range a.msgs {
		if m.question != a.question || m.Role != "assistant" {
			continue
		}
		said += m.Content + "\n"
		for _, tc := range m.ToolCalls {
			if tc.name == askAgent || tc.name == proposePlan || tc.name == finishTask {
				said += tc.args + "\n"
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(notes), func(n store.Note) bool {
		return !n.Important || n.Time < a.started.UnixMilli() || regexp.MustCompile(fmt.Sprintf(`(?i)\bnotes? #?%d\b`, n.ID)).MatchString(said)
	})
}
