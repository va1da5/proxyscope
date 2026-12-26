package ai

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"proxyscope/internal/store"
)

// This file keeps chats on disk, one JSON file each, and lets the user decide what stays in one.

// ChatInfo describes a saved chat.
type ChatInfo struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Updated  int64  `json:"updated"` // Unix milliseconds
	Session  string `json:"session"` // capture the latest question is about
	Question int    `json:"question"`
	Tokens   int    `json:"tokens"`
}

type savedChat struct {
	ChatInfo
	Seen     map[int]string         `json:"seen,omitempty"` // case notes the coordinator knows
	Scale    float64                `json:"scale,omitempty"`
	Unmasked bool                   `json:"unmasked,omitempty"`
	Progress string                 `json:"progress,omitempty"`
	Exempt   int                    `json:"exempt,omitempty"`
	Agents   []savedAgent           `json:"agents"`
	Msgs     []savedMessage         `json:"msgs"` // of the coordinator; the others' are not needed after their answer
	Left     map[int][]savedMessage `json:"left,omitempty"`
}

type savedAgent struct {
	AgentState
	Entries    []Entry `json:"entries"`
	Results    int     `json:"results,omitempty"`
	Context    int     `json:"context,omitempty"`
	Window     int     `json:"window,omitempty"`
	WindowFrom string  `json:"windowFrom,omitempty"`
}

// savedMessage adds what the provider must not get.
type savedMessage struct {
	message
	Question int  `json:"question"`
	Result   int  `json:"result,omitempty"`
	Dropped  bool `json:"dropped,omitempty"`
	Logged   bool `json:"logged,omitempty"`
}

func toSaved(ms []message) []savedMessage {
	out := []savedMessage{}
	for _, m := range ms {
		out = append(out, savedMessage{m, m.question, m.result, m.dropped, m.logged})
	}
	return out
}

func fromSaved(ms []savedMessage) []message {
	out := []message{}
	for _, s := range ms {
		m := s.message
		m.question, m.result, m.dropped, m.logged = s.Question, s.Result, s.Dropped, s.Logged
		out = append(out, m)
	}
	return out
}

var chatID = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}\.[0-9]{3}$`)

func (c *Chat) path(id string) (string, error) {
	if c.Dir == "" || !chatID.MatchString(id) {
		return "", errors.New("there is no such chat")
	}
	return filepath.Join(c.Dir, id+".json"), nil
}

func newChatID() string { return time.Now().Format("20060102-150405.000") }

// snapshot returns the chat up to question upTo; c.mu must be held.
func (c *Chat) snapshot(upTo int) savedChat {
	s := savedChat{ChatInfo: ChatInfo{ID: c.id, Title: c.title, Updated: time.Now().UnixMilli(), Session: c.session, Question: upTo, Tokens: c.tokens},
		Seen: c.agents[0].seen, Scale: c.scale, Unmasked: c.unmasked, Progress: c.progress, Exempt: c.exempt, Left: map[int][]savedMessage{}}
	for i, a := range c.agents {
		if a.question > upTo && i > 0 {
			continue
		}
		entries := slices.DeleteFunc(slices.Clone(a.entries), func(e Entry) bool { return e.Question > upTo })
		s.Agents = append(s.Agents, savedAgent{a.state(), entries, a.results, a.context, a.window, a.windowFrom})
	}
	s.Msgs = toSaved(slices.DeleteFunc(slices.Clone(c.agents[0].msgs), func(m message) bool { return m.question > upTo }))
	for q, ms := range c.leftOut {
		if q <= upTo {
			s.Left[q] = toSaved(ms)
		}
	}
	return s
}

// save writes the chat to disk; c.mu must be held. A chat that can't be saved goes on, and the user is told.
func (c *Chat) save() {
	if c.Dir == "" || len(c.agents) == 0 {
		return
	}
	c.problem = ""
	b, err := json.Marshal(c.snapshot(c.question))
	if err == nil {
		err = os.MkdirAll(c.Dir, 0o700)
	}
	if err == nil {
		// shortcut: two ProxyScope processes with the same chat open overwrite each other's; lock the file if that is ever needed.
		err = store.WriteFileAtomic(filepath.Join(c.Dir, c.id+".json"), b)
	}
	if err != nil {
		c.problem = "This chat could not be saved and will be lost when ProxyScope stops: " + err.Error()
	}
}

// restore makes s the current chat; c.mu must be held.
func (c *Chat) restore(s savedChat) error {
	if len(s.Agents) == 0 || len(s.Msgs) == 0 || s.Agents[0].Role != "" {
		return errors.New("the chat file is damaged")
	}
	c.clear()
	c.id, c.title, c.session, c.question, c.tokens = s.ID, s.Title, s.Session, s.Question, s.Tokens
	c.scale, c.unmasked, c.progress, c.exempt = s.Scale, s.Unmasked, s.Progress, s.Exempt
	for q, ms := range s.Left {
		c.leftOut[q] = fromSaved(ms)
	}
	for _, x := range s.Agents {
		a := &agent{c: c, id: x.ID, task: x.Task, question: x.Question, status: x.Status, took: time.Duration(x.Ms) * time.Millisecond, steps: x.Steps, important: x.Important, tokens: x.Tokens,
			entries: x.Entries, results: x.Results, context: x.Context, window: x.Window, windowFrom: x.WindowFrom}
		if x.Role != "" {
			if a.role = c.role(x.Role); a.role == nil { // from another version
				a.role = &Role{Name: x.Role, Label: x.Role}
			}
		}
		// Saved in the middle of work, which ended with the process.
		for i := range a.entries {
			if st := &a.entries[i].Status; *st == "running" || *st == "waiting" {
				*st = "stopped"
			}
		}
		if a.status == "queued" || a.status == "working" || a.status == "waiting" {
			a.status = "stopped"
			a.log(Entry{Role: "error", Text: "stopped, because ProxyScope was closed"})
		}
		c.agents = append(c.agents, a)
	}
	lead := c.agents[0]
	lead.msgs, lead.seen = fromSaved(s.Msgs), s.Seen
	// Calls without results would make the provider reject the chat.
	if last := len(lead.msgs) - 1; len(lead.msgs[last].ToolCalls) > 0 {
		lead.msgs = lead.msgs[:last]
	}
	return nil
}

func (c *Chat) read(id string) (savedChat, error) {
	var s savedChat
	p, err := c.path(id)
	if err != nil {
		return s, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return s, errors.New("there is no such chat")
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err == nil && s.ID != id {
		err = errors.New("the chat file is damaged")
	}
	return s, err
}

// List returns the saved chats, latest first.
// shortcut: reads every file whole, fine for hundreds of chats; keep an index when there are thousands.
func (c *Chat) List() []ChatInfo {
	out := []ChatInfo{}
	files, _ := filepath.Glob(filepath.Join(c.Dir, "*.json"))
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".json")
		if !chatID.MatchString(id) {
			continue
		}
		s, err := c.read(id)
		if err != nil {
			slog.Warn("saved AI chat can't be read", "file", f, "err", err)
			continue
		}
		out = append(out, s.ChatInfo)
	}
	slices.SortFunc(out, func(a, b ChatInfo) int { return cmp.Compare(b.Updated, a.Updated) })
	return out
}

// Open continues a saved chat; "" opens the latest, if there is one.
func (c *Chat) Open(id string) error {
	if id == "" {
		list := c.List()
		if len(list) == 0 {
			return nil
		}
		id = list[0].ID
	}
	s, err := c.read(id)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy {
		return errBusy
	}
	if err := c.restore(s); err != nil {
		return err
	}
	c.save() // the chat used last opens after a restart
	c.Changed()
	return nil
}

// Delete removes a saved chat. The audit log keeps its records.
func (c *Chat) Delete(id string) error {
	p, err := c.path(id)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == c.id && c.busy {
		return errBusy
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if id == c.id {
		c.clear()
	}
	c.Changed()
	return nil
}

func (c *Chat) editable(n int) error {
	if c.busy {
		return errBusy
	}
	if n < 1 || n > c.question {
		return fmt.Errorf("there is no question %d", n)
	}
	return nil
}

// Branch starts a new chat from a copy of this one up to question n. This one stays as it is.
func (c *Chat) Branch(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.editable(n); err != nil {
		return err
	}
	b, err := json.Marshal(c.snapshot(n)) // a real copy, so the two share nothing
	if err != nil {
		return err
	}
	var s savedChat
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	s.ID, s.Title, s.Tokens = newChatID(), strings.TrimSuffix(s.Title, " (branch)")+" (branch)", 0
	s.Exempt = 0
	s.Seen = nil // maybe sent with a later question
	if err := c.restore(s); err != nil {
		return err
	}
	c.save()
	c.Changed()
	return nil
}

// LeaveOut takes question n and all work on it out of what the model gets, or puts it back. The user
// still sees it.
func (c *Chat) LeaveOut(n int, out bool) error {
	text := "put back into"
	if out {
		text = "left out of"
	}
	if err := c.leaveOut(n, out); err != nil {
		return err
	}
	c.Changed()
	return c.audit(Record{Type: "context", Text: fmt.Sprintf("Question %d was %s the context by the user", n, text)})
}

func (c *Chat) leaveOut(n int, out bool) error {
	set := c.Settings()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.editable(n); err != nil {
		return err
	}
	a := c.agents[0]
	of := func(m message) bool { return m.question == n && m.Role != "system" }
	if out {
		if !slices.ContainsFunc(a.msgs, of) {
			return errors.New("this question is not in the context")
		}
		for _, m := range a.msgs {
			if of(m) {
				c.leftOut[n] = append(c.leftOut[n], m)
			}
		}
		a.msgs = slices.DeleteFunc(a.msgs, of)
	} else {
		ms := c.leftOut[n]
		if len(ms) == 0 {
			return errors.New("this question was not left out")
		}
		at := slices.IndexFunc(a.msgs, func(m message) bool { return m.question > n })
		if at < 0 {
			at = len(a.msgs)
		}
		a.msgs = slices.Insert(a.msgs, at, ms...)
		delete(c.leftOut, n)
	}
	a.seen = nil // the case notes may have been in there
	a.context = a.size(a.tools(set))
	c.save()
	return nil
}
