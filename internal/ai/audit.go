package ai

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Record is one entry of the audit log. Messages are logged exactly as sent, so masked secrets stay
// masked. The API key is never logged.
type Record struct {
	ID   int64 `json:"id"`   // position in the file, filled in when reading
	Time int64 `json:"time"` // unix ms
	// Type is system (instructions), user, task (from the coordinator to a specialist) or tool_result
	// (all sent to the provider), assistant (received),
	// request (one call of the provider), decision (about a risky action),
	// context (data removed from the conversation) or settings (changed).
	Type    string          `json:"type"`
	Chat    string          `json:"chat,omitempty"`
	Agent   string          `json:"agent,omitempty"`
	Session string          `json:"session,omitempty"` // capture the chat was about
	Model   string          `json:"model,omitempty"`
	URL     string          `json:"url,omitempty"`
	Tool    string          `json:"tool,omitempty"`
	Status  string          `json:"status,omitempty"` // of requests and decisions
	Text    string          `json:"text,omitempty"`
	Calls   []Call          `json:"calls,omitempty"`   // tool calls the model asked for
	Request *RequestInfo    `json:"request,omitempty"` // for type request
	Raw     json.RawMessage `json:"raw,omitempty"`     // the provider's message, untouched
}

// Call is a tool call requested by the model.
type Call struct {
	Tool string `json:"tool"`
	Args string `json:"args"`
}

// RequestInfo describes one request. It repeats the whole conversation each time, so only new messages
// are logged and this tells how many were sent in all.
type RequestInfo struct {
	Messages         int      `json:"messages"`
	Shortened        int      `json:"shortened,omitempty"` // tool results sent without their data
	Tools            []string `json:"tools"`               // offered to the model
	PromptTokens     int      `json:"promptTokens"`
	CompletionTokens int      `json:"completionTokens"`
	Ms               int64    `json:"ms"`
}

// Audit is an append-only log of JSON lines.
// shortcut: one file, read in full by every search (about a second per few hundred MB), split it by month when logs get that big.
type Audit struct {
	Path string
	mu   sync.Mutex
}

// Append writes a record.
func (a *Audit) Append(r Record) error {
	if r.Time == 0 {
		r.Time = time.Now().UnixMilli()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	line := append(b, '\n')
	last := []byte{'\n'}
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		f.ReadAt(last, st.Size()-1)
	}
	if last[0] != '\n' { // a crash cut the previous record short: don't lose this one with it
		line = append([]byte{'\n'}, line...)
	}
	_, err = f.Write(line)
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	return nil
}

// AuditQuery selects records; empty fields match everything.
type AuditQuery struct {
	Text  string // case-insensitive
	Type  string
	Chat  string
	Limit int
}

// AuditChat is a conversation in the log.
type AuditChat struct {
	ID    string `json:"id"`
	Time  int64  `json:"time"`
	Title string `json:"title"` // the first question
}

// AuditResult holds the newest matches with their text shortened.
type AuditResult struct {
	Records []Record    `json:"records"`
	Total   int         `json:"total"`
	Chats   []AuditChat `json:"chats"` // newest first, whatever the query
	Damaged int         `json:"damaged"`
}

const (
	auditSnippet  = 240
	maxAuditItems = 2000
)

// Search reads the log and returns the newest records that match.
func (a *Audit) Search(q AuditQuery) (AuditResult, error) {
	res := AuditResult{Records: []Record{}, Chats: []AuditChat{}}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	q.Limit = min(q.Limit, maxAuditItems)
	f, err := os.Open(a.Path)
	if errors.Is(err, os.ErrNotExist) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	defer f.Close()
	needle := strings.ToLower(q.Text)
	chats := map[string]int{}
	rd := bufio.NewReaderSize(f, 256<<10)
	for pos := int64(0); ; {
		line, err := rd.ReadBytes('\n')
		if err == io.EOF {
			break // a line without its end is still being written
		}
		if err != nil {
			return res, err
		}
		id := pos
		pos += int64(len(line))
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			res.Damaged++
			continue
		}
		r.ID = id
		if r.Chat != "" {
			i, ok := chats[r.Chat]
			if !ok {
				i = len(res.Chats)
				chats[r.Chat] = i
				res.Chats = append(res.Chats, AuditChat{ID: r.Chat, Time: r.Time})
			}
			if res.Chats[i].Title == "" && r.Type == "user" {
				title, _, _ := strings.Cut(r.Text, "\n")
				res.Chats[i].Title = cut(title, 80)
			}
		}
		if q.Type != "" && r.Type != q.Type || q.Chat != "" && r.Chat != q.Chat || !r.contains(needle) {
			continue
		}
		res.Total++
		if res.Records = append(res.Records, r.shorten(needle)); len(res.Records) >= 2*q.Limit {
			res.Records = slices.Clone(res.Records[q.Limit:])
		}
	}
	res.Records = res.Records[max(len(res.Records)-q.Limit, 0):]
	slices.Reverse(res.Records)
	slices.Reverse(res.Chats)
	return res, nil
}

func (r *Record) contains(needle string) bool {
	if needle == "" {
		return true
	}
	has := func(s string) bool { return strings.Contains(strings.ToLower(s), needle) }
	return has(r.Text) || has(r.Tool) || has(r.Agent) || has(r.Status) || has(r.Model) || has(r.Session) || has(string(r.Raw)) ||
		slices.ContainsFunc(r.Calls, func(c Call) bool { return has(c.Tool) || has(c.Args) })
}

// shorten keeps the text around the first match, enough for a list.
func (r Record) shorten(needle string) Record {
	r.Raw = nil
	if len(r.Text) > auditSnippet {
		at := 0
		if needle != "" {
			at = max(strings.Index(strings.ToLower(r.Text), needle)-auditSnippet/3, 0)
		}
		at = min(at, len(r.Text)-auditSnippet)
		text := cut(r.Text[at:], auditSnippet)
		if at > 0 {
			text = "…" + strings.ToValidUTF8(text, "")
		}
		r.Text = strings.Clone(text) // a substring would keep the whole message in memory
	}
	for i := range r.Calls {
		r.Calls[i].Args = cut(r.Calls[i].Args, auditSnippet)
	}
	return r
}

// Get returns one record in full.
func (a *Audit) Get(id int64) (r Record, err error) {
	missing := errors.New("no such audit record")
	f, err := os.Open(a.Path)
	if err != nil {
		return r, missing
	}
	defer f.Close()
	if id > 0 {
		var before [1]byte
		if _, err := f.ReadAt(before[:], id-1); err != nil || before[0] != '\n' {
			return r, missing
		}
	}
	if _, err := f.Seek(id, io.SeekStart); err != nil {
		return r, missing
	}
	line, err := bufio.NewReader(f).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &r) != nil {
		return r, missing
	}
	r.ID = id
	return r, nil
}

func (c *Chat) audit(r Record) error {
	if c.Audit == nil {
		return nil
	}
	c.mu.Lock()
	r.Chat = c.id
	c.mu.Unlock()
	if err := c.Audit(r); err != nil {
		return fmt.Errorf("stopped, because activity could not be recorded: %w", err)
	}
	return nil
}

func (a *agent) audit(r Record) error {
	r.Agent = a.name()
	return a.c.audit(r)
}

// recordSent logs the messages that this request sends for the first time.
func (a *agent) recordSent(session string, msgs []message) error {
	if msgs[0].Content != a.system {
		if err := a.audit(Record{Type: "system", Session: session, Text: msgs[0].Content}); err != nil {
			return err
		}
		a.system = msgs[0].Content
	}
	names := map[string]string{}
	for i, m := range msgs {
		for _, tc := range m.ToolCalls {
			names[tc.id] = tc.name
		}
		if i == 0 || m.logged || m.Role == "assistant" { // replies were logged when they came in
			continue
		}
		r := Record{Type: m.Role, Session: session, Text: m.Content}
		if m.Role == "user" && a.role != nil {
			r.Type = "task"
		}
		if m.Role == "tool" {
			r.Type, r.Tool = "tool_result", names[m.ToolCallID]
		}
		if err := a.audit(r); err != nil {
			return err
		}
	}
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	for i := range msgs { // msgs is a copy of a.msgs, which only this agent changes while it works
		a.msgs[i].logged = true
	}
	return nil
}

// recordReply logs the request itself and the provider's message.
func (a *agent) recordReply(session string, set Settings, msgs []message, tools []Tool, m message, u Usage, took time.Duration, failed error) error {
	info := RequestInfo{Messages: len(msgs), Tools: []string{}, PromptTokens: u.Prompt, CompletionTokens: u.Completion, Ms: took.Milliseconds()}
	for _, t := range tools {
		info.Tools = append(info.Tools, t.Name)
	}
	for _, x := range msgs {
		if x.dropped {
			info.Shortened++
		}
	}
	r := Record{Type: "request", Session: session, Model: set.Model, URL: strings.TrimRight(set.BaseURL, "/") + "/chat/completions", Status: "ok", Request: &info}
	if failed != nil {
		r.Status, r.Text = "failed", failed.Error()
	}
	if err := a.audit(r); err != nil || m.raw == nil {
		return err
	}
	r = Record{Type: "assistant", Session: session, Model: set.Model, Text: m.Content, Raw: m.raw}
	for _, tc := range m.ToolCalls {
		r.Calls = append(r.Calls, Call{tc.name, tc.args})
	}
	return a.audit(r)
}
