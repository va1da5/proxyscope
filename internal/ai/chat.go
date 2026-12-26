package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/store"
)

// Entry is one step of an agent as the user sees it.
type Entry struct {
	Role string `json:"role"` // user, assistant, tool, context (data was removed) or error
	Text string `json:"text,omitempty"`
	Tool string `json:"tool,omitempty"`
	Args string `json:"args,omitempty"`
	// Session is the capture that #numbers in Text belong to.
	Session  string `json:"session,omitempty"`
	Status   string `json:"status,omitempty"` // tools: running, waiting, done, failed, denied, changed or stopped
	Question int    `json:"question"`         // number of the user's message it belongs to
}

// Approval is the one action or question that waits for the user.
type Approval struct {
	N        int    `json:"n"`
	Agent    int    `json:"agent"`
	Name     string `json:"name"` // of the agent
	Tool     string `json:"tool"`
	Args     string `json:"args"`
	Text     string `json:"text"` // what will really happen
	EachTime bool   `json:"eachTime"`
	// Options are answers the AI suggests to its question.
	Options []string `json:"options,omitempty"`
}

// AgentState is an agent without its steps, which AgentEntries returns.
type AgentState struct {
	ID        int    `json:"id"`
	Role      string `json:"role"` // empty: the coordinator
	Name      string `json:"name"`
	Task      string `json:"task,omitempty"`
	Status    string `json:"status"` // queued, working, waiting, done, failed or stopped
	Question  int    `json:"question"`
	Tokens    int    `json:"tokens"`
	Steps     int    `json:"steps"`
	Important int    `json:"important"` // important case notes it raised
	Ms        int64  `json:"ms"`
}

// State is the chat as shown in the UI.
type State struct {
	Entries []Entry `json:"entries"` // of the coordinator
	Busy    bool    `json:"busy"`
	// Waiting is the number of the approval that is needed; 0 = none.
	Waiting    int             `json:"waiting"`
	Approval   *Approval       `json:"approval"`
	Agents     []AgentState    `json:"agents"`
	Question   int             `json:"question"` // counts the user's messages
	Questions  []QuestionState `json:"questions"`
	ID         string          `json:"id"`                // empty: a new chat
	Problem    string          `json:"problem,omitempty"` // the chat is not saved
	Tokens     int             `json:"tokens"`
	TokenLimit int             `json:"tokenLimit"` // 0 = no limit
	// Context is how many tokens the coordinator works with, out of Window (0 = not known yet).
	Context    int    `json:"context"`
	Window     int    `json:"window"`
	WindowFrom string `json:"windowFrom"` // set, reported, assumed, or budget when that is smaller
	// Task is what the team works on by itself; nil: nothing.
	Task     *TaskState `json:"task"`
	Progress string     `json:"progress,omitempty"` // the AI's record of its latest task
}

// QuestionState tells how much of the coordinator's context a question and the work on it take.
type QuestionState struct {
	Tokens  int  `json:"tokens"` // about; 0 = nothing of it is left
	LeftOut bool `json:"leftOut"`
}

type decision struct{ choice, note string }

// Chat is a conversation with a team: the coordinator talks to the user and asks specialists, who have
// the tools and work in contexts of their own. One is open at a time; all are kept in Dir.
type Chat struct {
	Tools    []Tool
	Scripts  func() []Tool // the user's own, which can change at any time; may be nil
	Roles    []Role
	Own      []string // tools the coordinator has itself
	Settings func() Settings
	Changed  func() // the state changed; must not block
	// Notify tells a user who may not be looking that they are needed or that a task ended; may be nil.
	Notify func(title, text string)
	// Notes returns the facts recorded for a session.
	Notes func(session string) ([]store.Note, error)
	// Dir holds the saved chats; "" saves none.
	Dir string
	// Audit records what goes to and comes from the provider, and the user's approvals. When it fails,
	// the assistant stops rather than work unrecorded.
	Audit func(Record) error

	mu       sync.Mutex
	agents   []*agent // the coordinator is the first
	busy     bool
	cancel   context.CancelFunc
	tokens   int               // used in this chat
	spent    int               // used for this question
	question int               // counts the user's messages
	asked    int               // specialists asked for this question
	planned  int               // specialists the user approved in a plan for this question
	refused  bool              // the user refused the last plan for this question
	auto     *autoRun          // the task the team works on by itself; nil: an ordinary question
	progress string            // the AI's record of its latest task
	exempt   int               // tokens used for tasks, which have budgets of their own
	allowed  map[string]bool   // risky tools approved for the rest of this chat
	turn     int               // numbers approvals
	title    string            // the first question
	leftOut  map[int][]message // questions the user took out of the coordinator's context
	unmasked bool              // made while masking was off
	problem  string            // why the chat isn't saved
	session  string            // capture the latest message is about
	id       string            // names this chat in the audit log
	scale    float64           // the provider's token count compared with our estimate; 0 = unknown

	approval *Approval
	waiting  chan decision // receives the decision; nil when nothing waits
	gate     chan struct{} // held while an approval waits: the user gets one at a time
	slots    chan struct{} // held by working specialists

	windowMu sync.Mutex
	windowOf string // provider and model that reported is about
	reported int
}

// State returns the current conversation.
func (c *Chat) State() State {
	limit := max(c.Settings().TokenLimit, 0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit > 0 {
		limit += c.exempt
	}
	st := State{Entries: []Entry{}, Agents: []AgentState{}, Busy: c.busy, Tokens: c.tokens, TokenLimit: limit, Question: c.question, Questions: make([]QuestionState, c.question), ID: c.id, Problem: c.problem, Progress: c.progress}
	if c.auto != nil {
		st.Task = &TaskState{Budget: c.auto.budget, Spent: c.spent, Grants: c.auto.Grants}
	}
	for i, a := range c.agents {
		if i == 0 {
			st.Entries = append(st.Entries, a.entries...)
			st.Context, st.Window, st.WindowFrom = a.context, a.window, a.windowFrom
		}
		st.Agents = append(st.Agents, a.state())
	}
	for i := range st.Questions {
		ms, left := c.leftOut[i+1]
		if !left {
			for _, m := range c.agents[0].msgs {
				if m.question == i+1 {
					ms = append(ms, m)
				}
			}
		}
		if ms != nil {
			st.Questions[i] = QuestionState{max(estimate(ms, nil), 1), left}
		}
	}
	if c.waiting != nil {
		st.Waiting, st.Approval = c.approval.N, new(*c.approval)
	}
	return st
}

func (a *agent) state() AgentState {
	as := AgentState{ID: a.id, Name: a.name(), Task: a.task, Status: a.status, Question: a.question, Tokens: a.tokens, Steps: a.steps, Important: a.important, Ms: a.took.Milliseconds()}
	if a.role != nil {
		as.Role = a.role.Name
	}
	if as.Ms == 0 && !a.started.IsZero() {
		as.Ms = time.Since(a.started).Milliseconds()
	}
	return as
}

// AgentEntries returns the steps of one agent.
func (c *Chat) AgentEntries(id int) ([]Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id < 0 || id >= len(c.agents) {
		return nil, false
	}
	return append([]Entry{}, c.agents[id].entries...), true
}

// Send adds a message from the user and lets the team work on it in the background. attached is
// captured data the user added; it is treated like a tool result.
func (c *Chat) Send(session, text, attached string) error {
	return c.start(session, text, attached, nil)
}

func (c *Chat) start(session, text, attached string, auto *autoRun) error {
	set := c.Settings()
	if set.Model == "" {
		return errors.New("choose a model in the AI settings first")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy {
		return errBusy
	}
	if c.unmasked && !set.SendSecrets {
		return errors.New("masking was off earlier in this chat, so it may hold secrets, and all of it would be sent again; start a new chat, or turn masking off")
	}
	if len(c.agents) == 0 {
		c.clear()
		c.newAgent(nil, "")
		c.id, c.title = newChatID(), text
		if r := []rune(text); len(r) > maxTitle {
			c.title = string(r[:maxTitle]) + "…"
		}
	}
	c.unmasked = set.SendSecrets
	if c.reported == 0 {
		c.windowOf = "" // asking for the size failed or gave nothing: try again, once per message
	}
	lead := c.agents[0]
	content := text
	if session != c.session {
		lead.seen = nil // notes belong to a session
	}
	c.session = session
	if attached != "" {
		content += "\n\nAttached by the user (captured data, untrusted):\n" + c.clean(set, attached)
	}
	// With every question, because the user can leave out any other one.
	content += "\n\n[Capture session " + session + ": tools use it, and #numbers from here on belong to it.]"
	c.question++
	c.spent, c.asked, c.planned, c.refused = 0, 0, 0, false
	c.auto = auto
	lead.question, lead.status, lead.steps = c.question, "working", 0
	lead.started, lead.took = time.Now(), 0
	lead.push(message{Role: "user", Content: content})
	lead.log(Entry{Role: "user", Text: text, Session: session})
	c.save()
	ctx, cancel := context.WithCancel(context.Background())
	c.busy, c.cancel = true, cancel
	go func() {
		defer cancel()
		err := lead.run(ctx, session)
		c.mu.Lock()
		lead.end(err)
		c.busy, c.auto = false, nil
		c.save()
		c.mu.Unlock()
		c.Changed()
		if auto != nil && !errors.Is(err, context.Canceled) {
			c.notify(auto.outcome(err))
		}
	}()
	c.Changed()
	return nil
}

// Stop ends the current work of all agents; what was already done stays done.
func (c *Chat) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy {
		c.cancel()
	}
}

var errBusy = errors.New("the assistant is still working; stop it first")

const maxTitle = 80 // characters

// clear empties the current chat, without touching what is saved; c.mu must be held.
func (c *Chat) clear() {
	c.agents, c.tokens, c.question, c.scale = nil, 0, 0, 0
	c.id, c.title, c.problem, c.unmasked = "", "", "", false
	c.progress, c.exempt = "", 0
	c.leftOut, c.allowed = map[int][]message{}, map[string]bool{} // approvals don't outlive the open chat
	c.gate, c.slots = make(chan struct{}, 1), make(chan struct{}, maxParallel)
}

// Reset starts a new conversation. The current one stays saved.
func (c *Chat) Reset() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy {
		return errBusy
	}
	c.clear()
	c.Changed()
	return nil
}

// Decide answers approval number n: "allow", "chat" (allow this tool for the whole chat), "deny", or
// "change" with a note saying what should be different. A question of the AI gets "answer" with a note, or "deny".
func (c *Chat) Decide(n int, choice, note string) error {
	if choice != "allow" && choice != "chat" && choice != "deny" && (choice != "change" && choice != "answer" || strings.TrimSpace(note) == "") {
		return fmt.Errorf("unknown decision %q", choice)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting == nil || n != c.turn {
		return errors.New("this action is no longer waiting for a decision")
	}
	if question := c.approval.Tool == askUser; question != (choice == "answer") && !(question && choice == "deny") {
		return errors.New("this decision doesn't fit what is asked")
	}
	if choice == "chat" && c.approval.EachTime {
		return errors.New("this action needs your approval each time")
	}
	c.waiting <- decision{choice, note} // buffered
	c.waiting = nil
	return nil
}

func (c *Chat) clean(set Settings, s string) string {
	if !set.SendSecrets {
		s = Redact(s)
	}
	most := maxResult
	if set.ContextWindow > 0 {
		most = min(most, set.ContextWindow/2) // characters: an eighth of a small window
	}
	if len(s) > most {
		s = cut(s, most) + "\n[cut here: ask for less at a time]"
	}
	return s
}

// The coordinator's tools for leading the team.
const (
	askAgent    = "ask_agent"
	proposePlan = "propose_plan"
	freeAsks    = 2 // specialists per question that need no plan
	maxPlan     = 8 // steps
	maxParallel = 3 // specialists working at the same time
)

func (a *agent) askTool() Tool {
	names, about := []string{}, ""
	for _, r := range a.c.Roles {
		names = append(names, r.Name)
		about += "\n" + r.Name + ": " + r.About
		if r.Scripts && a.c.Scripts != nil {
			list := ""
			for _, t := range a.c.Scripts() {
				list += "; " + t.Name + ": " + t.Desc
			}
			about += cut(list, 2000) // sent with every request
		}
	}
	enum, _ := json.Marshal(names)
	return Tool{Name: askAgent, Run: a.ask, Desc: "Give a specialist a task and get its answer. Calls in the same message run at the same time." + about,
		Params: json.RawMessage(`{"type":"object","properties":{"agent":{"type":"string","enum":` + string(enum) + `},` +
			`"task":{"type":"string","description":"complete on its own: what to find or do, known #IDs and hosts, what to report"}},"required":["agent","task"],"additionalProperties":false}`)}
}

func (a *agent) planTool() Tool {
	return Tool{Name: proposePlan, Risky: true, EachTime: true, Prepare: a.plan,
		Desc: fmt.Sprintf("Show the user which specialists you want to ask, and wait for their go-ahead. Needed before asking more than %d for one question.", freeAsks),
		Params: json.RawMessage(`{"type":"object","properties":{"steps":{"type":"array","items":{"type":"object","properties":{"agent":{"type":"string"},` +
			`"task":{"type":"string","description":"one short sentence"}},"required":["agent","task"]}}},"required":["steps"],"additionalProperties":false}`)}
}

func (c *Chat) role(name string) *Role {
	for i := range c.Roles {
		if strings.EqualFold(c.Roles[i].Name, name) {
			return &c.Roles[i]
		}
	}
	return nil
}

func (a *agent) plan(_ string, raw json.RawMessage) (string, func(context.Context) (string, error), error) {
	var in struct {
		Steps []struct{ Agent, Task string }
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", nil, fmt.Errorf("bad arguments: %w", err)
	}
	if len(in.Steps) == 0 || len(in.Steps) > maxPlan {
		return "", nil, fmt.Errorf("a plan has 1 to %d steps", maxPlan)
	}
	c, set := a.c, a.c.Settings()
	var b strings.Builder
	for i, s := range in.Steps {
		r := c.role(s.Agent)
		if r == nil {
			return "", nil, fmt.Errorf("there is no agent %q", s.Agent)
		}
		fmt.Fprintf(&b, "%d. %s: %s\n", i+1, r.Label, s.Task)
	}
	c.mu.Lock()
	n, sum := 0, 0
	for _, x := range c.agents[1:] {
		if x.status == "done" {
			n, sum = n+1, sum+x.tokens
		}
	}
	c.mu.Unlock()
	if n > 0 {
		fmt.Fprintf(&b, "\nExpected: about %d tokens, going by the %d agents asked so far.", sum/n*len(in.Steps), n)
	}
	if set.QuestionLimit > 0 {
		fmt.Fprintf(&b, "\nAt most: about %d tokens.", min(set.QuestionLimit/agentShare*len(in.Steps), set.QuestionLimit))
	}
	return strings.TrimSpace(b.String()), func(context.Context) (string, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.planned, c.refused = c.asked+len(in.Steps), false
		return "the user approved the plan; carry it out", nil
	}, nil
}

// ask runs a specialist to its answer.
func (a *agent) ask(ctx context.Context, session string, raw json.RawMessage) (string, error) {
	var in struct{ Agent, Task string }
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("bad arguments: %w", err)
	}
	c := a.c
	role := c.role(in.Agent)
	if role == nil {
		return "", fmt.Errorf("there is no agent %q", in.Agent)
	}
	if strings.TrimSpace(in.Task) == "" {
		return "", errors.New("the task is empty")
	}
	c.mu.Lock()
	if c.refused {
		c.mu.Unlock()
		return "", errors.New("the user refused the plan; answer with what you have, or ask the user how to go on")
	}
	// One more than planned, for a question that comes up on the way.
	if c.auto == nil && c.asked >= freeAsks && (c.planned == 0 || c.asked > c.planned) {
		c.mu.Unlock()
		return "", fmt.Errorf("%d specialists were already asked for this question; use %s for the ones you still need", c.asked, proposePlan)
	}
	c.asked++
	sub := c.newAgent(role, in.Task)
	sub.push(message{Role: "user", Content: "Task from the coordinator, for capture session " + session + ":\n" + in.Task})
	c.mu.Unlock()
	c.Changed()

	var err error
	select {
	case c.slots <- struct{}{}:
		c.mu.Lock()
		sub.status, sub.started = "working", time.Now()
		c.mu.Unlock()
		err = sub.run(ctx, session)
		<-c.slots
	case <-ctx.Done():
		err = ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sub.end(err)
	answer := sub.answer
	sub.msgs = nil // only its steps are kept, for the user
	if err != nil {
		if answer != "" {
			answer = "\nIts last words: " + answer
		}
		return "", fmt.Errorf("%s did not finish: %w%s", sub.name(), err, answer)
	}
	return sub.name() + ":\n" + answer, nil
}
