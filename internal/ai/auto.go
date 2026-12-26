package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// This file lets the team carry out a task on its own. The coordinator works in a loop until it calls
// finish_task: it takes a step, checks the result, records the progress and goes on. Its context stays
// small, because old steps are removed and only the record of the progress stays.

const autoRules = `- The user gave you a task to carry out on your own and may be away. Work in a loop: choose the next step, have a specialist do it, check the result against the task, record it with save_progress, go on. Do not stop to report; the task runs until you call finish_task.
- Start by recording a plan with a way to tell that each part is done. Old steps disappear from your context, but your record stays, so keep in it what is done, what you learned, #IDs and names of scripts, and what comes next.
- When something fails twice, try another way instead of repeating it.
- Use ask_user only when the user alone can decide or knows: an unclear goal, a missing login, a risk they did not mention. Ask one precise question. Work waits until they answer.
- Stay within the task. Tools the user did not allow in advance wait for them; prefer ways that don't need those.
- Call finish_task only after checking the result. Say honestly what was not done or not checked.`

const (
	askUser      = "ask_user"
	saveProgress = "save_progress"
	finishTask   = "finish_task"
	extendTask   = "extend_task" // asks for more tokens; not a tool

	minTask     = 20_000 // tokens; less doesn't even get to the second step
	maxIdle     = 3      // answers in a row that neither do anything nor finish the task
	maxProgress = 6_000  // characters; they are sent with every request
	maxOptions  = 6
)

// Waits before trying again when the provider is busy or can't be reached.
var retryAfter = []time.Duration{5 * time.Second, 20 * time.Second, time.Minute, 3 * time.Minute}

// Task is what the user decides about work the team does by itself.
type Task struct {
	Budget int      `json:"budget"` // tokens; when they are used up, the user is asked for more
	Grants []string `json:"grants"` // risky tools that run without asking
}

// TaskState is a running task as shown in the UI.
type TaskState struct {
	Budget int      `json:"budget"` // with what the user added
	Spent  int      `json:"spent"`
	Grants []string `json:"grants"`
}

// autoRun is a task at work. granted doesn't change; the rest is guarded by the chat's mutex.
type autoRun struct {
	Task
	budget   int
	granted  map[string]bool
	idle     int
	reminded bool   // about important notes
	complete bool   // as the AI says
	summary  string // set when the task is finished
}

// Work is like Send, but the team goes on by itself until the task is done.
func (c *Chat) Work(session, text, attached string, t Task) error {
	if t.Budget < minTask {
		return fmt.Errorf("a task needs a budget of at least %d tokens", minTask)
	}
	run := &autoRun{Task: t, budget: t.Budget, granted: map[string]bool{}}
	set, tools := c.Settings(), slices.Clone(c.Tools)
	if c.Scripts != nil {
		tools = append(tools, c.Scripts()...)
	}
	for _, name := range t.Grants {
		if !slices.ContainsFunc(tools, func(x Tool) bool { return x.Name == name && x.Risky && set.Enabled(x) }) {
			return fmt.Errorf("%q is not a risky action that is turned on in the AI settings", name)
		}
		run.granted[name] = true
	}
	grants := "nothing"
	if len(t.Grants) > 0 {
		grants = strings.Join(t.Grants, ", ")
	}
	if err := c.start(session, text, attached, run); err != nil {
		return err
	}
	if err := c.audit(Record{Type: "decision", Session: session, Status: "task started", Text: fmt.Sprintf("Budget: %d tokens. Allowed without asking: %s", t.Budget, grants)}); err != nil {
		c.Stop()
		return err
	}
	return nil
}

func (c *Chat) notify(title, text string) {
	if c.Notify != nil {
		c.Notify(title, text)
	}
}

func (t *autoRun) outcome(err error) (title, text string) {
	switch {
	case err != nil:
		return "ProxyScope: the AI task failed", cut(err.Error(), 200)
	case t.complete:
		return "ProxyScope: the AI task is finished", cut(t.summary, 200)
	}
	return "ProxyScope: the AI task ended unfinished", cut(t.summary, 200)
}

func (a *agent) autoTools() []Tool {
	return []Tool{
		{Name: askUser, Run: a.askUser, Desc: "Ask the user something and wait for the answer.",
			Params: json.RawMessage(`{"type":"object","properties":{"question":{"type":"string","description":"complete on its own, with what you found and what depends on the answer"},` +
				`"options":{"type":"array","items":{"type":"string"},"description":"answers to choose from, if there are obvious ones; the user can always write another"}},"required":["question"],"additionalProperties":false}`)},
		{Name: saveProgress, Run: a.saveProgress, Desc: "Replace your record of the task. You always see it, even when older steps are gone.",
			Params: json.RawMessage(`{"type":"object","properties":{"record":{"type":"string","description":"everything you need to go on: plan, done, learned, next"}},"required":["record"],"additionalProperties":false}`)},
		{Name: finishTask, Run: a.finish, Desc: "End the task and report to the user.",
			Params: json.RawMessage(`{"type":"object","properties":{"complete":{"type":"boolean","description":"true only if all of it is done and checked"},` +
				`"summary":{"type":"string","description":"the result with #IDs, what was changed or created, and what is not done or not checked"}},"required":["complete","summary"],"additionalProperties":false}`)},
	}
}

func (a *agent) askUser(ctx context.Context, _ string, raw json.RawMessage) (string, error) {
	var in struct {
		Question string
		Options  []string
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("bad arguments: %w", err)
	}
	if strings.TrimSpace(in.Question) == "" {
		return "", errors.New("the question is empty")
	}
	c := a.c
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	c.mu.Lock()
	at := len(a.entries) - 1 // calls of ask_user run one after the other
	for a.entries[at].Tool != askUser {
		at--
	}
	c.mu.Unlock()
	d, ok := a.await(ctx, at, Approval{Tool: askUser, Text: in.Question, EachTime: true, Options: in.Options[:min(len(in.Options), maxOptions)]})
	if !ok {
		return "", ctx.Err()
	}
	if d.choice == "deny" {
		return "The user doesn't want to answer. Go on as you think best within the task, choosing the careful way, or finish.", nil
	}
	return "The user answered: " + d.note, nil
}

func (a *agent) saveProgress(_ context.Context, _ string, raw json.RawMessage) (string, error) {
	var in struct{ Record string }
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("bad arguments: %w", err)
	}
	if strings.TrimSpace(in.Record) == "" || len(in.Record) > maxProgress {
		return "", fmt.Errorf("the record must have 1 to %d characters", maxProgress)
	}
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	a.c.progress = in.Record
	return "", nil
}

func (a *agent) finish(_ context.Context, session string, raw json.RawMessage) (string, error) {
	var in struct {
		Complete bool
		Summary  string
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("bad arguments: %w", err)
	}
	if strings.TrimSpace(in.Summary) == "" {
		return "", errors.New("the summary is empty")
	}
	open := a.ignored(session)
	c := a.c
	set := c.Settings()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(open) > 0 && !c.auto.reminded {
		c.auto.reminded = true
		text := "not finished yet, because these important notes are still open. Have them followed up, or say in the summary why that isn't needed, naming each as \"note 5\":"
		for _, n := range open {
			text += "\n" + c.clean(set, noteLine(n))
		}
		return "", errors.New(text)
	}
	for _, n := range open {
		a.log(Entry{Role: "context", Text: "⚠ Important, and not followed up: " + noteLine(n), Session: session})
	}
	c.auto.complete, c.auto.summary = in.Complete, in.Summary
	return "the user gets your report", nil
}

// goOn decides what happens when the coordinator answered without doing anything. final: because its
// budget is used up.
func (a *agent) goOn(ctx context.Context, final bool) (bool, error) {
	c := a.c
	t := c.auto
	if !final {
		c.mu.Lock()
		defer c.mu.Unlock()
		if t.idle++; t.idle >= maxIdle {
			t.summary = a.answer
			a.log(Entry{Role: "context", Text: "The AI stopped working without saying that the task is finished."})
			return false, nil
		}
		a.push(message{Role: "user", Content: "[Automatic reminder, not from the user] The task goes on until you call " + finishTask + ". Take the next step, call " + askUser + " if only the user can decide, or finish."})
		return true, nil
	}
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	c.mu.Lock()
	at := len(a.entries)
	a.log(Entry{Role: "context"})
	text := fmt.Sprintf("The task used %d tokens of its budget of %d. Go on with %d more?", c.spent, t.budget, t.Budget)
	c.save()
	c.mu.Unlock()
	d, ok := a.await(ctx, at, Approval{Tool: extendTask, Text: text, EachTime: true})
	if !ok {
		return false, ctx.Err()
	}
	status := "denied"
	c.mu.Lock()
	if d.choice == "allow" {
		status = "approved"
		t.budget = max(c.spent, t.budget) + t.Budget
		a.entries[at].Text = fmt.Sprintf("You gave the task %d more tokens.", t.Budget)
		a.push(message{Role: "user", Content: "[The user gave you more tokens. Go on with the task.]"})
	} else {
		t.summary = a.answer
		a.entries[at].Text = "The task ended, because its token budget is used up."
	}
	a.entries[at].Status = "done"
	c.mu.Unlock()
	return d.choice == "allow", a.audit(Record{Type: "decision", Status: status, Text: text})
}

// request asks the provider. During a task it tries again when that may help, since nobody is there to do it.
func (a *agent) request(ctx context.Context, session string, set Settings, msgs []message, tools []Tool, final bool) (m message, u Usage, err, auditErr error) {
	c := a.c
	for try := 0; ; try++ {
		start := time.Now()
		m, u, err = complete(ctx, set, msgs, tools, final)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		auditErr = a.recordReply(session, set, msgs, tools, m, u, time.Since(start), err)
		if auditErr != nil || c.auto == nil || ctx.Err() != nil || try >= len(retryAfter) || !temporary(err) {
			return m, u, err, auditErr
		}
		c.mu.Lock()
		a.log(Entry{Role: "context", Text: fmt.Sprintf("%v. Trying again in %s.", err, retryAfter[try])})
		c.mu.Unlock()
		c.Changed()
		select {
		case <-time.After(retryAfter[try]):
		case <-ctx.Done():
		}
	}
}

// compact removes the oldest steps when the context is nearly full although old results are gone: first
// earlier questions, then steps of this task. The task itself and the newest step stay. c.mu must be held.
func (a *agent) compact(tools []Tool, budget int) bool {
	if a.size(tools)*100 <= budget*shrinkAt {
		return false
	}
	task := slices.IndexFunc(a.msgs, func(m message) bool { return m.question == a.question && m.Role == "user" })
	removed := false
	for a.size(tools)*100 > budget*shrinkTo {
		from := 1 // 0 holds the rules
		if from == task {
			from++
		}
		// A step is a message with the results of its calls; one without the other would be rejected.
		to := from + 1
		for to < len(a.msgs) && a.msgs[to].Role == "tool" {
			to++
		}
		if to >= len(a.msgs) {
			break
		}
		for i := range a.msgs[from:to] {
			a.forget(&a.msgs[from+i])
		}
		a.msgs = slices.Delete(a.msgs, from, to)
		if from < task {
			task -= to - from
		}
		removed = true
	}
	return removed
}
