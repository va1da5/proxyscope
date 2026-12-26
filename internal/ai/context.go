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

// This file keeps each agent within its working budget, which is part of the model's context window. The model is told how much is
// used and removes what it no longer needs; near the limit the oldest results are dropped for it.

const (
	assumedWindow = 32_000 // tokens, when neither the user nor the provider gives the size
	minWindow     = 4_000  // the rules and tool definitions alone take about 2,500
	minBudget     = 8_000
	minQuestion   = 20_000 // a specialist gets a third, and needs over 4,000 for its first step
	remindAt      = 60     // percent of the budget in use when the model is asked to clean up
	shrinkAt      = 80     // percent at which results are dropped for it; the rest is for the answer
	shrinkTo      = 50     // percent after that, so it happens rarely: each time defeats the provider's prompt cache
	numberOver    = 400    // characters a result must have to be worth removing
)

const freeContext = "free_context"

func (a *agent) freeTool() Tool {
	return Tool{Name: freeContext, Run: a.free,
		Desc: "Remove data you no longer need from your context. The user still sees it, and you can fetch it again. Free several results at once.",
		Params: json.RawMessage(`{"type":"object","properties":{` +
			`"results":{"type":"array","items":{"type":"integer"},"description":"numbers of tool results to remove"},` +
			`"earlierTurns":{"type":"boolean","description":"also remove everything before the user's latest message, including notes you made there"},` +
			`"notes":{"type":"string","description":"what you still need from it: facts with #IDs and sessions, the user's wishes, open tasks; or why it is irrelevant"}},"required":["notes"],"additionalProperties":false}`)}
}

// window returns the size of the model's context and where the number is from: set, reported or assumed.
func (c *Chat) window(ctx context.Context, set Settings) (int, string) {
	if set.ContextWindow > 0 {
		return set.ContextWindow, "set"
	}
	c.windowMu.Lock() // agents work at the same time; one asks, the others wait for the answer
	defer c.windowMu.Unlock()
	if key := set.BaseURL + " " + set.Model; c.windowOf != key {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, sizes, _ := Models(ctx, set, c.audit) // many providers don't tell, or have no such list
		c.windowOf, c.reported = key, sizes[set.Model]
	}
	if c.reported > 0 {
		return c.reported, "reported"
	}
	return assumedWindow, "assumed"
}

// size estimates the tokens of a request, corrected by what the provider counted last time.
func (a *agent) size(tools []Tool) int {
	n := float64(estimate(a.msgs, tools))
	if a.c.scale > 0 {
		n *= a.c.scale
	}
	return int(n)
}

// learn compares the estimate with the provider's count. The bounds keep an odd count from doing harm.
func (c *Chat) learn(estimated, counted int) {
	if estimated > 0 && counted > 0 {
		c.scale = min(max(float64(counted)/float64(estimated), 0.5), 3)
	}
}

// number labels a tool result so that the model can name it.
func (a *agent) number(m message) message {
	if len(m.Content) > numberOver {
		a.results++
		m.result = a.results
		m.Content = fmt.Sprintf("[result %d, ~%d tokens]\n%s", m.result, len(m.Content)/4, m.Content)
	}
	return m
}

// usageLine tells the model how much room is left. It is added to the newest message only, so the
// history before it stays the same and the provider's prompt cache keeps working.
func usageLine(used, budget, left int) string {
	line := fmt.Sprintf("\n[context: ~%d of %d tokens used", used, budget)
	low := used*100 > budget*remindAt
	if left >= 0 {
		line += fmt.Sprintf("; %d tokens left in all, each request costs its whole context", left)
		low = low || left < 5*used
	}
	if low {
		line += "; running low, use " + freeContext + " if anything can go"
	}
	return line + "]"
}

// shrink drops the oldest tool results when the budget is nearly used, and says which. Results the
// model hasn't seen yet go only when the context would exceed most.
func (a *agent) shrink(tools []Tool, budget, most int) string {
	before := a.size(tools)
	if before*100 <= budget*shrinkAt {
		return ""
	}
	seen := len(a.msgs) - 1
	for seen > 0 && a.msgs[seen].Role != "assistant" {
		seen--
	}
	var dropped []int
	drop := func(end, target int) {
		for i := range a.msgs[:end] {
			if a.size(tools) <= target {
				return
			}
			if m := &a.msgs[i]; m.result > 0 {
				dropped = append(dropped, m.result)
				a.forget(m)
				m.Content = cut(m.Content, numberOver/2) + "\n[the rest was dropped because the context was nearly full; if you need it, call the tool again and ask for less at once]"
				m.result, m.dropped = 0, true
			}
		}
	}
	drop(seen, budget*shrinkTo/100)
	if a.size(tools) > most {
		drop(len(a.msgs), most*shrinkAt/100)
	}
	if dropped == nil {
		return ""
	}
	return fmt.Sprintf("The context was nearly full, so the oldest data was removed: %s, ~%d tokens", resultNames(dropped), before-a.size(tools))
}

func resultNames(ns []int) string {
	return "results " + strings.Trim(strings.Join(strings.Fields(fmt.Sprint(ns)), ", "), "[]")
}

// free is the free_context tool. The model's notes stay in the history as the arguments of this call.
func (a *agent) free(_ context.Context, session string, raw json.RawMessage) (string, error) {
	var in struct {
		Results      []int
		EarlierTurns bool
		Notes        string
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("bad arguments: %w", err)
	}
	if strings.TrimSpace(in.Notes) == "" {
		return "", errors.New("give notes: what you still need from the data, or why it is irrelevant")
	}
	text, err := a.evict(in.Results, in.EarlierTurns)
	if err != nil {
		return "", err
	}
	return text, a.audit(Record{Type: "context", Session: session, Text: "Removed by the AI: " + text + ". Its notes: " + in.Notes})
}

func (a *agent) evict(results []int, earlierTurns bool) (string, error) {
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	before := a.size(nil)
	var done []string
	var gone, have []int
	for i := range a.msgs {
		m := &a.msgs[i]
		if m.result == 0 {
			continue
		}
		if !slices.Contains(results, m.result) {
			have = append(have, m.result)
			continue
		}
		gone = append(gone, m.result)
		a.forget(m)
		m.Content = fmt.Sprintf("[result %d: removed by you, see your notes]", m.result)
		m.result, m.dropped = 0, true
	}
	if gone != nil {
		done = append(done, resultNames(gone))
	}
	if earlierTurns {
		last := slices.IndexFunc(a.msgs, func(m message) bool { return m.question == a.question && m.Role != "system" })
		if last > 1 { // 0 holds the rules
			done = append(done, fmt.Sprintf("%d messages before the latest question", last-1))
			a.msgs = slices.Delete(a.msgs, 1, last)
			a.seen = nil // the case notes may have been in there
		}
	}
	if done == nil {
		return "", fmt.Errorf("nothing to remove: give results or earlierTurns; numbered results in your context: %v", have)
	}
	text := fmt.Sprintf("removed %s, ~%d tokens", strings.Join(done, " and "), before-a.size(nil))
	missing := slices.DeleteFunc(slices.Clone(results), func(n int) bool { return slices.Contains(gone, n) })
	if len(missing) > 0 {
		text += fmt.Sprintf(" (%s not found)", resultNames(missing))
	}
	return text, nil
}
