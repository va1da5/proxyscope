package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// maxReply bounds what is read from the provider.
const maxReply = 16 << 20

// client talks to the provider directly: a proxy from the environment may be ProxyScope itself, which
// would record the API key.
var client = &http.Client{
	Timeout:       10 * time.Minute, // local models can be slow
	Transport:     &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// message is one entry of an OpenAI-style conversation.
type message struct {
	Role       string          `json:"role"`
	Content    string          `json:"content"`
	ToolCalls  []toolCall      `json:"tool_calls,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	raw        json.RawMessage // as the provider sent it, for the audit log
	result     int             // number the model knows this tool result by; 0 = not removable
	dropped    bool            // the result was removed
	logged     bool            // it is in the audit log
	question   int             // number of the user's message it belongs to
}

// toolCall keeps the provider's own JSON, which may carry fields that must be echoed back.
type toolCall struct {
	raw  json.RawMessage
	id   string
	name string
	args string
}

func (c *toolCall) UnmarshalJSON(b []byte) error {
	var v struct {
		ID       string `json:"id"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*c = toolCall{raw: bytes.Clone(b), id: v.ID, name: v.Function.Name, args: v.Function.Arguments}
	return nil
}

func (c toolCall) MarshalJSON() ([]byte, error) { return c.raw, nil }

// Usage counts tokens.
type Usage struct {
	Prompt     int `json:"prompt_tokens"`
	Completion int `json:"completion_tokens"`
}

// statusError is an error answer of the provider.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// temporary reports whether the same request may work later: the provider is busy or can't be reached.
func temporary(err error) bool {
	var s *statusError
	if errors.As(err, &s) {
		return s.code == http.StatusTooManyRequests || s.code == http.StatusRequestTimeout || s.code >= 500
	}
	var u *url.Error
	return errors.As(err, &u)
}

func call(ctx context.Context, set Settings, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(set.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if set.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+set.APIKey)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxReply))
	if err != nil { // the connection broke in the middle: temporary, like one that can't be made
		return &url.Error{Op: "Read", URL: req.URL.Redacted(), Err: err}
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		msg := strings.TrimSpace(string(b))
		if json.Unmarshal(b, &e) == nil && e.Error.Message != "" {
			msg = e.Error.Message
		}
		return &statusError{res.StatusCode, fmt.Sprintf("the AI provider answered %s: %s", res.Status, cut(msg, 500))}
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("the AI provider's answer is not the expected JSON (is the base URL right?): %w", err)
	}
	return nil
}

// Models lists the model names the provider offers and, where it tells, their context windows.
func Models(ctx context.Context, set Settings, audit func(Record) error) ([]string, map[string]int, error) {
	var out struct {
		Data []struct {
			ID string `json:"id"`
			// Not part of OpenAI's API; the name differs by provider.
			ContextLength    int `json:"context_length"`
			ContextWindow    int `json:"context_window"`
			MaxContextLength int `json:"max_context_length"`
			MaxModelLen      int `json:"max_model_len"`
		} `json:"data"`
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	err := call(ctx, set, "GET", "/models", nil, &out)
	rec := Record{Type: "request", URL: strings.TrimRight(set.BaseURL, "/") + "/models", Status: "ok", Text: fmt.Sprintf("listed %d models", len(out.Data))}
	if err != nil {
		rec.Status, rec.Text = "failed", err.Error()
	}
	if err := errors.Join(err, audit(rec)); err != nil {
		return nil, nil, err
	}
	names, windows := make([]string, 0, len(out.Data)), map[string]int{}
	for _, m := range out.Data {
		names = append(names, m.ID)
		windows[m.ID] = max(m.ContextLength, m.ContextWindow, m.MaxContextLength, m.MaxModelLen)
	}
	sort.Strings(names)
	return names, windows, nil
}

// complete asks for the next assistant message; a final one must not call tools.
// shortcut: waits for the whole message, stream it if waiting for long answers annoys users.
func complete(ctx context.Context, set Settings, msgs []message, tools []Tool, final bool) (message, Usage, error) {
	type function struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	}
	type toolDef struct {
		Type     string   `json:"type"`
		Function function `json:"function"`
	}
	req := struct {
		Model    string    `json:"model"`
		Messages []message `json:"messages"`
		Tools    []toolDef `json:"tools,omitempty"`
		// The tools stay in the request, because some providers reject a history with calls to unknown ones.
		ToolChoice string `json:"tool_choice,omitempty"`
	}{Model: set.Model, Messages: msgs}
	if final && len(tools) > 0 {
		req.ToolChoice = "none"
	}
	for _, t := range tools {
		req.Tools = append(req.Tools, toolDef{"function", function{t.Name, t.Desc, t.Params}})
	}
	var out struct {
		Choices []struct {
			Message json.RawMessage `json:"message"`
		} `json:"choices"`
		Usage Usage `json:"usage"`
		// Some providers answer 200 before they know that it fails.
		Error struct {
			Code    any    `json:"code"` // a number or a word
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := call(ctx, set, "POST", "/chat/completions", req, &out); err != nil {
		return message{}, Usage{}, err
	}
	if len(out.Choices) == 0 && out.Error.Message != "" {
		code, _ := out.Error.Code.(float64)
		return message{}, out.Usage, &statusError{int(code), "the AI provider answered: " + cut(out.Error.Message, 500)}
	}
	if len(out.Choices) == 0 {
		return message{}, out.Usage, errors.New("the AI provider returned no answer")
	}
	m := message{raw: out.Choices[0].Message}
	if err := json.Unmarshal(m.raw, &m); err != nil {
		return message{}, out.Usage, fmt.Errorf("the AI provider's message is not the expected JSON: %w", err)
	}
	m.Role = "assistant"
	if out.Usage == (Usage{}) { // some local servers don't count
		out.Usage = Usage{estimate(msgs, tools), len(m.Content) / 4}
	}
	return m, out.Usage, nil
}

// estimate guesses the prompt size: about four characters per token.
func estimate(msgs []message, tools []Tool) int {
	n := 0
	for _, m := range msgs {
		n += len(m.Content) + 16
		for _, c := range m.ToolCalls {
			n += len(c.raw)
		}
	}
	for _, t := range tools {
		n += len(t.Name) + len(t.Desc) + len(t.Params) + 40
	}
	return n / 4
}

// cut shortens s to about n bytes, keeping it valid UTF-8.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
