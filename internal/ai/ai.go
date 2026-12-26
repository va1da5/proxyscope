// Package ai lets the user talk to a language model that can use ProxyScope through tools. It works
// with any provider that offers the OpenAI chat completions API, local ones included.
package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"unicode/utf8"
)

const (
	defaultBaseURL    = "https://api.openai.com/v1"
	defaultTokenLimit = 200_000
	defaultQuestion   = 150_000 // tokens the whole team may use for one question
	defaultBudget     = 16_000  // tokens an agent works with, however large the model's window is
	maxSteps          = 40      // provider requests of the coordinator per question
	maxAgentSteps     = 15      // provider requests of a specialist per task
	maxResult         = 12_000  // characters of a tool result sent to the model
	maxInstructions   = 20_000  // characters; they are sent with every request
)

// Settings connect ProxyScope to a provider and limit what the model may do.
type Settings struct {
	BaseURL string `json:"baseUrl"`
	APIKey  string `json:"apiKey,omitempty"`
	Model   string `json:"model"`
	// Tools overrides which tools are on; by default those that aren't risky.
	Tools map[string]bool `json:"tools,omitempty"`
	// SendSecrets turns off the masking of credentials in captured data.
	SendSecrets bool `json:"sendSecrets,omitempty"`
	// TokenLimit ends a chat that used this many tokens; 0 means the default, negative no limit.
	TokenLimit int `json:"tokenLimit,omitempty"`
	// ContextWindow is how many tokens the model can take at once; 0 = ask the provider.
	ContextWindow int `json:"contextWindow,omitempty"`
	// ContextBudget is how much of the window an agent uses; everything in it is paid for with each request.
	ContextBudget int `json:"contextBudget,omitempty"`
	// QuestionLimit is how many tokens all agents may use for one question; negative = no limit.
	QuestionLimit int `json:"questionLimit,omitempty"`
	// Instructions say what the assistant is for. They are added to Rules, never replace them.
	Instructions string `json:"instructions,omitempty"`
}

// ParseSettings reads stored settings; nil means defaults.
func ParseSettings(raw json.RawMessage) (Settings, error) {
	var s Settings
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			return s, err
		}
	}
	if s.BaseURL == "" {
		s.BaseURL = defaultBaseURL
	}
	if s.TokenLimit == 0 {
		s.TokenLimit = defaultTokenLimit
	}
	if s.ContextBudget == 0 {
		s.ContextBudget = defaultBudget
	}
	if s.QuestionLimit == 0 {
		s.QuestionLimit = defaultQuestion
	}
	return s, nil
}

// Validate checks settings from the user.
func (s Settings) Validate() error {
	u, err := url.Parse(s.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.User != nil {
		return errors.New("the base URL must look like https://api.openai.com/v1")
	}
	if utf8.RuneCountInString(s.Instructions) > maxInstructions {
		return fmt.Errorf("the instructions are longer than %d characters", maxInstructions)
	}
	if s.ContextWindow < 0 || s.ContextWindow > 0 && s.ContextWindow < minWindow {
		return fmt.Errorf("the context window must be at least %d tokens", minWindow)
	}
	if s.ContextBudget != 0 && s.ContextBudget < minBudget {
		return fmt.Errorf("the working budget must be at least %d tokens", minBudget)
	}
	if s.QuestionLimit > 0 && s.QuestionLimit < minQuestion {
		return fmt.Errorf("the token limit per question must be at least %d, or agents have no room to look anything up", minQuestion)
	}
	return nil
}

// Enabled reports whether the model may use t.
func (s Settings) Enabled(t Tool) bool {
	if on, ok := s.Tools[t.Name]; ok {
		return on
	}
	return !t.Risky || t.On
}

// Tool is something the model can do. Risky tools send traffic, change settings or destroy data: they
// are off by default and every use needs the user's approval.
type Tool struct {
	Name  string `json:"name"`
	Label string `json:"label"` // for the user
	Risk  string `json:"risk,omitempty"`
	Risky bool   `json:"risky"`
	// EachTime tools can't be allowed for the whole chat.
	EachTime bool `json:"eachTime,omitempty"`
	// Ask, if set, says whether this call needs approval even if the tool is allowed for the whole chat.
	Ask    func(session string, args json.RawMessage) bool `json:"-"`
	Desc   string                                          `json:"-"` // for the model; every word costs tokens
	Params json.RawMessage                                 `json:"-"`
	// Run performs the call on the session the user is looking at and returns text for the model.
	Run func(ctx context.Context, session string, args json.RawMessage) (string, error) `json:"-"`
	// Preview, for risky tools, says what will really happen when the arguments alone don't show it.
	Preview func(session string, args json.RawMessage) string `json:"-"`
	// CoveredBy names a tool whose approval, for a task or the chat, holds for this one too.
	CoveredBy string `json:"-"`
	// On tools are on by default although they are risky, because the user turns them on elsewhere.
	On bool `json:"-"`
	// Prepare replaces Preview and Run where what was approved must be exactly what runs.
	Prepare func(session string, args json.RawMessage) (text string, run func(context.Context) (string, error), err error) `json:"-"`
}

// Role is a specialist the coordinator can ask. Its Tools are the only ones it gets.
type Role struct {
	Name  string   `json:"name"`
	Label string   `json:"label"`
	About string   `json:"about"` // tells the coordinator when to ask
	Tools []string `json:"tools"`
	// Scripts gives it the user's scripts that are offered as tools.
	Scripts bool `json:"-"`
}
