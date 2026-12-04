// Package intercept holds live requests and responses for manual review and
// editing before they continue.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Settings control what is intercepted. Enabled is never persisted: the
// proxy always starts with interception off.
type Settings struct {
	Enabled            bool     `json:"enabled"`
	InterceptResponses bool     `json:"interceptResponses"`
	URLMatch           string   `json:"urlMatch"` // substring, or /regex/flags
	Methods            []string `json:"methods"`  // empty = all
	SkipStatic         bool     `json:"skipStatic"`
	TimeoutSec         int      `json:"timeoutSec"` // 0 = never
}

// DefaultSettings are used when nothing is persisted.
var DefaultSettings = Settings{SkipStatic: true, TimeoutSec: 300}

// Phase is what is being held.
type Phase string

const (
	PhaseRequest  Phase = "request"
	PhaseResponse Phase = "response"
)

// Message is an editable HTTP message: Head is the request/status line plus
// headers ("\n"-separated); the body is text when valid UTF-8, otherwise
// base64 and not editable.
type Message struct {
	Head       string `json:"head"`
	Body       string `json:"body,omitempty"`
	BodyBase64 string `json:"bodyBase64,omitempty"`
	Binary     bool   `json:"binary"`
	// DecodedFrom names the Content-Encoding removed so the body is editable.
	DecodedFrom string `json:"decodedFrom,omitempty"`
}

// Item is one held request or response.
type Item struct {
	ID         uint64   `json:"id"`
	ExchangeID uint64   `json:"exchangeId"`
	Phase      Phase    `json:"phase"`
	Method     string   `json:"method"`
	URL        string   `json:"url"`
	Status     int      `json:"status,omitempty"`
	CreatedAt  int64    `json:"createdAt"`
	Deadline   int64    `json:"deadline"` // unix ms; 0 = no timeout
	Message    *Message `json:"message,omitempty"`

	ctl *itemCtl
}

// itemCtl delivers exactly one decision to a held item.
type itemCtl struct {
	decide chan Decision
	once   sync.Once
}

func (c *itemCtl) resolve(d Decision) bool {
	sent := false
	c.once.Do(func() {
		c.decide <- d
		sent = true
	})
	return sent
}

// Decision is the user's verdict on a held item.
type Decision struct {
	Action string `json:"action"` // "forward" or "drop"
	// Edited message (forward). An unchanged message is passed on as-is.
	Head     string `json:"head"`
	Body     string `json:"body"`
	KeepBody bool   `json:"keepBody"` // keep the original (binary) body
	// InterceptResponse holds this request's response too (request phase).
	InterceptResponse bool `json:"interceptResponse"`
	// Response is sent to the client when dropping (head + body).
	Response *Message `json:"response,omitempty"`
	// Reason is set for automatic decisions: timeout, disabled, client-gone, bulk.
	Reason string `json:"-"`
}

// Edited reports whether d changes the original message.
func (d Decision) Edited(orig *Message) bool {
	if orig == nil {
		return false
	}
	if normalizeHead(d.Head) != normalizeHead(orig.Head) {
		return true
	}
	return !d.KeepBody && !orig.Binary && d.Body != orig.Body
}

func normalizeHead(h string) string {
	h = strings.ReplaceAll(h, "\r\n", "\n")
	return strings.TrimRight(h, "\n ")
}

// DefaultDropResponse is used when dropping without a custom response.
var DefaultDropResponse = Message{
	Head: "HTTP/1.1 403 Forbidden\nContent-Type: text/plain; charset=utf-8",
	Body: "Dropped by ProxyScope interception.\n",
}

// Manager holds intercepted items.
type Manager struct {
	path     string
	onChange func()

	mu       sync.Mutex
	settings Settings
	re       *regexp.Regexp
	items    map[uint64]*Item
	seq      uint64
}

// New loads persisted filters from path (may be empty for no persistence).
func New(path string) (*Manager, error) {
	m := &Manager{path: path, items: map[uint64]*Item{}}
	m.apply(DefaultSettings) // normalizes (e.g. Methods is never nil, so JSON has [] not null)
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			var s Settings
			if err := json.Unmarshal(b, &s); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			s.Enabled = false
			if _, err := m.apply(s); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return m, nil
}

// OnChange registers a callback for queue/settings changes.
func (m *Manager) OnChange(fn func()) { m.onChange = fn }

func (m *Manager) changed() {
	if m.onChange != nil {
		m.onChange()
	}
}

// compileMatch parses "/regex/flags" or returns nil for a substring match.
func compileMatch(s string) (*regexp.Regexp, error) {
	if len(s) >= 2 && strings.HasPrefix(s, "/") {
		if i := strings.LastIndex(s, "/"); i > 0 {
			pat, flags := s[1:i], s[i+1:]
			if strings.Trim(flags, "ims") != "" {
				return nil, fmt.Errorf("unsupported regex flags %q (use i, m, s)", flags)
			}
			if flags != "" {
				pat = "(?" + flags + ")" + pat
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, fmt.Errorf("invalid URL regex: %w", err)
			}
			return re, nil
		}
	}
	return nil, nil
}

// apply validates and installs settings (caller holds mu or is in New).
func (m *Manager) apply(s Settings) (Settings, error) {
	re, err := compileMatch(strings.TrimSpace(s.URLMatch))
	if err != nil {
		return s, err
	}
	if s.TimeoutSec < 0 || s.TimeoutSec > 24*3600 {
		return s, errors.New("timeout must be between 0 (never) and 86400 seconds")
	}
	methods := []string{}
	for _, mt := range s.Methods {
		if mt = strings.ToUpper(strings.TrimSpace(mt)); mt != "" {
			methods = append(methods, mt)
		}
	}
	s.Methods = methods
	s.URLMatch = strings.TrimSpace(s.URLMatch)
	m.settings, m.re = s, re
	return s, nil
}

// Settings returns the current settings.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings
}

// SetSettings validates, applies and persists (except Enabled) new settings.
// Disabling interception forwards everything that is held.
func (m *Manager) SetSettings(s Settings) (Settings, error) {
	m.mu.Lock()
	n, err := m.apply(s)
	m.mu.Unlock()
	if err != nil {
		return n, err
	}
	if m.path != "" {
		p := n
		p.Enabled = false
		if b, err := json.MarshalIndent(p, "", "  "); err == nil {
			_ = os.MkdirAll(filepath.Dir(m.path), 0o700)
			_ = os.WriteFile(m.path, append(b, '\n'), 0o600)
		}
	}
	if !n.Enabled {
		m.ReleaseAll(Decision{Action: "forward", Reason: "disabled"})
	}
	m.changed()
	return n, nil
}

var staticExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".avif": true, ".svg": true, ".ico": true, ".bmp": true,
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".ogg": true, ".wav": true,
}

// IsStatic reports whether a request looks like a static asset.
func IsStatic(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "image", "font", "style", "script", "video", "audio", "track", "manifest":
		return true
	}
	return staticExt[strings.ToLower(path.Ext(r.URL.Path))]
}

// Matches reports whether a request should be held (scope is checked by
// the caller).
func (m *Manager) Matches(r *http.Request, fullURL string) bool {
	m.mu.Lock()
	s, re := m.settings, m.re
	m.mu.Unlock()
	if !s.Enabled {
		return false
	}
	if len(s.Methods) > 0 {
		ok := false
		for _, mt := range s.Methods {
			if mt == r.Method {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if s.SkipStatic && IsStatic(r) {
		return false
	}
	if s.URLMatch != "" {
		if re != nil {
			return re.MatchString(fullURL)
		}
		return strings.Contains(strings.ToLower(fullURL), strings.ToLower(s.URLMatch))
	}
	return true
}

// InterceptResponses reports whether responses of intercepted requests are
// held by default.
func (m *Manager) InterceptResponses() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings.Enabled && m.settings.InterceptResponses
}

// Hold queues an item and blocks until it is decided, times out, the client
// goes away, or interception is disabled. Automatic outcomes forward the
// item unchanged.
func (m *Manager) Hold(ctx context.Context, it *Item) Decision {
	it.ctl = &itemCtl{decide: make(chan Decision, 1)}
	m.mu.Lock()
	m.seq++
	it.ID = m.seq
	it.CreatedAt = time.Now().UnixMilli()
	timeout := time.Duration(m.settings.TimeoutSec) * time.Second
	if timeout > 0 {
		it.Deadline = time.Now().Add(timeout).UnixMilli()
	}
	m.items[it.ID] = it
	m.mu.Unlock()
	m.changed()

	var timer <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		timer = t.C
	}
	var d Decision
	select {
	case d = <-it.ctl.decide:
	case <-timer:
		d = Decision{Action: "forward", Reason: "timeout"}
	case <-ctx.Done():
		d = Decision{Action: "forward", Reason: "client-gone"}
	}
	m.mu.Lock()
	delete(m.items, it.ID)
	m.mu.Unlock()
	m.changed()
	return d
}

// ErrNotFound is returned for items that are no longer held.
var ErrNotFound = errors.New("item is no longer held (it may have been forwarded automatically)")

// Decide resolves a held item.
func (m *Manager) Decide(id uint64, d Decision) error {
	m.mu.Lock()
	it, ok := m.items[id]
	m.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	if !it.ctl.resolve(d) {
		return ErrNotFound
	}
	return nil
}

// ReleaseAll resolves every held item with d. It returns how many were released.
func (m *Manager) ReleaseAll(d Decision) int {
	m.mu.Lock()
	items := make([]*Item, 0, len(m.items))
	for _, it := range m.items {
		items = append(items, it)
	}
	m.mu.Unlock()
	for _, it := range items {
		it.ctl.resolve(d)
	}
	return len(items)
}

// List returns held items (without message bodies), oldest first.
func (m *Manager) List() []Item {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Item, 0, len(m.items))
	for _, it := range m.items {
		out = append(out, Item{ID: it.ID, ExchangeID: it.ExchangeID, Phase: it.Phase, Method: it.Method, URL: it.URL,
			Status: it.Status, CreatedAt: it.CreatedAt, Deadline: it.Deadline})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns one held item including its message.
func (m *Manager) Get(id uint64) (Item, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[id]
	if !ok {
		return Item{}, false
	}
	return Item{ID: it.ID, ExchangeID: it.ExchangeID, Phase: it.Phase, Method: it.Method, URL: it.URL,
		Status: it.Status, CreatedAt: it.CreatedAt, Deadline: it.Deadline, Message: it.Message}, true
}

// ---- head parsing ----

// ParsedHead is a parsed request or response head.
type ParsedHead struct {
	// Request line parts (request phase).
	Method string
	Target string
	// Status line parts (response phase).
	Status     int
	StatusText string
	Header     http.Header
	Host       string // request Host header (removed from Header)
	Order      [][2]string
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", c) {
			return false
		}
	}
	return true
}

func parseHeaders(lines []string) (http.Header, [][2]string, error) {
	h := http.Header{}
	var order [][2]string
	for i, l := range lines {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || !isToken(name) {
			return nil, nil, fmt.Errorf("line %d: invalid header %q (expected \"Name: value\")", i+2, l)
		}
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, "\r\n") {
			return nil, nil, fmt.Errorf("line %d: header value contains a line break", i+2)
		}
		h.Add(name, value)
		order = append(order, [2]string{name, value})
	}
	return h, order, nil
}

// ParseRequestHead parses "METHOD target HTTP/x.y" plus headers.
func ParseRequestHead(head string) (*ParsedHead, error) {
	lines := strings.Split(strings.ReplaceAll(normalizeHead(head), "\r\n", "\n"), "\n")
	parts := strings.Fields(lines[0])
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("line 1: expected \"METHOD target HTTP/1.1\", got %q", lines[0])
	}
	if !isToken(parts[0]) {
		return nil, fmt.Errorf("line 1: invalid method %q", parts[0])
	}
	if !strings.HasPrefix(parts[1], "/") && !strings.HasPrefix(parts[1], "http://") && !strings.HasPrefix(parts[1], "https://") {
		return nil, fmt.Errorf("line 1: target must be a path (/…) or an absolute http(s) URL, got %q", parts[1])
	}
	h, order, err := parseHeaders(lines[1:])
	if err != nil {
		return nil, err
	}
	p := &ParsedHead{Method: parts[0], Target: parts[1], Header: h, Order: order}
	if host := h.Get("Host"); host != "" {
		p.Host = host
		h.Del("Host")
	}
	return p, nil
}

// ParseResponseHead parses "HTTP/x.y code reason" plus headers.
func ParseResponseHead(head string) (*ParsedHead, error) {
	lines := strings.Split(strings.ReplaceAll(normalizeHead(head), "\r\n", "\n"), "\n")
	proto, rest, _ := strings.Cut(strings.TrimSpace(lines[0]), " ")
	if !strings.HasPrefix(proto, "HTTP/") {
		return nil, fmt.Errorf("line 1: expected \"HTTP/1.1 200 OK\", got %q", lines[0])
	}
	codeStr, reason, _ := strings.Cut(strings.TrimSpace(rest), " ")
	code, err := strconv.Atoi(codeStr)
	if err != nil || code < 100 || code > 999 {
		return nil, fmt.Errorf("line 1: invalid status code %q", codeStr)
	}
	h, order, err := parseHeaders(lines[1:])
	if err != nil {
		return nil, err
	}
	return &ParsedHead{Status: code, StatusText: strings.TrimSpace(reason), Header: h, Order: order}, nil
}

// Validate checks a decision's heads for the given phase.
func Validate(phase Phase, d Decision) error {
	switch d.Action {
	case "forward":
		if strings.TrimSpace(d.Head) == "" {
			return nil // forward unchanged
		}
		var err error
		if phase == PhaseRequest {
			_, err = ParseRequestHead(d.Head)
		} else {
			_, err = ParseResponseHead(d.Head)
		}
		return err
	case "drop":
		if d.Response != nil && strings.TrimSpace(d.Response.Head) != "" {
			_, err := ParseResponseHead(d.Response.Head)
			if err != nil {
				return fmt.Errorf("drop response: %w", err)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown action %q (use forward or drop)", d.Action)
}
