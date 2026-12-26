// Package rules holds runtime capture rules (currently: MIME types to ignore).
// Rules are read on every exchange, so lookups are lock-free and allocation-free.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Mode decides what happens to exchanges whose MIME type is ignored.
type Mode string

const (
	// ModeMetadata records the exchange (headers, status, sizes, timing) but
	// not the body of the message whose MIME type matched.
	ModeMetadata Mode = "metadata"
	// ModeDrop does not record the exchange at all.
	ModeDrop Mode = "drop"
)

// CaptureRules is the user-editable rule set.
type CaptureRules struct {
	IgnoreMime []string `json:"ignoreMime"`
	Mode       Mode     `json:"mode"`
}

// Normalize validates and canonicalizes rules: lower-case, de-duplicated,
// sorted patterns of the form "type/subtype", "type/*" or "*/*".
func Normalize(r CaptureRules) (CaptureRules, error) {
	out := CaptureRules{Mode: r.Mode, IgnoreMime: []string{}}
	switch out.Mode {
	case "":
		out.Mode = ModeMetadata
	case ModeMetadata, ModeDrop:
	default:
		return out, fmt.Errorf("invalid mode %q (want %q or %q)", r.Mode, ModeMetadata, ModeDrop)
	}
	seen := map[string]bool{}
	for _, p := range r.IgnoreMime {
		p = strings.ToLower(strings.TrimSpace(p))
		if i := strings.IndexByte(p, ';'); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if p == "" || seen[p] {
			continue
		}
		typ, sub, ok := strings.Cut(p, "/")
		if !ok || typ == "" || sub == "" || strings.ContainsAny(p, " \t,") ||
			strings.Contains(sub, "/") || (typ == "*" && sub != "*") ||
			(strings.Contains(sub, "*") && sub != "*") || strings.Contains(typ, "*") && typ != "*" {
			return out, fmt.Errorf("invalid MIME pattern %q (use type/subtype, type/* or */*)", p)
		}
		seen[p] = true
		out.IgnoreMime = append(out.IgnoreMime, p)
	}
	sort.Strings(out.IgnoreMime)
	return out, nil
}

type compiled struct {
	rules  CaptureRules
	exact  map[string]bool // "image/png"
	types  map[string]bool // "image" for "image/*"
	any    bool            // "*/*"
	active bool
}

func compile(r CaptureRules) *compiled {
	c := &compiled{rules: r, exact: map[string]bool{}, types: map[string]bool{}}
	for _, p := range r.IgnoreMime {
		typ, sub, _ := strings.Cut(p, "/")
		switch {
		case typ == "*":
			c.any = true
		case sub == "*":
			c.types[typ] = true
		default:
			c.exact[p] = true
		}
	}
	c.active = len(r.IgnoreMime) > 0
	return c
}

// Store holds the active rules and persists changes.
type Store struct {
	path    string
	cur     atomic.Pointer[compiled]
	scope   atomic.Pointer[compiledScope]
	mu      sync.Mutex      // serializes Set / SetScope / SetSecurity
	sec     json.RawMessage // security settings, owned by package security; guarded by mu
	ai      json.RawMessage // assistant settings, owned by package ai; guarded by mu
	arts    json.RawMessage // artifact patterns, owned by package artifacts; guarded by mu
	ignored atomic.Uint64
	outside atomic.Uint64
}

// LoadOptions override persisted settings (e.g. from command line flags).
// Overrides are persisted as the new settings.
type LoadOptions struct {
	Capture *CaptureRules
	Scope   *Scope
}

// Load reads settings from path (a missing file means no rules) and applies
// any overrides.
func Load(path string, opts LoadOptions) (*Store, error) {
	s := &Store{path: path}
	var f settingsFile
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			if err := json.Unmarshal(b, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if opts.Capture != nil {
		f.Capture = *opts.Capture
	}
	if opts.Scope != nil {
		f.Scope = *opts.Scope
	}
	n, err := Normalize(f.Capture)
	if err != nil {
		return nil, err
	}
	sc, err := NormalizeScope(f.Scope)
	if err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	s.cur.Store(compile(n))
	s.scope.Store(compileScope(sc))
	s.sec, s.ai, s.arts = f.Security, f.AI, f.Artifacts
	if (opts.Capture != nil || opts.Scope != nil) && path != "" {
		if err := s.save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type settingsFile struct {
	Capture   CaptureRules    `json:"capture"`
	Scope     Scope           `json:"scope"`
	Security  json.RawMessage `json:"security,omitempty"`
	AI        json.RawMessage `json:"ai,omitempty"`
	Artifacts json.RawMessage `json:"artifacts,omitempty"`
}

// Security returns the raw security settings (nil when unset).
func (s *Store) Security() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sec
}

// SetSecurity persists raw security settings; the caller has validated them.
func (s *Store) SetSecurity(raw json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.sec
	s.sec = raw
	if err := s.save(); err != nil {
		s.sec = prev
		return err
	}
	return nil
}

// AI returns the raw assistant settings (nil when unset).
func (s *Store) AI() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ai
}

// SetAI persists raw assistant settings; the caller has validated them.
func (s *Store) SetAI(raw json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.ai
	s.ai = raw
	if err := s.save(); err != nil {
		s.ai = prev
		return err
	}
	return nil
}

// Artifacts returns the raw artifact patterns (nil when unset).
func (s *Store) Artifacts() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.arts
}

// UpdateArtifacts persists what change makes of the raw artifact patterns.
func (s *Store) UpdateArtifacts(change func(json.RawMessage) (json.RawMessage, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.arts
	next, err := change(prev)
	if err != nil {
		return err
	}
	s.arts = next
	if err := s.save(); err != nil {
		s.arts = prev
		return err
	}
	return nil
}

// Get returns the current capture rules.
func (s *Store) Get() CaptureRules { return s.cur.Load().rules }

// Set validates, applies and persists new capture rules. It takes effect
// for new exchanges immediately.
func (s *Store) Set(r CaptureRules) (CaptureRules, error) {
	n, err := Normalize(r)
	if err != nil {
		return n, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.cur.Swap(compile(n))
	if err := s.save(); err != nil {
		s.cur.Store(prev)
		return n, err
	}
	return n, nil
}

// save persists the current settings. Callers hold s.mu (or are in Load).
func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	f := settingsFile{Capture: s.cur.Load().rules, Scope: s.scope.Load().scope, Security: s.sec, AI: s.ai, Artifacts: s.arts}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Decision is the outcome of matching an exchange against the rules.
type Decision uint8

const (
	Keep     Decision = iota // capture normally
	SkipBody                 // record, but don't capture this message's body
	Drop                     // don't record the exchange
)

// Check matches a Content-Type header value against the ignore list.
func (s *Store) Check(contentType string) Decision {
	if s == nil {
		return Keep
	}
	c := s.cur.Load()
	if !c.active || contentType == "" {
		return Keep
	}
	if !c.matches(contentType) {
		return Keep
	}
	if c.rules.Mode == ModeDrop {
		return Drop
	}
	return SkipBody
}

func (c *compiled) matches(ct string) bool {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(ct)
	typ, _, ok := strings.Cut(ct, "/")
	if !ok {
		return false
	}
	if c.any {
		return true
	}
	// Header values are almost always lower-case already; avoid allocating.
	if hasUpper(ct) {
		ct = strings.ToLower(ct)
		typ = strings.ToLower(typ)
	}
	return c.exact[ct] || c.types[typ]
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

// CountIgnored records an exchange dropped by the rules.
func (s *Store) CountIgnored() { s.ignored.Add(1) }

// Ignored returns the number of exchanges dropped since start.
func (s *Store) Ignored() uint64 { return s.ignored.Load() }
