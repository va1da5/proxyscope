package rules

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Scope limits which exchanges are recorded. Include prefixes define the
// scope (empty = everything); exclude prefixes remove parts of it.
//
// A prefix is [scheme://]host[:port][/path-prefix]:
//   - the scheme (http or https; ws/wss are aliases) is optional
//   - "*.example.com" matches example.com and all of its subdomains
//   - the port is optional; when omitted any port matches
//   - the path prefix is case-sensitive and compared against path+query;
//     omitted (or "/") means the whole host
type Scope struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

type scopeRule struct {
	scheme   string // "", "http", "https"
	host     string // lower-case, without the "*." prefix
	wildcard bool
	port     string // "" = any
	path     string // "" = whole host
}

func (r scopeRule) String() string {
	var b strings.Builder
	if r.scheme != "" {
		b.WriteString(r.scheme + "://")
	}
	if r.wildcard {
		b.WriteString("*.")
	}
	if strings.Contains(r.host, ":") {
		b.WriteString("[" + r.host + "]")
	} else {
		b.WriteString(r.host)
	}
	if r.port != "" {
		b.WriteString(":" + r.port)
	}
	b.WriteString(r.path)
	return b.String()
}

// ParseScopeRule parses and validates one prefix.
func parseScopeRule(raw string) (scopeRule, error) {
	var r scopeRule
	s := strings.TrimSpace(raw)
	if s == "" {
		return r, fmt.Errorf("empty prefix")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return r, fmt.Errorf("prefix %q contains whitespace", raw)
	}
	if i := strings.Index(s, "://"); i >= 0 {
		switch strings.ToLower(s[:i]) {
		case "http", "ws":
			r.scheme = "http"
		case "https", "wss":
			r.scheme = "https"
		default:
			return r, fmt.Errorf("prefix %q: unsupported scheme %q (use http or https)", raw, s[:i])
		}
		s = s[i+3:]
	}
	hostport := s
	if j := strings.IndexAny(s, "/?"); j >= 0 {
		hostport, r.path = s[:j], s[j:]
		if r.path[0] == '?' {
			r.path = "/" + r.path
		}
	}
	if r.path == "/" {
		r.path = ""
	}
	if strings.HasPrefix(hostport, "*.") {
		r.wildcard = true
		hostport = hostport[2:]
	}
	host := hostport
	if strings.HasPrefix(hostport, "[") { // IPv6 literal
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return r, fmt.Errorf("prefix %q: unterminated IPv6 address", raw)
		}
		host = hostport[1:end]
		if rest := hostport[end+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return r, fmt.Errorf("prefix %q: invalid host", raw)
			}
			r.port = rest[1:]
		}
	} else if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		host, r.port = hostport[:i], hostport[i+1:]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, "*@") {
		return r, fmt.Errorf("prefix %q: invalid host (wildcards are only allowed as a leading \"*.\")", raw)
	}
	if r.wildcard && net.ParseIP(host) != nil {
		return r, fmt.Errorf("prefix %q: wildcards cannot be used with IP addresses", raw)
	}
	if r.port != "" {
		if n, err := strconv.Atoi(r.port); err != nil || n < 1 || n > 65535 {
			return r, fmt.Errorf("prefix %q: invalid port %q", raw, r.port)
		}
	}
	r.host = host
	return r, nil
}

func defaultPort(scheme string) string {
	if scheme == "http" {
		return "80"
	}
	return "443"
}

func (r scopeRule) matchHost(scheme, host, port string) bool {
	if r.scheme != "" && r.scheme != scheme {
		return false
	}
	if r.port != "" && r.port != port {
		return false
	}
	if r.wildcard {
		return host == r.host || strings.HasSuffix(host, "."+r.host)
	}
	return host == r.host
}

func (r scopeRule) match(scheme, host, port, uri string) bool {
	return r.matchHost(scheme, host, port) && strings.HasPrefix(uri, r.path)
}

// NormalizeScope validates prefixes and returns them in canonical form,
// de-duplicated, keeping the user's order.
func NormalizeScope(sc Scope) (Scope, error) {
	out := Scope{Include: []string{}, Exclude: []string{}}
	norm := func(in []string) ([]string, error) {
		seen := map[string]bool{}
		list := []string{}
		for _, raw := range in {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			r, err := parseScopeRule(raw)
			if err != nil {
				return nil, err
			}
			c := r.String()
			if !seen[c] {
				seen[c] = true
				list = append(list, c)
			}
		}
		return list, nil
	}
	var err error
	if out.Include, err = norm(sc.Include); err != nil {
		return out, err
	}
	if out.Exclude, err = norm(sc.Exclude); err != nil {
		return out, err
	}
	return out, nil
}

type compiledScope struct {
	scope   Scope
	include []scopeRule
	exclude []scopeRule
	active  bool
}

// compileScope expects a normalized scope.
func compileScope(sc Scope) *compiledScope {
	c := &compiledScope{scope: sc}
	for _, p := range sc.Include {
		if r, err := parseScopeRule(p); err == nil {
			c.include = append(c.include, r)
		}
	}
	for _, p := range sc.Exclude {
		if r, err := parseScopeRule(p); err == nil {
			c.exclude = append(c.exclude, r)
		}
	}
	c.active = len(c.include)+len(c.exclude) > 0
	return c
}

// urlParts extracts the matching inputs from a URL.
func urlParts(u *url.URL) (scheme, host, port, uri string) {
	scheme = strings.ToLower(u.Scheme)
	switch scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	}
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port = u.Port()
	if port == "" {
		port = defaultPort(scheme)
	}
	uri = u.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	if u.RawQuery != "" {
		uri += "?" + u.RawQuery
	}
	return
}

func (c *compiledScope) inScope(scheme, host, port, uri string) bool {
	if !c.active {
		return true
	}
	if len(c.include) > 0 {
		ok := false
		for _, r := range c.include {
			if r.match(scheme, host, port, uri) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, r := range c.exclude {
		if r.match(scheme, host, port, uri) {
			return false
		}
	}
	return true
}

// hostMayBeInScope reports whether any URL on host could be in scope.
func (c *compiledScope) hostMayBeInScope(scheme, host, port string) bool {
	if !c.active {
		return true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(c.include) > 0 {
		ok := false
		for _, r := range c.include {
			if r.matchHost(scheme, host, port) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, r := range c.exclude {
		if r.path == "" && r.matchHost(scheme, host, port) {
			return false
		}
	}
	return true
}

// ---- Store API ----

// Scope returns the current scope.
func (s *Store) Scope() Scope { return s.scope.Load().scope }

// SetScope validates, applies and persists a new scope.
func (s *Store) SetScope(sc Scope) (Scope, error) {
	n, err := NormalizeScope(sc)
	if err != nil {
		return n, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.scope.Swap(compileScope(n))
	if err := s.save(); err != nil {
		s.scope.Store(prev)
		return n, err
	}
	return n, nil
}

// ScopeActive reports whether any scope rule is defined.
func (s *Store) ScopeActive() bool { return s != nil && s.scope.Load().active }

// InScope reports whether a request URL is in scope. A nil store or an
// empty scope includes everything.
func (s *Store) InScope(u *url.URL) bool {
	if s == nil {
		return true
	}
	c := s.scope.Load()
	if !c.active {
		return true
	}
	return c.inScope(urlParts(u))
}

// HostMayBeInScope reports whether any request to host:port could be in
// scope. When false, the proxy can tunnel the connection without decrypting it.
func (s *Store) HostMayBeInScope(scheme, host, port string) bool {
	if s == nil {
		return true
	}
	return s.scope.Load().hostMayBeInScope(scheme, host, port)
}

// SummaryInScope evaluates the current scope against a recorded exchange
// (used to filter saved captures). Tunnels are recorded as "host:port".
func (s *Store) SummaryInScope(kind, rawURL string) bool {
	if s == nil {
		return true
	}
	return s.scope.Load().summaryInScope(kind, rawURL)
}

func (c *compiledScope) summaryInScope(kind, rawURL string) bool {
	if !c.active {
		return true
	}
	if kind == "tunnel" {
		host, port, err := net.SplitHostPort(rawURL)
		if err != nil {
			return true
		}
		scheme := "https"
		if port == "80" {
			scheme = "http"
		}
		return c.hostMayBeInScope(scheme, host, port)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return true
	}
	return c.inScope(urlParts(u))
}

// TestScope evaluates a (possibly unsaved) scope against a URL, for the UI's
// "test a URL" helper.
func TestScope(sc Scope, rawURL string) (bool, error) {
	n, err := NormalizeScope(sc)
	if err != nil {
		return false, err
	}
	rawURL = strings.TrimSpace(rawURL)
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false, fmt.Errorf("invalid URL %q", rawURL)
	}
	return compileScope(n).inScope(urlParts(u)), nil
}

// CountOutOfScope records a request or connection skipped by the scope.
func (s *Store) CountOutOfScope() {
	if s != nil {
		s.outside.Add(1)
	}
}

// OutOfScope returns how many requests/connections were skipped by the scope.
func (s *Store) OutOfScope() uint64 {
	if s == nil {
		return 0
	}
	return s.outside.Load()
}
