package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"proxyscope/internal/capture"
	"proxyscope/internal/rules"
	"proxyscope/internal/store"
)

const maxExamples = 20

// Group is one issue: a rule hit on a host (PerHost rules) or an endpoint, with examples.
type Group struct {
	Key      string   `json:"key"`
	Rule     string   `json:"rule"`
	Host     string   `json:"host"`
	Method   string   `json:"method,omitempty"`
	Path     string   `json:"path,omitempty"` // path pattern, IDs replaced by {id}
	Where    string   `json:"where,omitempty"`
	Evidence string   `json:"evidence"`
	URL      string   `json:"url"` // first example's URL
	Count    int      `json:"count"`
	Examples []uint64 `json:"examples"`
	// Sev overrides the rule's severity (component findings take it from their advisories).
	Sev *Severity `json:"sev,omitempty"`
}

// Result is the raw outcome of a scan, saved next to the capture so reopening it needs no rescan.
type Result struct {
	RulesVersion int `json:"rulesVersion"`
	// Done counts the session's exchanges (in capture order) that were scanned, so a scan can resume.
	// shortcut: an exchange rewritten after it was scanned (a WebSocket closing) is not rescanned; use Rescan.
	Done   int               `json:"done"`
	Groups map[string]*Group `json:"groups"`
	// Components are versioned software seen so far, looked up in vulnerability data when a scan finishes.
	Components map[string]*Component `json:"components,omitempty"`
	Warnings   []string              `json:"warnings,omitempty"`  // e.g. stale vulnerability data was used
	VulnError  string                `json:"vulnError,omitempty"` // vulnerability data was unavailable: component checks are incomplete
	// ActiveSeen holds the endpoints and hosts already probed, so an active scan resumes.
	ActiveSeen map[string]bool `json:"activeSeen,omitempty"`
	ActiveSent int             `json:"activeSent,omitempty"` // probe requests sent
	// ActiveSpecs are schema URLs the host probes discovered (kept so a resumed scan still uses them).
	ActiveSpecs []string `json:"activeSpecs,omitempty"`
	ActiveNotes []string `json:"activeNotes,omitempty"` // what schema loading did, shown with the warnings
	// ActiveFound are pages discovery found (probed after discovery, and again after a resume).
	ActiveFound    []string `json:"activeFound,omitempty"`
	DiscoveryNotes []string `json:"discoveryNotes,omitempty"`
}

func newResult() *Result { return &Result{RulesVersion: RulesVersion, Groups: map[string]*Group{}} }

// Add records the findings of one exchange.
func (r *Result) Add(ex *capture.Exchange, fs []Finding) {
	u, _ := url.Parse(ex.Request.URL)
	host, path := "", ""
	if u != nil {
		host, path = u.Host, pathPattern(u.Path)
	}
	for _, f := range fs {
		rule := RuleByID(f.Rule)
		if rule == nil {
			continue
		}
		g := &Group{Rule: f.Rule, Host: host, Where: f.Where}
		if !rule.PerHost {
			g.Method, g.Path = ex.Request.Method, path
		}
		g.Key = strings.Join([]string{g.Rule, g.Host, g.Method, g.Path, g.Where}, "|")
		if old := r.Groups[g.Key]; old != nil {
			g = old
		} else {
			g.Evidence, g.URL, g.Examples = f.Evidence, ex.Request.URL, []uint64{}
			r.Groups[g.Key] = g
		}
		g.Count++
		if ex.ID != 0 && len(g.Examples) < maxExamples && (len(g.Examples) == 0 || g.Examples[len(g.Examples)-1] != ex.ID) { // 0: schema-made request, not in the capture
			g.Examples = append(g.Examples, ex.ID)
		}
	}
}

var idSegment = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}|[A-Za-z0-9_-]{24,})$`)

// pathPattern replaces ID-like path segments with {id}, so /users/1 and /users/2 are one endpoint.
func pathPattern(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if idSegment.MatchString(s) && (len(s) < 24 || strings.ContainsAny(s, "0123456789")) {
			segs[i] = "{id}"
		}
	}
	if p = strings.Join(segs, "/"); p == "" {
		return "/"
	}
	return p
}

func isActiveRule(id string) bool { return strings.HasPrefix(id, "active-") }

// keepActive returns a fresh result that keeps the active scan's findings and progress
// (a passive rescan must not throw away probes that took minutes to send).
func (r *Result) keepActive() *Result {
	n := newResult()
	if r.RulesVersion != RulesVersion {
		return n
	}
	for k, g := range r.Groups {
		if fromProbe(g) {
			n.Groups[k] = g
		}
	}
	n.ActiveSeen, n.ActiveSent, n.ActiveSpecs, n.ActiveNotes = r.ActiveSeen, r.ActiveSent, r.ActiveSpecs, r.ActiveNotes
	n.ActiveFound, n.DiscoveryNotes = r.ActiveFound, r.DiscoveryNotes
	return n
}

// dropActive forgets the active scan's findings and progress.
func (r *Result) dropActive() {
	for k, g := range r.Groups {
		if fromProbe(g) {
			delete(r.Groups, k)
		}
	}
	r.ActiveSeen, r.ActiveSent, r.ActiveSpecs, r.ActiveNotes = nil, 0, nil, nil
	r.ActiveFound, r.DiscoveryNotes = nil, nil
}

// fromProbe: findings of the active scan (active rules, and passive rules applied to probe responses).
func fromProbe(g *Group) bool {
	return isActiveRule(g.Rule) || strings.HasPrefix(g.Rule, "schema-") || strings.HasSuffix(g.Where, probeWhere)
}

func loadResult(path string) (*Result, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := newResult()
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.Groups == nil {
		r.Groups = map[string]*Group{}
	}
	return r, nil
}

func (r *Result) save(path string) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(path, b)
}

// ---------- settings ----------

// Settings is the "security" section of settings.json.
type Settings struct {
	// FailOn is the CLI gate: the scan fails when a finding has this severity or higher. "" means high, "none" never fails.
	FailOn   string              `json:"failOn,omitempty"`
	Disabled []string            `json:"disabled,omitempty"`
	Severity map[string]Severity `json:"severity,omitempty"`
	Suppress []Suppression       `json:"suppress,omitempty"`
	Active   ActiveSettings      `json:"active"`
	// Workers is the number of parallel workers of a passive scan; default 1, to go easy on laptops.
	Workers int `json:"workers,omitempty"`
}

// ActiveSettings configure active probing. Active scans only start on an explicit action.
type ActiveSettings struct {
	// Targets are URL prefixes (scope syntax) probes may be sent to. Empty means active scanning is off,
	// never "everything".
	Targets []string `json:"targets"`
	// Methods probes may use; default GET, HEAD, OPTIONS. Captured requests with other methods are not replayed.
	Methods []string `json:"methods"`
	// RateLimit is the maximum requests per second; default 10.
	RateLimit float64 `json:"rateLimit,omitempty"`
	// Concurrency is the number of endpoints probed in parallel; default 4. RateLimit still caps the total.
	Concurrency int `json:"concurrency,omitempty"`
	// Profiles are other identities (header name → value, e.g. Cookie, Authorization) to replay requests as.
	Profiles map[string]map[string]string `json:"profiles,omitempty"`
	// Primary names the profile whose headers replace the captured Cookie/Authorization in every probe,
	// so expired captured credentials can be refreshed without recapturing. "" uses the captured ones.
	Primary string `json:"primary,omitempty"`
	// Schemas are OpenAPI/Swagger JSON documents or GraphQL endpoints (URLs, which must be inside the
	// targets, or file paths) whose operations are probed too.
	Schemas []string `json:"schemas,omitempty"`
	// Discovery finds pages the capture never reached (links, JavaScript routes, robots/sitemap, wordlist).
	Discovery DiscoverySettings `json:"discovery"`
}

var defaultMethods = []string{"GET", "HEAD", "OPTIONS"}

// EffectiveMethods returns the methods probes may use, the defaults when none are set.
func (a ActiveSettings) EffectiveMethods() []string {
	if len(a.Methods) == 0 {
		return defaultMethods
	}
	return a.Methods
}

func (a ActiveSettings) concurrency() int {
	if a.Concurrency <= 0 {
		return 4
	}
	return a.Concurrency
}

func (a ActiveSettings) rate() float64 {
	if a.RateLimit <= 0 {
		return 10
	}
	return a.RateLimit
}

// Suppression hides a rule's findings, on one host or (Host "") everywhere.
type Suppression struct {
	Rule string `json:"rule"`
	Host string `json:"host,omitempty"`
}

// ParseSettings reads and validates raw settings (nil means defaults).
func ParseSettings(raw json.RawMessage) (Settings, error) {
	var s Settings
	if len(raw) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("security settings: %w", err)
	}
	return s, s.Validate()
}

// Validate rejects unknown rule IDs (usually typos) and bad severities.
func (s Settings) Validate() error {
	if s.FailOn != "" && s.FailOn != "none" {
		if _, err := ParseSeverity(s.FailOn); err != nil {
			return fmt.Errorf("failOn: %w", err)
		}
	}
	check := func(id string) error {
		if RuleByID(id) == nil {
			return fmt.Errorf("unknown rule %q", id)
		}
		return nil
	}
	for _, id := range s.Disabled {
		if err := check(id); err != nil {
			return err
		}
	}
	for id := range s.Severity {
		if err := check(id); err != nil {
			return err
		}
	}
	for _, x := range s.Suppress {
		if err := check(x.Rule); err != nil {
			return err
		}
	}
	if s.Workers < 0 || s.Workers > 64 {
		return fmt.Errorf("workers must be between 1 and 64")
	}
	if len(s.Active.Targets) > 0 {
		if _, err := rules.NormalizeScope(rules.Scope{Include: s.Active.Targets}); err != nil {
			return fmt.Errorf("active targets: %w", err)
		}
	}
	for _, m := range s.Active.Methods {
		if m == "" || strings.ToUpper(m) != m || strings.ContainsAny(m, " \t/") {
			return fmt.Errorf("active methods: %q is not an upper-case HTTP method", m)
		}
	}
	for _, src := range s.Active.Schemas {
		if strings.TrimSpace(src) == "" || strings.ContainsAny(src, "\r\n") {
			return fmt.Errorf("active schemas: %q is not a URL or file path", src)
		}
	}
	if err := s.Active.Discovery.validate(); err != nil {
		return err
	}
	if s.Active.Concurrency < 0 || s.Active.Concurrency > 32 {
		return fmt.Errorf("active concurrency must be between 1 and 32")
	}
	if s.Active.RateLimit < 0 || s.Active.RateLimit > 1000 {
		return fmt.Errorf("active rateLimit must be between 0 (default) and 1000 requests per second")
	}
	if _, ok := s.Active.Profiles[s.Active.Primary]; s.Active.Primary != "" && !ok {
		return fmt.Errorf("active primary profile %q is not defined", s.Active.Primary)
	}
	for name, hs := range s.Active.Profiles {
		if name == "" || name == "anonymous" {
			return fmt.Errorf("profile name %q is reserved or empty", name)
		}
		for k, v := range hs {
			if k == "" || strings.ContainsAny(k, ": \r\n") || strings.ContainsAny(v, "\r\n") {
				return fmt.Errorf("profile %s: invalid header %q", name, k)
			}
		}
	}
	return nil
}

// Gate returns the severity at which a CI run fails, and false when it never fails.
func (s Settings) Gate() (Severity, bool) {
	switch s.FailOn {
	case "none":
		return 0, false
	case "":
		return High, true
	}
	v, _ := ParseSeverity(s.FailOn)
	return v, true
}

// ---------- report ----------

// Issue is a group as shown to people: effective severity and rule text.
type Issue struct {
	Group
	Severity   Severity `json:"severity"`
	Title      string   `json:"title"`
	Suppressed bool     `json:"suppressed,omitempty"`
	// New is false when a baseline is given and already contains this issue.
	New bool `json:"new"`
}

// Report is the scan result after settings are applied. Its JSON form is also the baseline format.
type Report struct {
	Session      string           `json:"session"`
	State        string           `json:"state,omitempty"` // scan state (UI only)
	Error        string           `json:"error,omitempty"`
	RulesVersion int              `json:"rulesVersion"`
	Stale        bool             `json:"stale"` // made by older rules: rescan for current results
	Scanned      int              `json:"scanned"`
	Total        int              `json:"total"`
	Captured     int              `json:"captured"` // exchanges excluding recorded probe traffic
	Pending      int              `json:"pending"`  // captured exchanges not scanned yet
	Counts       map[Severity]int `json:"counts"`   // not suppressed
	Issues       []Issue          `json:"issues"`
	Rules        map[string]Rule  `json:"rules"`          // rules referenced by Issues
	Components   int              `json:"components"`     // versioned components detected
	Mode         string           `json:"mode,omitempty"` // "passive" or "active": what the current/last scan does
	ActiveReady  bool             `json:"activeReady"`    // active targets are configured
	ActiveDone   int              `json:"activeDone"`     // endpoints and hosts probed
	ActiveTotal  int              `json:"activeTotal"`    // known while an active scan runs
	ActiveSent   int              `json:"activeSent"`
	Discovered   int              `json:"discovered"` // pages found by discovery
	Warnings     []string         `json:"warnings,omitempty"`
	VulnError    string           `json:"vulnError,omitempty"`
}

// Report applies settings: disabled rules are dropped, severities overridden, suppressions marked.
func (r *Result) Report(s Settings) Report {
	disabled := map[string]bool{}
	for _, id := range s.Disabled {
		disabled[id] = true
	}
	rep := Report{RulesVersion: r.RulesVersion, Stale: r.RulesVersion != RulesVersion, Scanned: r.Done,
		Components: len(r.Components), Warnings: append(append(append([]string{}, r.Warnings...), r.DiscoveryNotes...), r.ActiveNotes...), VulnError: r.VulnError,
		ActiveDone: len(r.ActiveSeen), ActiveSent: r.ActiveSent, Discovered: len(r.ActiveFound),
		Counts: map[Severity]int{}, Issues: []Issue{}, Rules: map[string]Rule{}}
	for _, g := range r.Groups {
		rule := RuleByID(g.Rule)
		if rule == nil || disabled[g.Rule] {
			continue
		}
		is := Issue{Group: *g, Severity: rule.Severity, Title: rule.Title, New: true}
		if g.Sev != nil {
			is.Severity = *g.Sev
		}
		if v, ok := s.Severity[g.Rule]; ok {
			is.Severity = v
		}
		for _, x := range s.Suppress {
			if x.Rule == g.Rule && (x.Host == "" || strings.EqualFold(x.Host, g.Host)) {
				is.Suppressed = true
			}
		}
		if !is.Suppressed {
			rep.Counts[is.Severity]++
		}
		rep.Issues = append(rep.Issues, is)
		rep.Rules[g.Rule] = *rule
	}
	sort.Slice(rep.Issues, func(i, j int) bool {
		a, b := rep.Issues[i], rep.Issues[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Key < b.Key
	})
	return rep
}

// ApplyBaseline marks issues already present in a previous JSON report as not new.
func (rep *Report) ApplyBaseline(base Report) {
	seen := map[string]bool{}
	for _, is := range base.Issues {
		seen[is.Key] = true
	}
	for i := range rep.Issues {
		rep.Issues[i].New = !seen[rep.Issues[i].Key]
	}
}

// Failing returns the new, unsuppressed issues at or above the gate severity.
func (rep *Report) Failing(gate Severity) []Issue {
	var out []Issue
	for _, is := range rep.Issues {
		if is.New && !is.Suppressed && is.Severity >= gate {
			out = append(out, is)
		}
	}
	return out
}
