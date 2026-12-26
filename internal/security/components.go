package security

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"proxyscope/internal/analytics"
	"proxyscope/internal/capture"
	"proxyscope/internal/vulndb"
)

// Component is a piece of software with a known version seen in traffic.
type Component struct {
	Host     string `json:"host"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Source   string `json:"source"` // "fingerprint" (headers, page markers) or "retire.js" (scripts)
	Evidence string `json:"evidence"`
	// Distro is set for vendor builds (Ubuntu, Debian, RHEL…): they often backport fixes
	// without changing the upstream version, so CVE matches need checking against the vendor.
	Distro   bool     `json:"distro,omitempty"`
	URL      string   `json:"url"`
	Count    int      `json:"count"`
	Examples []uint64 `json:"examples"`
}

const (
	maxComponentExamples = 5
	// shortcut: retire.js content patterns read the first 512 KiB of a script; a library
	// bundled deeper into a large file is only found by its file name or URL.
	maxRetireBody = 512 << 10
	maxAdvisories = 30
)

var distroSuffix = regexp.MustCompile(`(?i)ubuntu|deb\d|\+deb|\.el\d|\.fc\d|amzn|suse|alpine`)

var distroOS = map[string]bool{"Ubuntu": true, "Debian": true, "Red Hat Enterprise Linux": true, "CentOS": true,
	"Fedora": true, "SUSE": true, "Amazon Linux": true, "Alpine Linux": true, "Rocky Linux": true, "AlmaLinux": true}

// detectComponents lists the versioned software one exchange reveals.
func detectComponents(ex *capture.Exchange, rj *vulndb.Retire) []Component {
	if ex.Kind == capture.KindTunnel || !ex.HasResponse || slices.Contains(ex.Tags, "probe") {
		return nil
	}
	u, err := url.Parse(ex.Request.URL)
	if err != nil {
		return nil
	}
	var out []Component
	techs := analytics.Fingerprint(ex)
	distro := false
	for _, t := range techs {
		if t.Category == "OS" && distroOS[t.Name] {
			distro = true
		}
	}
	for _, t := range techs {
		if t.Implied {
			continue
		}
		seen := map[string]bool{}
		for _, v := range t.Versions {
			// "7.4.3-4ubuntu2" is a distribution build of 7.4.3.
			clean, _, cut := strings.Cut(v, "-")
			clean = strings.TrimRight(strings.SplitN(clean, "+", 2)[0], ".")
			if clean == "" || seen[clean] {
				continue
			}
			seen[clean] = true
			out = append(out, Component{Host: u.Host, Name: t.Name, Version: clean, Source: "fingerprint",
				Evidence: t.Evidence, Distro: distro || (cut && distroSuffix.MatchString(v))})
		}
	}
	if rj != nil && isScript(ex, u) {
		body := bodyText(&ex.Response.Message)
		for _, d := range rj.Detect(ex.Request.URL, body[:min(len(body), maxRetireBody)]) {
			out = append(out, Component{Host: u.Host, Name: d.Name, Version: d.Version, Source: "retire.js", Evidence: d.How})
		}
	}
	for i := range out {
		out[i].URL = ex.Request.URL
	}
	return out
}

func isScript(ex *capture.Exchange, u *url.URL) bool {
	ct := mediaType(capture.Get(ex.Response.Headers, "Content-Type"))
	return strings.Contains(ct, "javascript") || ct == "text/ecmascript" || strings.HasSuffix(u.Path, ".js") || strings.HasSuffix(u.Path, ".mjs")
}

// addComponents records detected components. Caller serializes access to r.
func (r *Result) addComponents(id uint64, cs []Component) {
	if r.Components == nil {
		r.Components = map[string]*Component{}
	}
	for _, c := range cs {
		key := strings.Join([]string{c.Host, c.Source, c.Name, c.Version}, "|")
		old := r.Components[key]
		if old == nil {
			c.Examples = []uint64{}
			old = &c
			r.Components[key] = old
		}
		old.Count++
		if len(old.Examples) < maxComponentExamples && (len(old.Examples) == 0 || old.Examples[len(old.Examples)-1] != id) {
			old.Examples = append(old.Examples, id)
		}
	}
}

// ---------- matching ----------

// eolSlugs maps fingerprint names to endoflife.date products; other names are tried lower-cased.
var eolSlugs = map[string]string{
	"Nginx": "nginx", "Apache HTTP Server": "apache-http-server", "Apache Tomcat": "tomcat", "Jetty": "eclipse-jetty",
	"Node.js": "nodejs", "Ruby on Rails": "rails", "Spring Boot": "spring-boot", "Kong": "kong-gateway",
	"Next.js": "nextjs", "Vue.js": "vue", "AngularJS": "angularjs", "OpenSSL": "openssl",
}

type advisory struct {
	id, summary, fixed string
	sev                Severity
	score              float64
	kev                bool
}

// match is the outcome of looking components up in the vulnerability sources.
type match struct {
	groups   []*Group
	warnings []string
	errs     []string // sources that couldn't be read at all: results are incomplete
}

func (m *match) note(warn string, err error) {
	if warn != "" && !contains(m.warnings, warn) {
		m.warnings = append(m.warnings, warn)
	}
	if err != nil && !errors.Is(err, vulndb.ErrNotFound) && !errors.Is(err, context.Canceled) && !contains(m.errs, err.Error()) {
		m.errs = append(m.errs, err.Error())
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// matchComponents looks every component up and returns the vulnerable-component and eol-component groups.
func matchComponents(ctx context.Context, db *vulndb.DB, rj *vulndb.Retire, comps []Component) match {
	var m match
	if len(comps) == 0 {
		return m
	}
	kev, warn, err := db.KEV(ctx)
	m.note(warn, err)
	products, warn, err := db.Products(ctx)
	m.note(warn, err)

	// A library seen both in a page (<script src=jquery-1.8.3.js>) and as the script itself is
	// reported once, from retire.js, which has the more precise advisories.
	fromRetire := map[string]bool{}
	for _, c := range comps {
		if c.Source == "retire.js" {
			fromRetire[libKey(c)] = true
		}
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].Host+comps[i].Name < comps[j].Host+comps[j].Name })
	for _, c := range comps {
		if ctx.Err() != nil {
			return m
		}
		if c.Source != "retire.js" && fromRetire[libKey(c)] {
			continue
		}
		var adv []advisory
		if c.Source == "retire.js" && rj != nil {
			for _, v := range rj.Vulns(c.Name, c.Version) {
				a := advisory{summary: v.IDs.Summary, fixed: v.Below, sev: Medium}
				if s, err := ParseSeverity(v.Severity); err == nil {
					a.sev = s
				}
				switch {
				case len(v.IDs.CVE) > 0:
					a.id = strings.Join(v.IDs.CVE, ", ")
				case v.IDs.GHSA != "":
					a.id = v.IDs.GHSA
				default:
					a.id = "advisory"
				}
				for _, id := range v.IDs.CVE {
					a.kev = a.kev || kev[id]
				}
				adv = append(adv, a)
			}
		}

		slug, ok := eolSlugs[c.Name]
		if !ok {
			slug = strings.ReplaceAll(strings.ToLower(c.Name), " ", "-")
			ok = products[slug]
		}
		if ok {
			p, warn, err := db.EOL(ctx, slug)
			m.note(warn, err)
			if p != nil {
				if rel := p.Release(c.Version); rel != nil && rel.IsEol {
					m.groups = append(m.groups, eolGroup(c, p, rel))
				}
				if p.CPE != "" && c.Source != "retire.js" { // retire.js already covers scripts, with fewer false matches
					cves, warn, err := db.NVD(ctx, p.CPE, c.Version)
					m.note(warn, err)
					for _, cv := range cves {
						adv = append(adv, advisory{id: cv.ID, summary: cv.Summary, fixed: cv.FixedIn, score: cv.Score,
							sev: scoreSeverity(cv.Score, cv.Severity), kev: kev[cv.ID]})
					}
				}
			}
		}
		if len(adv) > 0 {
			m.groups = append(m.groups, vulnGroup(c, adv))
		}
	}
	return m
}

// libKey identifies a library version across naming styles: jQuery/jquery, Vue.js/vue.
func libKey(c Component) string {
	n := strings.TrimSuffix(strings.ToLower(c.Name), ".js")
	return c.Host + "|" + strings.NewReplacer(" ", "", "-", "", ".", "").Replace(n) + "|" + c.Version
}

func scoreSeverity(score float64, label string) Severity {
	switch {
	case score >= 9:
		return Critical
	case score >= 7:
		return High
	case score >= 4:
		return Medium
	case score > 0:
		return Low
	}
	if s, err := ParseSeverity(label); err == nil {
		return s
	}
	return Medium
}

func componentGroup(rule string, c Component) *Group {
	g := &Group{Rule: rule, Host: c.Host, Where: c.Name + " " + c.Version, URL: c.URL, Count: c.Count, Examples: c.Examples}
	g.Key = strings.Join([]string{g.Rule, g.Host, "", "", g.Where}, "|")
	return g
}

func vulnGroup(c Component, adv []advisory) *Group {
	for i := range adv {
		if adv[i].kev {
			adv[i].sev = Critical // known to be exploited in the wild (CISA KEV)
		}
	}
	sort.SliceStable(adv, func(i, j int) bool {
		if adv[i].sev != adv[j].sev {
			return adv[i].sev > adv[j].sev
		}
		return adv[i].score > adv[j].score
	})
	g := componentGroup("vulnerable-component", c)
	sev := adv[0].sev
	g.Sev = &sev
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s (found by %s: %s)\n", c.Name, c.Version, c.Source, c.Evidence)
	if c.Distro {
		b.WriteString("Distribution build: the vendor may have backported fixes; check its security tracker before upgrading.\n")
	}
	fmt.Fprintf(&b, "%d known vulnerabilit%s:\n", len(adv), map[bool]string{true: "y", false: "ies"}[len(adv) == 1])
	for i, a := range adv {
		if i == maxAdvisories {
			fmt.Fprintf(&b, "… and %d more\n", len(adv)-i)
			break
		}
		line := fmt.Sprintf("%-8s %s", strings.ToUpper(a.sev.String()), a.id)
		if a.score > 0 {
			line += fmt.Sprintf(" (CVSS %.1f)", a.score)
		}
		if a.kev {
			line += " [KNOWN EXPLOITED]"
		}
		if a.summary != "" {
			line += ": " + clip(a.summary, 160)
		}
		if a.fixed != "" {
			line += " (fixed in " + a.fixed + ")"
		}
		b.WriteString(line + "\n")
	}
	g.Evidence = strings.TrimRight(b.String(), "\n")
	return g
}

func eolGroup(c Component, p *vulndb.Product, rel *vulndb.Release) *Group {
	g := componentGroup("eol-component", c)
	ev := fmt.Sprintf("%s %s belongs to release %s", c.Name, c.Version, rel.Name)
	if rel.EolFrom != "" {
		ev += ", which reached end of life on " + rel.EolFrom
	} else {
		ev += ", which is no longer supported"
	}
	for _, r := range p.Releases { // newest first
		if !r.IsEol {
			ev += fmt.Sprintf(". Latest supported release: %s (%s)", r.Name, r.Latest.Name)
			break
		}
	}
	g.Evidence = ev + ". Source: endoflife.date/" + p.Name
	return g
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// applyMatch replaces earlier component findings with m. Caller serializes access to r.
func (r *Result) applyMatch(m match, retireWarn, retireErr string) {
	for k, g := range r.Groups {
		if g.Rule == "vulnerable-component" || g.Rule == "eol-component" {
			delete(r.Groups, k)
		}
	}
	for _, g := range m.groups {
		r.Groups[g.Key] = g
	}
	r.Warnings = m.warnings
	if retireWarn != "" {
		r.Warnings = append(r.Warnings, retireWarn)
	}
	errs := m.errs
	if retireErr != "" {
		errs = append(errs, "retire.js: "+retireErr+" (JavaScript libraries were not checked)")
	}
	r.VulnError = strings.Join(errs, "; ")
}

// componentList copies the components for matching outside the lock.
func (r *Result) componentList() []Component {
	out := make([]Component, 0, len(r.Components))
	for _, c := range r.Components {
		cc := *c
		cc.Examples = append([]uint64(nil), c.Examples...)
		out = append(out, cc)
	}
	return out
}

// loadRetire loads retire.js patterns for a scan; db nil means matching is off.
func loadRetire(ctx context.Context, db *vulndb.DB) (rj *vulndb.Retire, warn, errMsg string) {
	if db == nil {
		return nil, "", ""
	}
	rj, warn, err := db.Retire(ctx)
	if err != nil {
		return nil, warn, err.Error()
	}
	return rj, warn, ""
}
