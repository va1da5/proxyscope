package analytics

import (
	"html"
	"net/url"
	"path"
	"strings"

	"proxyscope/internal/capture"
)

const (
	maxRefScan = 4 << 20 // bytes of a response searched for references
	maxRefs    = 1000    // references kept per response
	maxRefLen  = 2048
)

// Ref is a URL that a captured response mentions.
type Ref struct {
	URL  string // absolute, without fragment
	Kind string // link, script, style, media, form, css, js (string in a script) or json
}

// JSRouteRe finds quoted absolute paths and URLs in JavaScript.
var JSRouteRe = rx("[\"'`](/[A-Za-z0-9_\\-./:{}\\[\\]]{1,200}|https?://[A-Za-z0-9.\\-:]+/[A-Za-z0-9_\\-./:{}\\[\\]]{0,200})[\"'`?]")

var (
	commentRefRe = rx(`(?s)<!--.*?-->`)
	scriptRe     = rx(`(?is)<script\b([^>]*)>(.*?)</script`)
	tagRe        = rx(`(?s)<([a-zA-Z][a-zA-Z0-9]*)\s([^>]*)>`)
	attrRe       = rx(`(?i)(?:^|\s)(href|src|action|formaction|data-src|poster|srcset|rel)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))`)
	cssURLRe     = rx(`(?i)url\(\s*["']?([^"')\s]+)["']?\s*\)|@import\s+["']([^"']+)["']`)
	jsRelativeRe = rx("[\"'`](\\.{1,2}/[A-Za-z0-9_\\-./]{1,200}\\.(?:m?js|css|json|wasm|png|svg|webp|jpe?g|woff2?))[\"'`]")
	jsonURLRe    = rx(`"(https?:(?:\\?/){2}(?:[^"\s\\]|\\/)+)"`)
)

// refCollector resolves and de-duplicates the references of one response.
type refCollector struct {
	seen map[string]bool
	out  []Ref
}

func (c *refCollector) add(base *url.URL, raw, kind string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] == '#' || len(raw) > maxRefLen || len(c.out) >= maxRefs {
		return
	}
	u, err := base.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return
	}
	// Written the way browsers request it, so that it compares equal to captured URLs.
	u.Fragment, u.RawFragment, u.Host = "", "", strings.ToLower(u.Host)
	if p := u.Port(); p == "80" && u.Scheme == "http" || p == "443" && u.Scheme == "https" {
		u.Host = strings.TrimSuffix(u.Host, ":"+p)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if s := u.String(); !c.seen[s] {
		c.seen[s] = true
		c.out = append(c.out, Ref{URL: strings.Clone(s), Kind: kind})
	}
}

// extractRefs lists the URLs a successful HTML, CSS, JavaScript or JSON response refers to.
func extractRefs(ex *capture.Exchange) []Ref {
	if !ex.HasResponse || ex.Response.Status < 200 || ex.Response.Status > 299 {
		return nil
	}
	base, err := url.Parse(ex.Request.URL)
	if err != nil {
		return nil
	}
	ct := strings.ToLower(capture.Get(ex.Response.Headers, "Content-Type"))
	isHTML, isCSS := strings.Contains(ct, "html"), strings.Contains(ct, "css")
	isJS, isJSON := strings.Contains(ct, "javascript"), strings.Contains(ct, "json")
	if !isHTML && !isCSS && !isJS && !isJSON {
		return nil
	}
	body := decoded(&ex.Response.Message, maxRefScan)
	c := &refCollector{seen: map[string]bool{}}
	switch {
	case isHTML:
		c.html(base, body)
	case isCSS:
		c.css(base, body)
	case isJS:
		// Paths in a script are requested from the page that loaded it, which may be on another host.
		page := base
		if r, err := url.Parse(capture.Get(ex.Request.Headers, "Referer")); err == nil && r.Host != "" {
			page = r
		}
		c.js(page, base, body)
	case isJSON:
		for _, m := range jsonURLRe.FindAllStringSubmatch(body, maxRefs) {
			c.add(base, strings.ReplaceAll(m[1], `\/`, "/"), "json")
		}
	}
	return c.out
}

func (c *refCollector) css(base *url.URL, body string) {
	for _, m := range cssURLRe.FindAllStringSubmatch(body, maxRefs) {
		c.add(base, m[1]+m[2], "css")
	}
}

func (c *refCollector) js(page, script *url.URL, body string) {
	for _, m := range JSRouteRe.FindAllStringSubmatch(body, 2*maxRefs) {
		r := m[1]
		// Skip templates (/users/:id), prefixes that code appends to ("/api/" + id) and strings
		// that only look like a path ("/g").
		if strings.HasPrefix(r, "//") || strings.HasSuffix(r, "/") || len(r) < 4 || strings.ContainsAny(r, "{}[]") ||
			strings.Contains(strings.TrimPrefix(r, "http"), "/:") {
			continue
		}
		c.add(page, r, "js")
	}
	for _, m := range jsRelativeRe.FindAllStringSubmatch(body, maxRefs) {
		c.add(script, m[1], "js")
	}
}

func (c *refCollector) html(base *url.URL, body string) {
	body = commentRefRe.ReplaceAllString(body, "")
	page := base
	var scripts []string
	body = scriptRe.ReplaceAllStringFunc(body, func(s string) string {
		m := scriptRe.FindStringSubmatch(s)
		scripts = append(scripts, m[2])
		return "<script " + m[1] + ">" // keep the tag for its src, drop code that may contain markup
	})
	for _, t := range tagRe.FindAllStringSubmatch(body, -1) {
		tag := strings.ToLower(t[1])
		attrs := map[string]string{}
		for _, a := range attrRe.FindAllStringSubmatch(t[2], -1) {
			attrs[strings.ToLower(a[1])] = html.UnescapeString(a[2] + a[3] + a[4])
		}
		if tag == "base" {
			if u, err := page.Parse(attrs["href"]); err == nil {
				base = u
			}
			continue
		}
		rel := strings.ToLower(attrs["rel"])
		if strings.Contains(rel, "preconnect") || strings.Contains(rel, "dns-prefetch") {
			continue // names a host, not a resource
		}
		kind := map[string]string{"a": "link", "area": "link", "script": "script", "link": "link", "iframe": "link"}[tag]
		switch {
		case kind == "":
			kind = "media"
		case strings.Contains(rel, "stylesheet"):
			kind = "style"
		}
		for _, name := range []string{"href", "src", "data-src", "poster"} {
			c.add(base, attrs[name], kind)
		}
		c.add(base, attrs["action"], "form")
		c.add(base, attrs["formaction"], "form")
		if set := attrs["srcset"]; !strings.Contains(set, "data:") {
			for _, s := range strings.Split(set, ", ") {
				u, _, _ := strings.Cut(strings.TrimSpace(s), " ")
				c.add(base, u, kind)
			}
		}
	}
	for _, s := range scripts {
		c.js(page, base, s)
	}
}

// Link states of a referenced URL.
const (
	LinkUnvisited   = "unvisited"   // referenced, not captured, not checked
	LinkExists      = "exists"      // not captured, but a check got an answer
	LinkDead        = "dead"        // 404 or 410, or an HTML page where a file should be
	LinkUnreachable = "unreachable" // no answer: unknown host, refused, timeout
)

// Check is the outcome of requesting a referenced URL.
type Check struct {
	Status int
	HTML   bool   // answered with an HTML page
	Err    string // no answer
}

func (c Check) state(rawURL string) string {
	switch {
	case c.Err != "":
		return LinkUnreachable
	case gone(c.Status, c.HTML, rawURL):
		return LinkDead
	}
	return LinkExists
}

var fileExt = map[string]bool{".js": true, ".mjs": true, ".css": true, ".map": true, ".json": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".webp": true, ".avif": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true, ".wasm": true, ".pdf": true}

// gone reports whether an answer means the resource does not exist. Single-page apps answer 200
// with their index page for a missing file, so HTML in place of a script or image counts too.
func gone(status int, isHTML bool, rawURL string) bool {
	if status == 404 || status == 410 {
		return true
	}
	p, _, _ := strings.Cut(rawURL, "?")
	return status == 200 && isHTML && fileExt[strings.ToLower(path.Ext(p))]
}

// Source is a captured response that mentions a URL.
type Source struct {
	ID  uint64 `json:"id"`
	URL string `json:"url"`
}

const maxSources = 50 // listed per broken link

// BrokenLink is a referenced URL that does not exist.
type BrokenLink struct {
	URL    string `json:"url"`
	State  string `json:"state"` // dead or unreachable
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
	Kind   string `json:"kind"`
	// Unsure: the URL came from a form or a string in a script, which may only answer another
	// method than GET, or not be a URL at all.
	Unsure  bool     `json:"unsure"`
	Sources []Source `json:"sources"`
	Count   int      `json:"count"` // responses mentioning it
}

// Links summarizes the references found in the captured responses.
type Links struct {
	Unvisited int          `json:"unvisited"`
	Exists    int          `json:"exists"`
	External  int          `json:"external"` // to hosts outside the capture and scope: counted, not listed
	Broken    []BrokenLink `json:"broken"`
	urls      []string
}

// URLs returns the listed references that were not captured, in a stable order.
func (l Links) URLs() []string { return l.urls }

type linkTarget struct {
	url, kind string
	sources   []Source
	count     int
}

type linkFinder struct {
	targets map[string]*linkTarget
	order   []*linkTarget
}

func (l *linkFinder) add(su *capture.Summary, refs []Ref) {
	for _, r := range refs {
		t := l.targets[r.URL]
		if t == nil {
			t = &linkTarget{url: r.URL, kind: r.Kind}
			l.targets[r.URL] = t
			l.order = append(l.order, t)
		}
		if t.kind == "js" || t.kind == "json" { // a real link says more than a string that looks like one
			t.kind = r.Kind
		}
		t.count++
		// The same page captured again is the same source.
		if n := len(t.sources); n < maxSources && (n == 0 || t.sources[n-1].URL != su.URL) {
			t.sources = append(t.sources, Source{su.ID, su.URL})
		}
	}
}

// capturedStatus answers whether the capture itself shows a URL to exist.
type capturedStatus struct {
	exact map[string]Check
	alive map[string]bool // URLs without query
}

func newCapturedStatus(all []capture.Summary) capturedStatus {
	c := capturedStatus{map[string]Check{}, map[string]bool{}}
	for i := range all {
		su := &all[i]
		if su.Status == 0 || su.Kind == "tunnel" {
			continue
		}
		ck := Check{Status: su.Status, HTML: strings.Contains(strings.ToLower(su.ContentType), "html")}
		dead := gone(ck.Status, ck.HTML, su.URL)
		if su.Method != "GET" && su.Method != "HEAD" && dead {
			continue // says nothing about following a link
		}
		c.exact[su.URL] = ck // the latest answer counts: a page may have disappeared since
		p, _, _ := strings.Cut(su.URL, "?")
		c.alive[p] = !dead
	}
	return c
}

// report resolves every target and adds those not captured to the tree. known tells whether a host's
// links are listed (and may be checked) or only counted as external.
func (l *linkFinder) report(root *Node, inDomain func(host string) bool, known func(host, rawURL string) bool, seen capturedStatus, checks map[string]Check) Links {
	out := Links{Broken: []BrokenLink{}}
	for _, t := range l.order {
		u, err := url.Parse(t.url)
		if err != nil {
			continue
		}
		host := hostname(u.Host)
		if !inDomain(host) {
			continue
		}
		listed := known(host, t.url)
		ck, ok := seen.exact[t.url]
		captured := ok
		if !ok {
			ck, ok = checks[t.url]
		}
		state := LinkUnvisited
		if ok {
			state = ck.state(t.url)
		} else if p, _, _ := strings.Cut(t.url, "?"); seen.alive[p] {
			continue // the page was visited with another query
		}
		switch state {
		case LinkExists:
			if captured {
				continue
			}
			out.Exists++
		case LinkUnvisited:
			if !listed {
				out.External++
				continue
			}
			out.Unvisited++
		default:
			out.Broken = append(out.Broken, BrokenLink{URL: t.url, State: state, Status: ck.Status, Error: ck.Err, Kind: t.kind,
				Unsure: t.kind == "js" || t.kind == "json" || t.kind == "form", Sources: t.sources, Count: t.count})
		}
		if !captured && listed {
			out.urls = append(out.urls, t.url)
		}
		addRef(root, host, u.EscapedPath(), state)
	}
	return out
}

// addRef marks a referenced path in the tree, creating nodes that were never captured.
func addRef(root *Node, host, p, state string) {
	broken := state == LinkDead || state == LinkUnreachable
	n := child(root, host)
	mark := func() {
		if broken {
			n.Dead++
		} else {
			n.Refs++
		}
	}
	mark()
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg != "" {
			n = child(n, seg)
			mark()
		}
	}
	if n.State == "" || broken {
		n.State = state
	}
}
