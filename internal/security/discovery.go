package security

import (
	"context"
	_ "embed"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/store"
)

// DiscoverySettings configure how the active scan finds pages the capture never reached.
type DiscoverySettings struct {
	// Sources: "links", "js", "robots" (robots.txt and sitemap.xml), "wordlist". Missing (null) means
	// all of them; an empty list turns discovery off.
	Sources []string `json:"sources"`
	// Depth is how many hops (links followed, directory levels guessed) discovery goes; default 3.
	Depth int `json:"depth,omitempty"`
	// MaxRequests per host; missing means 2000, 0 means no limit.
	MaxRequests *int `json:"maxRequests,omitempty"`
	// Concurrency is the number of parallel discovery requests; default 4. The global rate limit still applies.
	Concurrency int `json:"concurrency,omitempty"`
	// DelayMs is a pause each worker takes after every request.
	DelayMs int `json:"delayMs,omitempty"`
	// Wordlist is an extra wordlist file (one path per line, # comments), used with the built-in one.
	Wordlist string `json:"wordlist,omitempty"`
}

var discoverySources = []string{"links", "js", "robots", "wordlist"}

func (d DiscoverySettings) sources() []string {
	if d.Sources == nil {
		return discoverySources
	}
	return d.Sources
}

func (d DiscoverySettings) depth() int {
	if d.Depth <= 0 {
		return 3
	}
	return d.Depth
}

func (d DiscoverySettings) maxRequests() int {
	if d.MaxRequests == nil {
		return 2000
	}
	return *d.MaxRequests
}

func (d DiscoverySettings) concurrency() int {
	if d.Concurrency <= 0 {
		return 4
	}
	return d.Concurrency
}

func (d DiscoverySettings) validate() error {
	for _, s := range d.Sources {
		if !slices.Contains(discoverySources, s) {
			return fmt.Errorf("discovery source %q (want links, js, robots or wordlist)", s)
		}
	}
	switch {
	case d.Depth < 0 || d.Depth > 10:
		return fmt.Errorf("discovery depth must be between 1 and 10")
	case d.MaxRequests != nil && *d.MaxRequests < 0:
		return fmt.Errorf("discovery maxRequests must be 0 (no limit) or more")
	case d.Concurrency < 0 || d.Concurrency > 32:
		return fmt.Errorf("discovery concurrency must be between 1 and 32")
	case d.DelayMs < 0 || d.DelayMs > 60000:
		return fmt.Errorf("discovery delayMs must be between 0 and 60000")
	}
	return nil
}

//go:embed wordlist.txt
var builtinWordlist string

func parseWordlist(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, strings.TrimPrefix(line, "/"))
		}
	}
	return out
}

const maxSeedPages = 300 // captured pages read for links and routes

func msDuration(ms int) time.Duration { return time.Duration(ms) * time.Millisecond }

// foundPage is a page discovery found that the capture doesn't contain.
type foundPage struct {
	url, how string
	ex       *capture.Exchange // the discovery request and response
}

type candidate struct {
	url, how string
	dir      bool // a wordlist directory guess: its children are guessed at the next level
}

// discoverer explores one origin.
type discoverer struct {
	p        *prober
	set      DiscoverySettings
	origin   *url.URL
	auth     []capture.Header
	words    []string
	budget   atomic.Int64 // requests left; meaningless when unlimited
	limited  bool
	exceeded atomic.Bool

	mu    sync.Mutex
	known map[string]bool          // endpoint keys already captured, queued or fetched
	soft  map[string]*softNotFound // directory → its "not found" response
	found []foundPage
}

type softNotFound struct {
	once   sync.Once
	ok     bool // the baseline request was answered
	status int
	body   string
}

var (
	hrefRe    = regexp.MustCompile(`(?i)\b(?:href|src|action|data-url|formaction)\s*=\s*["']?([^"'\s<>]+)`)
	jsRouteRe = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-./:{}\\[\\]]{1,200}|https?://[A-Za-z0-9.\\-:]+/[A-Za-z0-9_\\-./:{}\\[\\]]{0,200})[\"'`?]")
	paramSeg  = regexp.MustCompile(`^(?::\w+|\{\w+\}|\[\w+\])$`)
	robotsRe  = regexp.MustCompile(`(?im)^\s*(?:dis)?allow\s*:\s*(\S+)`)
	siteMapRe = regexp.MustCompile(`(?im)^\s*sitemap\s*:\s*(\S+)`)
	locRe     = regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
)

// discover finds pages on origin that the capture doesn't have. Notes report limits hit.
func (p *prober) discover(ctx context.Context, sess *store.Session, origin string, set DiscoverySettings) ([]foundPage, []string, error) {
	srcs := set.sources()
	if len(srcs) == 0 || !p.allowed("GET", origin+"/") {
		return nil, nil, nil
	}
	ou, err := url.Parse(origin)
	if err != nil {
		return nil, nil, err
	}
	d := &discoverer{p: p, set: set, origin: ou, known: map[string]bool{}, soft: map[string]*softNotFound{}}
	if n := set.maxRequests(); n > 0 {
		d.limited = true
		d.budget.Store(int64(n))
	}
	var notes []string
	if slices.Contains(srcs, "wordlist") {
		d.words = parseWordlist(builtinWordlist)
		if set.Wordlist != "" {
			b, err := os.ReadFile(set.Wordlist)
			if err != nil {
				notes = append(notes, "discovery wordlist "+set.Wordlist+" could not be read: "+err.Error())
			} else {
				d.words = appendNew(d.words, parseWordlist(string(b))...)
			}
		}
	}

	// Seeds: what the capture already holds for this origin, and the links and routes in it.
	var next []candidate
	dirs := map[string]bool{"/": true}
	authTries, seedPages := 0, 0
	for _, su := range sess.List(store.Filter{}) {
		u, err := url.Parse(su.URL)
		if err != nil || u.Scheme != ou.Scheme || u.Host != ou.Host || slices.Contains(su.Tags, "probe") {
			continue
		}
		d.known[pageKey(u)] = true
		for dir := path.Dir(u.Path); dir != "/" && dir != "."; dir = path.Dir(dir) {
			dirs[dir+"/"] = true
		}
		if d.auth == nil && authTries < 50 { // captured credentials, unless a profile is set (below)
			authTries++
			d.auth = authOf(su, sess)
		}
		ct := mediaType(su.ContentType)
		if su.Status == 200 && seedPages < maxSeedPages && (strings.Contains(ct, "html") || strings.Contains(ct, "javascript")) {
			seedPages++
			if ex, err := sess.Exchange(su.ID); err == nil {
				next = append(next, d.extract(u, ct, bodyText(&ex.Response.Message))...)
			}
		}
	}
	if hs := p.schemaAuth(); hs != nil {
		d.auth = nil
		for k, v := range hs {
			d.auth = append(d.auth, capture.Header{Name: k, Value: v})
		}
	}
	if slices.Contains(srcs, "robots") {
		cands, err := d.robots(ctx)
		if err != nil {
			return d.found, notes, err
		}
		next = append(next, cands...)
	}
	if len(d.words) > 0 {
		next = append(next, d.guesses(dirs)...)
	}

	for level := 1; level <= set.depth() && len(next) > 0; level++ {
		results, err := d.fetchAll(ctx, next)
		if err != nil {
			return d.found, notes, err
		}
		next = nil
		newDirs := map[string]bool{}
		for _, r := range results {
			u, _ := url.Parse(r.cand.url)
			ct := mediaType(header(r.res.Headers, "Content-Type"))
			if r.res.Status == 200 {
				next = append(next, d.extract(u, ct, r.res.Body)...)
			}
			if loc := header(r.res.Headers, "Location"); r.res.Status >= 300 && r.res.Status < 400 && loc != "" {
				if lu, err := u.Parse(loc); err == nil {
					next = append(next, candidate{url: lu.String(), how: "redirect from " + u.Path})
				}
			}
			if r.cand.dir || strings.HasSuffix(u.Path, "/") {
				newDirs[strings.TrimSuffix(u.Path, "/")+"/"] = true
			}
		}
		if len(d.words) > 0 {
			next = append(next, d.guesses(newDirs)...)
		}
	}
	if d.exceeded.Load() {
		notes = append(notes, fmt.Sprintf("discovery on %s stopped at the limit of %d requests (security.active.discovery.maxRequests)", origin, set.maxRequests()))
	}
	sort.Slice(d.found, func(i, j int) bool { return d.found[i].url < d.found[j].url })
	return d.found, notes, ctx.Err()
}

// pageKey identifies a page for discovery: /admin and /admin/ are one page.
func pageKey(u *url.URL) string {
	c := *u
	if c.Path != "/" {
		c.Path = strings.TrimSuffix(c.Path, "/")
	}
	return endpointKey("GET", &c)
}

// authOf returns the credential headers of a captured request.
func authOf(su capture.Summary, sess *store.Session) []capture.Header {
	ex, err := sess.Exchange(su.ID)
	if err != nil {
		return nil
	}
	var out []capture.Header
	for _, h := range ex.Request.Headers {
		if slices.ContainsFunc(authHeaders, func(a string) bool { return strings.EqualFold(a, h.Name) }) {
			out = append(out, h)
		}
	}
	return out
}

// extract pulls same-origin links (HTML) or routes (JavaScript) out of a response body.
func (d *discoverer) extract(base *url.URL, ct, body string) []candidate {
	srcs := d.set.sources()
	var out []candidate
	add := func(raw, how string) {
		u, err := base.Parse(raw)
		if err != nil || u.Scheme != d.origin.Scheme || u.Host != d.origin.Host {
			return
		}
		u.Fragment = ""
		out = append(out, candidate{url: u.String(), how: how + " in " + base.Path})
	}
	switch {
	case strings.Contains(ct, "html") && slices.Contains(srcs, "links"):
		for _, m := range hrefRe.FindAllStringSubmatch(body, 2000) {
			if l := strings.ToLower(m[1]); !strings.HasPrefix(l, "javascript:") && !strings.HasPrefix(l, "mailto:") && !strings.HasPrefix(l, "data:") && !strings.HasPrefix(l, "#") {
				add(m[1], "link")
			}
		}
	case strings.Contains(ct, "javascript") && slices.Contains(srcs, "js"):
		for _, m := range jsRouteRe.FindAllStringSubmatch(body[:min(len(body), maxRetireBody)], 2000) {
			r := m[1]
			if strings.HasPrefix(r, "//") || strings.Contains(r, "${") {
				continue
			}
			segs := strings.Split(r, "/")
			for i, s := range segs {
				if paramSeg.MatchString(s) { // router parameters: /users/:id → /users/1
					segs[i] = "1"
				}
			}
			add(strings.Join(segs, "/"), "JavaScript route")
		}
	}
	return out
}

// guesses appends every wordlist entry to each directory.
func (d *discoverer) guesses(dirs map[string]bool) []candidate {
	keys := make([]string, 0, len(dirs))
	for k := range dirs {
		keys = append(keys, k)
	}
	sort.Strings(keys) // shallow directories first, so a request limit spends on them
	sort.SliceStable(keys, func(i, j int) bool { return strings.Count(keys[i], "/") < strings.Count(keys[j], "/") })
	var out []candidate
	for _, dir := range keys {
		for _, w := range d.words {
			u := *d.origin
			u.Path = dir + w
			out = append(out, candidate{url: u.String(), how: "wordlist", dir: strings.HasSuffix(w, "/") || !strings.Contains(path.Base(w), ".")})
		}
	}
	return out
}

func (d *discoverer) robots(ctx context.Context) ([]candidate, error) {
	var out []candidate
	sitemaps := []string{d.origin.String() + "/sitemap.xml"}
	if r, ok, err := d.get(ctx, d.origin.String()+"/robots.txt"); err != nil {
		return nil, err
	} else if ok && r.Status == 200 {
		for _, m := range robotsRe.FindAllStringSubmatch(r.Body, 500) {
			p := strings.SplitN(strings.SplitN(m[1], "*", 2)[0], "$", 2)[0]
			if strings.HasPrefix(p, "/") && p != "/" {
				u := *d.origin
				u.Path = p
				out = append(out, candidate{url: u.String(), how: "robots.txt"})
			}
		}
		for _, m := range siteMapRe.FindAllStringSubmatch(r.Body, 20) {
			if su, err := d.origin.Parse(m[1]); err == nil { // may be relative
				sitemaps = appendNew(sitemaps, su.String())
			}
		}
	}
	for i := 0; i < len(sitemaps) && i < 20; i++ { // sitemap indexes list more sitemaps
		r, ok, err := d.get(ctx, sitemaps[i])
		if err != nil {
			return out, err
		}
		if !ok || r.Status != 200 {
			continue
		}
		for _, m := range locRe.FindAllStringSubmatch(r.Body, 5000) {
			lu, err := d.origin.Parse(m[1])
			if err != nil {
				continue
			}
			if strings.HasSuffix(strings.ToLower(lu.Path), ".xml") {
				sitemaps = appendNew(sitemaps, lu.String())
			} else {
				out = append(out, candidate{url: lu.String(), how: "sitemap"})
			}
		}
	}
	return out, nil
}

// get sends one discovery GET, counting it against the host's budget. ok is false when the
// URL is outside the targets or the budget is spent.
func (d *discoverer) get(ctx context.Context, rawURL string) (repeater.Result, bool, error) {
	if d.limited && d.budget.Add(-1) < 0 {
		d.exceeded.Store(true)
		return repeater.Result{}, false, nil
	}
	r, err := d.p.do(ctx, repeater.Request{Method: "GET", URL: rawURL, Headers: d.auth}, "discovery")
	if err == errSkip {
		return r, false, nil
	}
	if err == nil && d.set.DelayMs > 0 {
		err = sleepCtx(ctx, msDuration(d.set.DelayMs))
	}
	return r, err == nil && r.Error == "", err
}

type fetched struct {
	cand candidate
	res  repeater.Result
}

// fetchAll requests new candidates with parallel workers and keeps the pages that exist.
func (d *discoverer) fetchAll(ctx context.Context, cands []candidate) ([]fetched, error) {
	var todo []candidate
	d.mu.Lock()
	for _, c := range cands {
		u, err := url.Parse(c.url)
		if err != nil || staticExt[strings.ToLower(path.Ext(u.Path))] || destructive(u) {
			continue
		}
		if k := pageKey(u); !d.known[k] {
			d.known[k] = true
			todo = append(todo, c)
		}
	}
	d.mu.Unlock()

	jobs := make(chan candidate)
	var (
		out     []fetched
		outMu   sync.Mutex
		firstEr error
		wg      sync.WaitGroup
	)
	for range min(d.set.concurrency(), max(len(todo), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				r, ok, err := d.get(ctx, c.url)
				if err != nil {
					outMu.Lock()
					if firstEr == nil {
						firstEr = err
					}
					outMu.Unlock()
					continue
				}
				if !ok || !d.exists(ctx, c.url, r) {
					continue
				}
				outMu.Lock()
				out = append(out, fetched{c, r})
				outMu.Unlock()
				d.mu.Lock()
				d.found = append(d.found, foundPage{url: c.url, how: c.how, ex: resultExchange(repeater.Request{Method: "GET", URL: c.url, Headers: d.auth}, r)})
				d.mu.Unlock()
			}
		}()
	}
	for _, c := range todo {
		outMu.Lock()
		stop := firstEr != nil
		outMu.Unlock()
		if stop || ctx.Err() != nil {
			break
		}
		jobs <- c
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].cand.url < out[j].cand.url })
	return out, firstEr
}

// exists decides whether a response is a real page: not an error status, and not the
// directory's "not found" page (single-page apps and catch-all routes answer 200 to everything).
func (d *discoverer) exists(ctx context.Context, rawURL string, r repeater.Result) bool {
	switch {
	case r.Status == 0, r.Status == 404, r.Status == 410, r.Status == 400, r.Status == 405, r.Status == 429, r.Status >= 500:
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	dir := path.Dir(strings.TrimSuffix(u.Path, "/"))
	d.mu.Lock()
	nf := d.soft[dir]
	if nf == nil {
		nf = &softNotFound{}
		d.soft[dir] = nf
	}
	d.mu.Unlock()
	nf.once.Do(func() {
		probe := *d.origin
		probe.Path = strings.TrimSuffix(dir, "/") + "/psx-nf-" + randHex(6)
		if res, ok, _ := d.get(ctx, probe.String()); ok {
			nf.ok, nf.status, nf.body = true, res.Status, res.Body
		}
	})
	if !nf.ok {
		return false // no baseline (request limit, error): can't tell a page from a catch-all answer
	}
	if nf.status == r.Status && (nf.status >= 300 && nf.status < 400 || similar(nf.body, r.Body)) {
		return false // same answer as for a path that can't exist
	}
	return true
}

// ---------- results ----------

// foundOps turns discovered pages into probe operations, and the discovery findings.
func foundOps(pages []foundPage) (ops []apiOp, exs []*capture.Exchange, fss [][]Finding) {
	for _, pg := range pages {
		fs := []Finding{{Rule: "active-discovered-page", Where: pg.how, Evidence: describe(repeater.Request{Method: "GET", URL: pg.url},
			repeater.Result{Status: pg.ex.Response.Status, Body: string(pg.ex.Response.Body)}) + "\nfound via " + pg.how}}
		for _, f := range Check(pg.ex) { // passive rules on the discovered response
			f.Where = strings.TrimSpace(f.Where + " " + probeWhere)
			fs = append(fs, f)
		}
		exs, fss = append(exs, pg.ex), append(fss, fs)
		ops = append(ops, apiOp{method: "GET", url: pg.url, headers: pg.ex.Request.Headers})
	}
	return ops, exs, fss
}
