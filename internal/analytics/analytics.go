// Package analytics aggregates captured traffic into domain, parameter,
// site tree and MIME statistics.
package analytics

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"proxyscope/internal/capture"
)

const (
	// DefaultScan is the scan limit when the caller does not choose one: at most this many
	// request bodies and this many responses (for fingerprinting) are read from disk.
	DefaultScan  = 3000
	topValues    = 20
	maxValueLen  = 200
	maxDistinct  = 1000 // distinct values tracked per parameter
	maxJSONDepth = 32
)

type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Domain struct {
	Name  string  `json:"name"`
	Count int     `json:"count"`
	Hosts []Count `json:"hosts"`
}

type Param struct {
	Name     string  `json:"name"`
	Count    int     `json:"count"`
	Distinct int     `json:"distinct"` // capped at maxDistinct
	Values   []Count `json:"values"`
	vals     map[string]int
}

type Mime struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
	Bytes int64  `json:"bytes"`
}

type Node struct {
	Name     string  `json:"name"`
	Count    int     `json:"count"`
	Children []*Node `json:"children,omitempty"`
	kids     map[string]*Node
}

type Report struct {
	// Domains always covers all given exchanges so the UI can offer them as scopes.
	Domains     []Domain `json:"domains"`
	Total       int      `json:"total"` // exchanges inside the domain scope
	GetParams   []Param  `json:"getParams"`
	PostParams  []Param  `json:"postParams"`
	BodyScanned int      `json:"bodyScanned"`
	BodySkipped int      `json:"bodySkipped"` // request bodies over the scan limit
	Mime        []Mime   `json:"mime"`
	Tree        []*Node  `json:"tree"`
	// Tech is passively fingerprinted from a sample of recent responses per host.
	Tech        []HostTech `json:"tech"`
	TechScanned int        `json:"techScanned"`
	TechSkipped int        `json:"techSkipped"` // responses not fingerprinted because of the scan limit
	Limit       int        `json:"limit"`       // scan limit used; 0 = everything
	GeneratedAt int64      `json:"generatedAt"` // unix millis
	Cached      bool       `json:"cached"`      // set by the API when served from its cache
}

// Build aggregates items. domain, when set, limits everything except
// Domains to that host and its subdomains. limit caps how many request bodies and how
// many responses are read (0 = all). load reads a full exchange.
// Scanning stops early when ctx is cancelled.
func Build(ctx context.Context, items []capture.Summary, domain string, limit int, load func(uint64) (*capture.Exchange, error)) Report {
	domain = strings.ToLower(strings.TrimSpace(domain))
	doms := map[string]map[string]int{}
	get, post := map[string]*Param{}, map[string]*Param{}
	mimes := map[string]*Mime{}
	root := &Node{}
	var withBody []uint64
	type sample struct{ html, other, auth []uint64 }
	samples := map[string]*sample{}
	r := Report{Domains: []Domain{}, Mime: []Mime{}, Limit: limit, GeneratedAt: time.Now().UnixMilli()}

	for _, su := range items {
		host := hostname(su.Host)
		if host == "" {
			continue
		}
		reg := Registrable(host)
		if doms[reg] == nil {
			doms[reg] = map[string]int{}
		}
		doms[reg][host]++
		if domain != "" && host != domain && !strings.HasSuffix(host, "."+domain) {
			continue
		}
		r.Total++
		if su.Kind == "tunnel" {
			continue
		}
		path, query, _ := strings.Cut(su.Path, "?")
		// Raw (still-encoded) pairs, so the UI can search the captured URL text for them.
		for _, kv := range strings.Split(query, "&") {
			if kv != "" {
				k, v, _ := strings.Cut(kv, "=")
				add(get, k, v)
			}
		}
		addPath(root, host, path)
		if su.Status > 0 {
			s := samples[host]
			if s == nil {
				s = &sample{}
				samples[host] = s
			}
			if authPathRe.MatchString(path) {
				s.auth = append(s.auth, su.ID)
			} else if strings.Contains(strings.ToLower(su.ContentType), "html") {
				s.html = append(s.html, su.ID)
			} else {
				s.other = append(s.other, su.ID)
			}
			t := strings.ToLower(su.ContentType)
			if t == "" {
				t = "(none)"
			}
			m := mimes[t]
			if m == nil {
				m = &Mime{Type: t}
				mimes[t] = m
			}
			m.Count++
			m.Bytes += su.RespSize
		}
		if su.ReqSize > 0 {
			withBody = append(withBody, su.ID)
		}
	}

	// Most recent bodies first matter most; keep the tail when over the cap.
	if n := len(withBody) - limit; limit > 0 && n > 0 {
		r.BodySkipped = n
		withBody = withBody[n:]
	}
	for _, id := range withBody {
		if ctx.Err() != nil {
			break
		}
		ex, err := load(id)
		if err != nil {
			continue
		}
		r.BodyScanned++
		bodyParams(&ex.Request.Message, func(k, v string) { add(post, k, v) })
	}

	fp := fingerprinter{inScope: map[string]bool{}}
	hosts := make([]string, 0, len(samples))
	queues := map[string][]uint64{}
	for h, s := range samples {
		hosts = append(hosts, h)
		fp.inScope[h] = true
		// Auth-looking first, then HTML, then the rest; newest first within each.
		queues[h] = slices.Concat(newestFirst(s.auth), newestFirst(s.html), newestFirst(s.other))
	}
	sort.Strings(hosts)
	// Round-robin over hosts so a small limit still covers every host.
	for round := 0; ctx.Err() == nil; round++ {
		more := false
		for _, host := range hosts {
			q := queues[host]
			if round >= len(q) {
				continue
			}
			more = true
			if ctx.Err() != nil {
				break
			}
			if limit > 0 && r.TechScanned >= limit {
				r.TechSkipped++
				continue
			}
			r.TechScanned++
			if ex, err := load(q[round]); err == nil {
				fp.scan(host, ex)
			}
		}
		if !more {
			break
		}
	}
	r.Tech = fp.report()

	for reg, hosts := range doms {
		d := Domain{Name: reg}
		for h, n := range hosts {
			d.Count += n
			d.Hosts = append(d.Hosts, Count{h, n})
		}
		sortCounts(d.Hosts)
		r.Domains = append(r.Domains, d)
	}
	sort.Slice(r.Domains, func(i, j int) bool {
		a, b := r.Domains[i], r.Domains[j]
		return a.Count > b.Count || a.Count == b.Count && a.Name < b.Name
	})
	r.GetParams, r.PostParams = params(get), params(post)
	for _, m := range mimes {
		r.Mime = append(r.Mime, *m)
	}
	sort.Slice(r.Mime, func(i, j int) bool {
		a, b := r.Mime[i], r.Mime[j]
		return a.Count > b.Count || a.Count == b.Count && a.Type < b.Type
	})
	finish(root)
	r.Tree = append([]*Node{}, root.Children...) // never null in JSON
	return r
}

func newestFirst(ids []uint64) []uint64 {
	out := slices.Clone(ids)
	slices.Reverse(out)
	return out
}

func hostname(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

// Registrable guesses the registrable domain (example.com, example.co.uk).
// shortcut: heuristic, not the public suffix list; misgroups e.g. github.io
// tenants. Upgrade to golang.org/x/net/publicsuffix if that matters.
func Registrable(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	l := strings.Split(host, ".")
	n := 2
	// Two-letter ccTLD with a short second level: co.uk, com.au, gov.br.
	if len(l) >= 3 && len(l[len(l)-1]) == 2 && len(l[len(l)-2]) <= 3 {
		n = 3
	}
	if len(l) <= n {
		return host
	}
	return strings.Join(l[len(l)-n:], ".")
}

func add(m map[string]*Param, k, v string) {
	p := m[k]
	if p == nil {
		p = &Param{Name: k, vals: map[string]int{}}
		m[k] = p
	}
	p.Count++
	if len(v) > maxValueLen {
		cut := maxValueLen
		for cut > 0 && !utf8.RuneStart(v[cut]) {
			cut--
		}
		v = v[:cut] + "…"
	}
	if _, ok := p.vals[v]; ok || len(p.vals) < maxDistinct {
		p.vals[v]++
	}
}

func params(m map[string]*Param) []Param {
	out := make([]Param, 0, len(m))
	for _, p := range m {
		p.Distinct = len(p.vals)
		for v, n := range p.vals {
			p.Values = append(p.Values, Count{v, n})
		}
		sortCounts(p.Values)
		if len(p.Values) > topValues {
			p.Values = p.Values[:topValues]
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Count > out[j].Count || out[i].Count == out[j].Count && out[i].Name < out[j].Name
	})
	return out
}

func sortCounts(c []Count) {
	sort.Slice(c, func(i, j int) bool {
		return c[i].Count > c[j].Count || c[i].Count == c[j].Count && c[i].Name < c[j].Name
	})
}

func addPath(root *Node, host, path string) {
	n := child(root, host)
	n.Count++
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "" {
			continue
		}
		n = child(n, seg)
		n.Count++
	}
}

func child(n *Node, name string) *Node {
	if n.kids == nil {
		n.kids = map[string]*Node{}
	}
	c := n.kids[name]
	if c == nil {
		c = &Node{Name: name}
		n.kids[name] = c
	}
	return c
}

func finish(n *Node) {
	for _, c := range n.kids {
		finish(c)
		n.Children = append(n.Children, c)
	}
	sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].Name < n.Children[j].Name })
}

// bodyParams emits the parameters of a urlencoded, multipart or JSON body.
func bodyParams(m *capture.Message, emit func(k, v string)) {
	body, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding"))
	if err != nil || len(body) == 0 {
		return
	}
	mt, mp, _ := mime.ParseMediaType(capture.Get(m.Headers, "Content-Type"))
	switch {
	case mt == "application/x-www-form-urlencoded":
		q, _ := url.ParseQuery(string(body)) // keep what parsed before an error
		for k, vs := range q {
			for _, v := range vs {
				emit(k, v)
			}
		}
	case strings.HasPrefix(mt, "multipart/") && mp["boundary"] != "":
		mr := multipart.NewReader(bytes.NewReader(body), mp["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				return // EOF, or a truncated capture
			}
			if p.FileName() != "" {
				emit(p.FormName(), "<file: "+p.FileName()+">")
			} else {
				v, _ := io.ReadAll(io.LimitReader(p, maxValueLen+1))
				emit(p.FormName(), string(v))
			}
		}
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		d := json.NewDecoder(bytes.NewReader(body))
		d.UseNumber()
		var v any
		if d.Decode(&v) == nil {
			flatten("", v, 0, emit)
		}
	}
}

// flatten emits JSON leaves as dotted paths; array indices collapse to [].
func flatten(prefix string, v any, depth int, emit func(k, v string)) {
	if depth > maxJSONDepth {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if prefix != "" {
				k = prefix + "." + k
			}
			flatten(k, c, depth+1, emit)
		}
	case []any:
		for _, c := range t {
			flatten(prefix+"[]", c, depth+1, emit)
		}
	case nil:
		emit(prefix, "null")
	default:
		if prefix == "" {
			prefix = "(body)" // top-level scalar
		}
		emit(prefix, fmt.Sprint(t))
	}
}
