// Package analytics aggregates captured traffic into domain, parameter,
// site tree and MIME statistics.
package analytics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"proxyscope/internal/capture"
)

const (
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
	// Refs and Dead count referenced URLs at or below this node that were not captured, and that
	// don't exist. State is the node's own link state, "" when no link needs attention.
	Refs  int    `json:"refs,omitempty"`
	Dead  int    `json:"dead,omitempty"`
	State string `json:"state,omitempty"`
	kids  map[string]*Node
}

type Report struct {
	// Domains always covers all given exchanges so the UI can offer them as scopes.
	Domains    []Domain `json:"domains"`
	Total      int      `json:"total"` // exchanges inside the domain scope
	GetParams  []Param  `json:"getParams"`
	PostParams []Param  `json:"postParams"`
	Mime       []Mime   `json:"mime"`
	Tree       []*Node  `json:"tree"`
	// Tech is passively fingerprinted from requests and responses.
	Tech  []HostTech `json:"tech"`
	Links Links      `json:"links"`
	// Pending exchanges are not indexed yet: body parameters, technologies and links don't cover them.
	Pending int `json:"pending"`
}

// Build aggregates items using the facts extracted from each exchange. domain, when set, limits
// everything except Domains to that host and its subdomains. all is the whole session: it decides
// which referenced URLs were captured, whatever items is filtered to. inScope, when set, tells which
// URLs belong to the user's scope; otherwise links to captured hosts are listed.
func Build(items, all []capture.Summary, domain string, inScope func(rawURL string) bool, facts map[uint64]*Facts, checks map[string]Check) Report {
	domain = strings.ToLower(strings.TrimSpace(domain))
	inDomain := func(host string) bool {
		return domain == "" || host == domain || strings.HasSuffix(host, "."+domain)
	}
	doms := map[string]map[string]int{}
	get, post := map[string]*Param{}, map[string]*Param{}
	mimes := map[string]*Mime{}
	root := &Node{}
	links := linkFinder{targets: map[string]*linkTarget{}}
	fp := fingerprinter{inScope: map[string]bool{}}
	r := Report{Domains: []Domain{}, Mime: []Mime{}}

	for i := range items {
		su := &items[i]
		host := hostname(su.Host)
		if host == "" {
			continue
		}
		reg := Registrable(host)
		if doms[reg] == nil {
			doms[reg] = map[string]int{}
		}
		doms[reg][host]++
		f := facts[su.ID]
		if f != nil {
			links.add(su, f.Refs) // pages on other domains may link into this one
		}
		if !inDomain(host) {
			continue
		}
		r.Total++
		if f == nil {
			r.Pending++
		}
		if su.Kind == "tunnel" {
			continue
		}
		path, query, _ := strings.Cut(su.Path, "?")
		// Raw (still-encoded) pairs, so the UI can search the captured URL text for them.
		for _, kv := range strings.Split(query, "&") {
			if kv != "" {
				k, v, _ := strings.Cut(kv, "=")
				add(get, k, v, 1)
			}
		}
		if f != nil {
			for _, p := range f.Params {
				add(post, p.K, p.V, p.N)
			}
		}
		addPath(root, host, path)
		if su.Status > 0 {
			fp.inScope[host] = true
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
	}
	// Newest first, so evidence points at recent traffic.
	for i := len(items) - 1; i >= 0; i-- {
		if f, host := facts[items[i].ID], hostname(items[i].Host); f != nil && fp.inScope[host] && items[i].Status > 0 {
			fp.add(host, f)
		}
	}
	r.Tech = fp.report()

	captured := map[string]bool{}
	for i := range all {
		captured[hostname(all[i].Host)] = true
	}
	r.Links = links.report(root, inDomain, func(host, rawURL string) bool {
		if inScope != nil {
			return inScope(rawURL)
		}
		return captured[host]
	}, newCapturedStatus(all), checks)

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

// clip shortens a long parameter value, keeping it valid UTF-8.
func clip(v string) string {
	if len(v) <= maxValueLen {
		return v
	}
	cut := maxValueLen
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + "…"
}

func add(m map[string]*Param, k, v string, n int) {
	p := m[k]
	if p == nil {
		p = &Param{Name: k, vals: map[string]int{}}
		m[k] = p
	}
	p.Count += n
	v = clip(v)
	if _, ok := p.vals[v]; ok || len(p.vals) < maxDistinct {
		p.vals[v] += n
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

// BodyParams emits the parameters of a urlencoded, multipart or JSON body.
func BodyParams(m *capture.Message, emit func(k, v string)) {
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
