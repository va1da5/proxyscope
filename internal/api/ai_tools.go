package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"proxyscope/internal/ai"
	"proxyscope/internal/analytics"
	"proxyscope/internal/artifacts"
	"proxyscope/internal/capture"
	"proxyscope/internal/intercept"
	"proxyscope/internal/repeater"
	"proxyscope/internal/security"
	"proxyscope/internal/store"
)

// This file is what the assistant can do. Results are terse text, not JSON, because every
// character costs the user tokens. Tools that change something go through the API's own handlers,
// so the assistant gets exactly the validation the UI gets.

const (
	aiBodyPreview = 1200
	aiBodyScan    = 2 << 20
)

// schema turns "id:integer* exchange number; part:request|response; names:[]string" into a JSON schema:
// name:type, * = required, then an optional description.
func schema(fields string) json.RawMessage {
	props, required := map[string]any{}, []string{}
	for _, f := range strings.Split(fields, ";") {
		f, desc, _ := strings.Cut(strings.TrimSpace(f), " ")
		if f == "" {
			continue
		}
		name, typ, _ := strings.Cut(f, ":")
		if strings.HasSuffix(typ, "*") {
			typ, required = strings.TrimSuffix(typ, "*"), append(required, name)
		}
		elem, list := strings.CutPrefix(typ, "[]")
		p := map[string]any{"type": elem}
		if elem == "" {
			p["type"] = "string"
		} else if strings.Contains(elem, "|") {
			p = map[string]any{"type": "string", "enum": strings.Split(elem, "|")}
		}
		if list {
			p = map[string]any{"type": "array", "items": p}
		}
		if desc != "" {
			p["description"] = desc
		}
		props[name] = p
	}
	b, _ := json.Marshal(map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false})
	return b
}

type memResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (m *memResponse) Header() http.Header         { return m.header }
func (m *memResponse) Write(b []byte) (int, error) { return m.body.Write(b) }
func (m *memResponse) WriteHeader(status int)      { m.status = status }

// self calls this server's own API.
func (s *Server) self(ctx context.Context, method, path string, body any) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-ProxyScope", "1")
	res := &memResponse{header: http.Header{}, status: http.StatusOK}
	s.Handler().ServeHTTP(res, req)
	out := strings.TrimSpace(res.body.String())
	if res.status >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(res.body.Bytes(), &e) == nil && e.Error != "" {
			out = e.Error
		}
		return "", errors.New(out)
	}
	return out, nil
}

// tool wraps a function taking typed arguments. A misspelled argument is an error: ignored, it would
// give the model an answer to another question.
func tool[A any](run func(ctx context.Context, sid string, a A) (string, error)) func(context.Context, string, json.RawMessage) (string, error) {
	return func(ctx context.Context, sid string, raw json.RawMessage) (string, error) {
		var a A
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&a); err != nil {
			return "", fmt.Errorf("bad arguments: %w", err)
		}
		return run(ctx, sid, a)
	}
}

func (s *Server) redact(text string) string {
	if s.aiSettings().SendSecrets {
		return text
	}
	return ai.Redact(text)
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// bodyFor returns a body as text for the model. Secrets are masked before anything is cut out of it,
// so a cut can't separate a secret from the name it is recognized by.
func (s *Server) bodyFor(m *capture.Message) string {
	b, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding"))
	if err != nil {
		return fmt.Sprintf("(%d bytes that can't be decoded: %v)", len(m.Body), err)
	}
	all := b
	b = b[:min(len(b), aiBodyScan)]
	if m.Truncated || len(b) < len(all) { // may end inside a character
		b = trimPartialRune(b)
	}
	if !utf8.Valid(b) { // the hash tells different files of the same size apart
		return fmt.Sprintf("(%d binary bytes, SHA-256 %.8x)", len(all), sha256.Sum256(all))
	}
	return s.redact(string(b))
}

// bodyNote says when a body is not all there, which the model can't see from its text.
func bodyNote(m *capture.Message) string {
	switch {
	case m.Skipped && m.BodySize > 0:
		return fmt.Sprintf("\n[the body (%d bytes) was not captured because its type is ignored]", m.BodySize)
	case m.Truncated:
		return fmt.Sprintf("\n[only the first %d of %d body bytes were captured]", len(m.Body), m.BodySize)
	case len(m.Body) > aiBodyScan:
		return fmt.Sprintf("\n[only the first %d bytes of the body can be read here]", aiBodyScan)
	}
	return ""
}

// dullHeaders rarely matter and are left out unless a part is requested in full.
var dullHeaders = regexp.MustCompile(`(?i)^(?:accept(?:-.*)?|sec-.*|user-agent|date|etag|expires|last-modified|age|vary|connection|keep-alive|priority|dnt|te|upgrade-insecure-requests|alt-svc|nel|report-to|reporting-endpoints|pragma|content-length|cf-.*|x-request-id|server-timing)$`)

func headerText(hs []capture.Header, all bool) string {
	var b strings.Builder
	for _, h := range hs {
		if all || !dullHeaders.MatchString(h.Name) {
			v := h.Value
			if !all {
				v = clipText(v, 300)
			}
			fmt.Fprintf(&b, "%s: %s\n", h.Name, v)
		}
	}
	return b.String()
}

func preview(body, part string, limit int) string {
	if len(body) <= limit {
		return body
	}
	return clipText(body, limit) + fmt.Sprintf("\n[first %d of %d characters; for more use part=%s with outline, jsonPath, grep or offset]", limit, len(body), part)
}

// exchangeText is the short form of an exchange, with up to limit characters of each body.
func (s *Server) exchangeText(ex *capture.Exchange, sess *store.Session, limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#%d %s %s\n%s", ex.ID, ex.Request.Method, ex.Request.URL, s.redact(headerText(ex.Request.Headers, false)))
	if len(ex.Request.Body) > 0 {
		fmt.Fprintf(&b, "\n%s\n", preview(s.bodyFor(&ex.Request.Message), "request", limit))
	}
	b.WriteString(bodyNote(&ex.Request.Message))
	if ex.HasResponse {
		fmt.Fprintf(&b, "\n→ %d in %d ms\n%s", ex.Response.Status, ex.Timing.Completed.Milliseconds(), s.redact(headerText(ex.Response.Headers, false)))
		if len(ex.Response.Body) > 0 {
			fmt.Fprintf(&b, "\n%s\n", preview(s.bodyFor(&ex.Response.Message), "response", limit))
		}
		b.WriteString(bodyNote(&ex.Response.Message))
	}
	if ex.Error != "" {
		fmt.Fprintf(&b, "error: %s\n", ex.Error)
	}
	if m, ok := sess.Mark(ex.ID); ok {
		fmt.Fprintf(&b, "highlight: %s %s\n", m.Color, m.Note)
	}
	return b.String()
}

type getExchangeArgs struct {
	ID                                     uint64
	Session, Part, Section, JSONPath, Grep string
	Outline                                bool
	Context                                *int
	Offset, Limit                          int
}

func (s *Server) aiGetExchange(_ context.Context, sid string, a getExchangeArgs) (string, error) {
	if a.Session != "" {
		sid = a.Session
	}
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	ex, err := sess.Exchange(a.ID)
	if err != nil {
		return "", fmt.Errorf("exchange #%d: %w", a.ID, err)
	}
	if a.Section != "" && a.Section != "headers" && a.Section != "body" {
		return "", fmt.Errorf("unknown section %q", a.Section)
	}
	if a.Outline || a.JSONPath != "" {
		a.Section = "body"
	}
	if a.Part == "" && a.Section != "" {
		a.Part = "response"
	}
	message := func(m *capture.Message) string {
		switch a.Section {
		case "headers":
			return s.redact(headerText(m.Headers, true))
		case "body":
			return s.bodyFor(m)
		}
		return s.redact(headerText(m.Headers, true)) + "\n" + s.bodyFor(m)
	}
	var text, note string
	switch a.Part {
	case "", "summary":
		if a.Grep == "" {
			return s.exchangeText(ex, sess, limitOr(a.Limit, aiBodyPreview, aiPage/2)), nil
		}
		text = message(&ex.Request.Message) + "\n" + message(&ex.Response.Message)
		note = bodyNote(&ex.Request.Message) + bodyNote(&ex.Response.Message)
	case "request":
		text, note = message(&ex.Request.Message), bodyNote(&ex.Request.Message)
	case "response":
		text, note = message(&ex.Response.Message), bodyNote(&ex.Response.Message)
	case "frames":
		fs, err := sess.Frames(a.ID)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		for _, f := range fs {
			dir := ">"
			if f.Dir == capture.DirServerToClient {
				dir = "<"
			}
			if utf8.Valid(f.Payload) {
				fmt.Fprintf(&b, "%s %s\n", dir, f.Payload)
			} else {
				fmt.Fprintf(&b, "%s (%d binary bytes)\n", dir, len(f.Payload))
			}
		}
		text = s.redact(b.String())
	default:
		return "", fmt.Errorf("unknown part %q", a.Part)
	}
	if a.Outline || a.JSONPath != "" {
		v, err := parseJSON(text)
		if err == nil {
			v, err = jsonPick(v, a.JSONPath)
		}
		if err != nil {
			return "", err
		}
		if text = jsonText(v); a.Outline {
			text = jsonOutline(v, 6)
		}
	}
	if a.Grep != "" {
		around := 120
		if a.Context != nil {
			around = min(max(*a.Context, 0), 1000)
		}
		out, err := grepText(text, a.Grep, around, a.Offset, limitOr(a.Limit, 10, 100))
		return out + note, err
	}
	return pageText(text, a.Offset, limitOr(a.Limit, 4000, aiPage)) + note, nil
}

type compareArgs struct {
	A, B          uint64
	Part, Session string
	Offset, Limit int
}

// aiCompare lists what differs between two exchanges, which costs far less than reading both.
func (s *Server) aiCompare(_ context.Context, sid string, a compareArgs) (string, error) {
	if a.Session != "" {
		sid = a.Session
	}
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	var facts, headers [2]map[string]string
	var bodies [2]string
	notes := ""
	for i, id := range []uint64{a.A, a.B} {
		ex, err := sess.Exchange(id)
		if err != nil {
			return "", fmt.Errorf("exchange #%d: %w", id, err)
		}
		m := &ex.Response.Message
		facts[i] = map[string]string{"status": fmt.Sprint(ex.Response.Status), "body bytes": fmt.Sprint(m.BodySize)}
		if a.Part == "request" {
			m = &ex.Request.Message
			facts[i] = map[string]string{"method": ex.Request.Method, "url": ex.Request.URL}
		} else if a.Part != "" && a.Part != "response" {
			return "", fmt.Errorf("unknown part %q", a.Part)
		}
		headers[i] = map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(s.redact(headerText(m.Headers, true))), "\n") {
			if name, v, ok := strings.Cut(line, ": "); ok && !dullHeaders.MatchString(name) {
				name = strings.ToLower(name)
				headers[i][name] = strings.TrimPrefix(headers[i][name]+", "+v, ", ")
			}
		}
		bodies[i] = s.bodyFor(m)
		if n := bodyNote(m); n != "" {
			notes += fmt.Sprintf("\n#%d: %s", id, strings.TrimSpace(n))
		}
	}
	lines := append(diffValues("", facts[0], facts[1]), diffValues("header", headers[0], headers[1])...)
	lines = append(lines, diffBodies(bodies[0], bodies[1])...)
	out := "no differences"
	if len(lines) > 0 {
		out = pageRows(len(lines), a.Offset, limitOr(a.Limit, 50, 200), func(i int) string { return strings.TrimSpace(lines[i]) })
	}
	out += notes
	if !s.aiSettings().SendSecrets {
		out += "\n(differences between masked secrets and in routine headers such as Date are not shown)"
	}
	return out, nil
}

type searchArgs struct {
	Session, Q, Host, Method, Status, Type, Highlight string
	Regex, Body, InScope                              bool
	Before, After                                     uint64
	SinceMinutes, MinMs, MinBytes                     int64
	Sort, GroupBy                                     string
	Fields                                            []string
	Offset, Limit                                     int
}

// searchFields are the columns search_traffic can return.
var searchFields = map[string]func(*capture.Summary) string{
	"time":      func(su *capture.Summary) string { return time.UnixMilli(su.StartedAt).Format("01-02 15:04:05.000") },
	"method":    func(su *capture.Summary) string { return su.Method },
	"status":    summaryStatus,
	"url":       func(su *capture.Summary) string { return clipText(su.URL, 300) },
	"host":      func(su *capture.Summary) string { return su.Host },
	"path":      func(su *capture.Summary) string { return clipText(su.Path, 300) },
	"type":      func(su *capture.Summary) string { return su.ContentType },
	"bytes":     func(su *capture.Summary) string { return fmt.Sprint(su.RespSize) },
	"reqBytes":  func(su *capture.Summary) string { return fmt.Sprint(su.ReqSize) },
	"ms":        func(su *capture.Summary) string { return fmt.Sprint(su.DurationUs / 1000) },
	"tags":      func(su *capture.Summary) string { return strings.Join(su.Tags, ",") },
	"error":     func(su *capture.Summary) string { return su.Error },
	"highlight": func(su *capture.Summary) string { return su.Highlight },
	"note":      func(su *capture.Summary) string { return clipText(su.Note, 300) },
}

func summaryStatus(su *capture.Summary) string {
	if su.Error != "" {
		return "ERR"
	}
	return fmt.Sprint(su.Status)
}

func (s *Server) aiSearch(_ context.Context, sid string, a searchArgs) (string, error) {
	if a.Session != "" {
		sid = a.Session
	}
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	f := store.Filter{Text: a.Q, Regex: a.Regex, Body: a.Body, Host: a.Host, Method: a.Method, Status: a.Status, Type: a.Type, Highlight: a.Highlight}
	exact := 0
	if n, err := strconv.Atoi(a.Status); err == nil && n >= 100 && n <= 599 {
		exact, f.Status = n, ""
	} else if a.Status != "" && !slices.Contains([]string{"1xx", "2xx", "3xx", "4xx", "5xx", "error"}, a.Status) {
		return "", fmt.Errorf("unknown status %q: use a code such as 404, a class such as 4xx, or error", a.Status)
	}
	if a.InScope && s.Rules.ScopeActive() {
		f.InScope = s.Rules.SummaryInScope
	}
	if err := f.Compile(); err != nil {
		return "", err
	}
	since := int64(0)
	if a.SinceMinutes > 0 {
		since = time.Now().Add(-time.Duration(a.SinceMinutes) * time.Minute).UnixMilli()
	}
	items := slices.DeleteFunc(sess.List(f), func(su capture.Summary) bool {
		return exact != 0 && su.Status != exact || a.Before > 0 && su.ID >= a.Before || su.ID <= a.After && a.After > 0 ||
			su.StartedAt < since || su.DurationUs < a.MinMs*1000 || su.RespSize < a.MinBytes
	})
	if a.GroupBy != "" {
		return groupTraffic(items, a.GroupBy, a.Offset, a.Limit)
	}
	if a.Sort != "oldest" {
		slices.Reverse(items) // newest first, also among equals
	}
	switch a.Sort {
	case "", "newest", "oldest":
	case "slowest":
		slices.SortStableFunc(items, func(x, y capture.Summary) int { return cmp.Compare(y.DurationUs, x.DurationUs) })
	case "largest":
		slices.SortStableFunc(items, func(x, y capture.Summary) int { return cmp.Compare(y.RespSize, x.RespSize) })
	default:
		return "", fmt.Errorf("unknown sort %q", a.Sort)
	}
	if len(items) == 0 {
		return "no matches", nil
	}
	if len(a.Fields) == 0 {
		a.Fields = []string{"method", "status", "url", "type", "bytes", "ms", "tags"}
	}
	for _, name := range a.Fields {
		if searchFields[name] == nil {
			return "", fmt.Errorf("unknown field %q; there are: %s", name, strings.Join(slices.Sorted(maps.Keys(searchFields)), ", "))
		}
	}
	return "id\t" + strings.Join(a.Fields, "\t") + "\n" + pageRows(len(items), a.Offset, limitOr(a.Limit, 25, 200), func(i int) string {
		row := fmt.Sprintf("#%d", items[i].ID)
		for _, name := range a.Fields {
			row += "\t" + searchFields[name](&items[i])
		}
		return row
	}), nil
}

// groupTraffic counts exchanges by one property, the most frequent first.
func groupTraffic(items []capture.Summary, by string, offset, limit int) (string, error) {
	key := map[string]func(*capture.Summary) string{
		"host": searchFields["host"], "method": searchFields["method"], "status": summaryStatus, "type": searchFields["type"],
		"endpoint": func(su *capture.Summary) string {
			p, _, _ := strings.Cut(su.Path, "?")
			return su.Method + " " + su.Host + clipText(p, 300)
		},
	}[by]
	if key == nil {
		return "", fmt.Errorf("unknown groupBy %q", by)
	}
	type group struct {
		name          string
		n, failed     int
		us, maxUs, by int64
	}
	at := map[string]*group{}
	groups := []*group{}
	for i := range items {
		su := &items[i]
		k := key(su)
		g := at[k]
		if g == nil {
			g = &group{name: k}
			at[k] = g
			groups = append(groups, g)
		}
		g.n++
		if su.Status >= 400 || su.Error != "" {
			g.failed++
		}
		g.us += su.DurationUs
		g.maxUs = max(g.maxUs, su.DurationUs)
		g.by += su.RespSize
	}
	slices.SortStableFunc(groups, func(x, y *group) int { return cmp.Compare(y.n, x.n) })
	return fmt.Sprintf("%d exchanges\n%s\tcount\tfailed\tavgMs\tmaxMs\tbytes\n", len(items), by) +
		pageRows(len(groups), offset, limitOr(limit, 40, 200), func(i int) string {
			g := groups[i]
			return fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%d", g.name, g.n, g.failed, g.us/int64(g.n)/1000, g.maxUs/1000, g.by)
		}), nil
}

type analyticsArgs struct {
	Section, Domain, Path, Match string
	Depth, Offset, Limit         int
}

func (s *Server) aiAnalytics(_ context.Context, sid string, a analyticsArgs) (string, error) {
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	r := s.report(sess, store.Filter{}, a.Domain)
	head := ""
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	switch a.Section {
	case "domains":
		for _, d := range r.Domains {
			names := []string{}
			for _, h := range d.Hosts[:min(len(d.Hosts), 8)] {
				names = append(names, fmt.Sprintf("%s:%d", h.Name, h.Count))
			}
			add("%s %d (%s)", d.Name, d.Count, strings.Join(names, " "))
		}
	case "tree":
		prefix := strings.Trim(a.Path, "/")
		depth := limitOr(a.Depth, 2, 20)
		if prefix != "" {
			depth += strings.Count(prefix, "/") + 1
		}
		var walk func(n *analytics.Node, key string, level int)
		walk = func(n *analytics.Node, key string, level int) {
			if strings.HasPrefix(key, prefix) {
				state := n.State
				if n.Dead > 0 {
					state = fmt.Sprintf("%s %d broken", state, n.Dead)
				}
				more := ""
				if level == depth && len(n.Children) > 0 {
					more = fmt.Sprintf(" +%d below", len(n.Children))
				}
				add("%s %d%s %s", key, n.Count, more, state)
			}
			if level < depth {
				for _, c := range n.Children {
					walk(c, key+"/"+c.Name, level+1)
				}
			}
		}
		for _, n := range r.Tree {
			walk(n, n.Name, 0)
		}
	case "get_params", "body_params":
		ps := r.GetParams
		if a.Section == "body_params" {
			ps = r.PostParams
		}
		for _, p := range ps {
			vals := []string{}
			for _, v := range p.Values[:min(len(p.Values), 3)] {
				vals = append(vals, s.redact(p.Name + "=" + clipText(v.Name, 60))[len(p.Name)+1:])
			}
			add("%s ×%d, %d distinct, e.g. %s", p.Name, p.Count, p.Distinct, strings.Join(vals, " | "))
		}
	case "mime":
		for _, m := range r.Mime {
			add("%s ×%d %dB", m.Type, m.Count, m.Bytes)
		}
	case "technologies":
		for _, h := range r.Tech {
			names := []string{}
			for _, t := range h.Tech {
				name := t.Category + ":" + strings.TrimSpace(t.Name+" "+strings.Join(t.Versions, ","))
				if t.Implied {
					name += " (inferred)"
				}
				names = append(names, name)
			}
			add("%s: %s", h.Host, strings.Join(names, "; "))
		}
	case "links":
		head = fmt.Sprintf("%d broken, %d not visited, %d checked and fine, %d to other hosts\n", len(r.Links.Broken), r.Links.Unvisited, r.Links.Exists, r.Links.External)
		for _, l := range r.Links.Broken {
			unsure := ""
			if l.Unsure {
				unsure = " (unsure: found as a string or form)"
			}
			add("%s %d%s %s%s, in #%d %s", l.State, l.Status, l.Error, l.URL, unsure, l.Sources[0].ID, clipText(l.Sources[0].URL, 100))
		}
		for _, u := range r.Links.URLs() {
			if !s.indexes.Get(sess).Checked(u) {
				add("not visited %s", u)
			}
		}
	default:
		return "", fmt.Errorf("unknown section %q", a.Section)
	}
	if a.Match != "" {
		lines = slices.DeleteFunc(lines, func(l string) bool { return !strings.Contains(strings.ToLower(l), strings.ToLower(a.Match)) })
	}
	out := head + pageRows(len(lines), a.Offset, limitOr(a.Limit, 40, 200), func(i int) string { return lines[i] })
	if r.Pending > 0 {
		out += fmt.Sprintf("\n[incomplete: %d exchanges still being indexed]", r.Pending)
	}
	return out, nil
}

type findingsArgs struct {
	Severity, Rule, Host string
	Offset, Limit        int
}

func (s *Server) aiFindings(_ context.Context, sid string, a findingsArgs) (string, error) {
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	least := security.Severity(0)
	if a.Severity != "" {
		if least, err = security.ParseSeverity(a.Severity); err != nil {
			return "", err
		}
	}
	rep := s.Security.Report(sess, s.securitySettings())
	var b strings.Builder
	fmt.Fprintf(&b, "scan %s, %d of %d exchanges scanned\n", rep.State, rep.Captured-rep.Pending, rep.Captured)
	issues := slices.DeleteFunc(rep.Issues, func(is security.Issue) bool {
		return is.Suppressed || is.Severity < least || a.Rule != "" && is.Rule != a.Rule || a.Host != "" && !strings.Contains(is.Host, a.Host)
	})
	if a.Rule != "" && len(issues) > 0 {
		fmt.Fprintf(&b, "%s: %s\nFix: %s\n", issues[0].Title, rep.Rules[a.Rule].Description, rep.Rules[a.Rule].Fix)
	}
	b.WriteString(pageRows(len(issues), a.Offset, limitOr(a.Limit, 30, 100), func(i int) string {
		is := issues[i]
		row := fmt.Sprintf("%s %s %s%s %s ×%d", is.Severity, is.Rule, is.Host, is.Path, is.Where, is.Count)
		if len(is.Examples) > 0 {
			row += fmt.Sprintf(" #%d", is.Examples[0])
		}
		if a.Rule != "" {
			row += "\n  " + clipText(s.redact(is.Evidence), 300)
		}
		return row
	}))
	return b.String(), nil
}

func (s *Server) aiSessions(_ context.Context, _ string, a struct {
	Match         string
	Offset, Limit int
}) (string, error) {
	list, err := s.Mgr.List()
	if err != nil {
		return "", err
	}
	list = slices.DeleteFunc(list, func(x store.SessionInfo) bool {
		return !strings.Contains(strings.ToLower(x.ID+" "+x.Name), strings.ToLower(a.Match))
	})
	return pageRows(len(list), a.Offset, limitOr(a.Limit, 30, 100), func(i int) string {
		x := list[i]
		row := fmt.Sprintf("%s %q %dKB", x.ID, x.Name, x.Size/1024)
		if x.Count >= 0 {
			row += fmt.Sprintf(" %d exchanges", x.Count)
		}
		if x.Live {
			row += " (recording)"
		}
		return row
	}), nil
}

func (s *Server) aiGetSettings(ctx context.Context, _ string, a struct{ Section string }) (string, error) {
	switch a.Section {
	case "scope", "capture":
		return s.self(ctx, "GET", "/api/settings/"+a.Section, nil)
	case "intercept":
		b, err := json.Marshal(s.Intercept.Settings())
		return string(b), err
	case "modules":
		return s.self(ctx, "GET", "/api/modules", nil)
	case "security":
		set := s.securitySettings()
		profiles := map[string]map[string]string{} // header values are other people's logins
		for name, hs := range set.Active.Profiles {
			profiles[name] = map[string]string{}
			for h := range hs {
				profiles[name][h] = "[masked]"
			}
		}
		set.Active.Profiles = profiles
		b, err := json.Marshal(set)
		return string(b), err
	}
	return "", fmt.Errorf("unknown section %q", a.Section)
}

func aiDecode(_ context.Context, _ string, a struct{ Op, Text string }) (string, error) {
	var b []byte
	var err error
	switch a.Op {
	case "base64_encode":
		return base64.StdEncoding.EncodeToString([]byte(a.Text)), nil
	case "hex_encode":
		return hex.EncodeToString([]byte(a.Text)), nil
	case "url_encode":
		return url.QueryEscape(a.Text), nil
	case "base64_decode":
		b, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimSpace(a.Text)), "="))
	case "hex_decode":
		b, err = hex.DecodeString(strings.TrimSpace(a.Text))
	case "url_decode":
		var t string
		t, err = url.QueryUnescape(a.Text)
		b = []byte(t)
	case "html_decode":
		b = []byte(html.UnescapeString(a.Text))
	default:
		return "", fmt.Errorf("unknown op %q", a.Op)
	}
	if err == nil && !utf8.Valid(b) {
		return "hex: " + hex.EncodeToString(b), nil
	}
	return string(b), err
}

type sendArgs struct {
	From    uint64             `json:"from"`
	Method  string             `json:"method"`
	URL     string             `json:"url"`
	Headers map[string]*string `json:"headers"`
	Body    *string            `json:"body"`
	Limit   int                `json:"limit"` // characters of the answer to return
}

// buildRequest merges a captured request with the changes the assistant asked for. Captured headers
// are only reused for the server they were captured from, so credentials can't be sent elsewhere.
func (s *Server) buildRequest(sid string, a sendArgs) (rq repeater.Request, reused bool, err error) {
	rq = repeater.Request{Method: a.Method, URL: a.URL, Record: true, Tags: []string{"ai"}}
	if a.From != 0 {
		sess, err := s.Mgr.Get(sid)
		if err != nil {
			return rq, false, err
		}
		ex, err := sess.Exchange(a.From)
		if err != nil {
			return rq, false, fmt.Errorf("exchange #%d: %w", a.From, err)
		}
		old, err := url.Parse(ex.Request.URL)
		if err != nil {
			return rq, false, err
		}
		u, err := old.Parse(a.URL) // a path is enough
		if err != nil {
			return rq, false, err
		}
		rq.URL = u.String()
		if rq.Method == "" {
			rq.Method = ex.Request.Method
		}
		if reused = sameServer(ex.Request.URL, rq.URL); reused {
			rq.Headers = slices.Clone(ex.Request.Headers)
		}
		if a.Body == nil && reused {
			if ex.Request.Truncated {
				return rq, false, errors.New("the captured body is incomplete; give a body")
			}
			rq.BodyBase64 = base64.StdEncoding.EncodeToString(ex.Request.Body)
		}
	}
	if a.Body != nil {
		rq.Body = *a.Body
		rq.Headers = slices.DeleteFunc(rq.Headers, func(h capture.Header) bool { return strings.EqualFold(h.Name, "Content-Encoding") })
	}
	for _, name := range slices.Sorted(maps.Keys(a.Headers)) { // null removes a header
		rq.Headers = slices.DeleteFunc(rq.Headers, func(h capture.Header) bool { return strings.EqualFold(h.Name, name) })
		if v := a.Headers[name]; v != nil {
			rq.Headers = append(rq.Headers, capture.Header{Name: name, Value: *v})
		}
	}
	return rq, reused, nil
}

func (s *Server) previewRequest(sid string, raw json.RawMessage) string {
	var a sendArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return ""
	}
	rq, reused, err := s.buildRequest(sid, a)
	if err != nil {
		return ""
	}
	used, err := s.fillArgs(sid, &a)
	if err != nil {
		return "This will fail: " + err.Error()
	}
	out := strings.ToUpper(rq.Method) + " " + plainRefs(rq.URL)
	if reused {
		out += fmt.Sprintf("\nwith the headers and cookies captured in #%d", a.From)
	}
	return out + usedText(used, []string{artifacts.Host(rq.URL)})
}

// ownAddress reports whether rawURL points at this ProxyScope (UI or proxy port). Through its own API
// the assistant could turn on tools the user turned off.
func (s *Server) ownAddress(ctx context.Context, rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || s.Cfg == nil {
		return false
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	_, ui, _ := net.SplitHostPort(s.Cfg.UIListen)
	_, proxy, _ := net.SplitHostPort(s.Cfg.Listen)
	if port != ui && port != proxy {
		return false
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil {
		return true // can't tell
	}
	local, _ := net.InterfaceAddrs()
	for _, ip := range ips {
		if ip.IP.IsLoopback() || ip.IP.IsUnspecified() || slices.ContainsFunc(local, func(a net.Addr) bool {
			n, ok := a.(*net.IPNet)
			return ok && n.IP.Equal(ip.IP)
		}) {
			return true
		}
	}
	return false
}

var errOwnAddress = errors.New("requests to ProxyScope itself are not allowed")

// previewLinks says how many URLs a link check would request, and where.
func (s *Server) previewLinks(sid string, raw json.RawMessage) string {
	var a linkArgs
	sess, err := s.Mgr.Get(sid)
	if err != nil || json.Unmarshal(raw, &a) != nil || a.Action != "check" {
		return ""
	}
	urls, hosts, _ := s.linkPlan(sess, s.report(sess, store.Filter{}, a.Domain).Links, a.Recheck)
	var b strings.Builder
	fmt.Fprintf(&b, "Requests %d URLs, without captured logins:", len(urls))
	for _, h := range hosts {
		n := h.New
		if a.Recheck {
			n = h.All
		}
		if n > 0 {
			fmt.Fprintf(&b, "\n%s (%d)", h.Name, n)
		}
	}
	return b.String()
}

func (s *Server) previewActiveScan(_ string, raw json.RawMessage) string {
	var a struct{ Action string }
	if json.Unmarshal(raw, &a) != nil || a.Action != "start" && a.Action != "rescan" {
		return ""
	}
	set := s.securitySettings().Active
	if len(set.Targets) == 0 {
		return "No targets are configured, so nothing will be sent."
	}
	return "Attacks these targets:\n" + strings.Join(set.Targets, "\n") + "\nwith " + strings.Join(set.EffectiveMethods(), ", ") + " requests"
}

func (s *Server) previewIntercept(_ string, raw json.RawMessage) string {
	var a interceptArgs
	if json.Unmarshal(raw, &a) != nil {
		return ""
	}
	var b strings.Builder
	for _, it := range s.Intercept.List() {
		if a.All || it.ID == a.ID {
			fmt.Fprintf(&b, "%s %s: %s %s\n", a.Action, it.Phase, it.Method, it.URL)
		}
	}
	return strings.TrimSpace(b.String())
}

func (s *Server) aiSend(ctx context.Context, sid string, a sendArgs) (string, error) {
	used, err := s.fillArgs(sid, &a)
	if err != nil {
		return "", err
	}
	rq, _, err := s.buildRequest(sid, a)
	if err != nil {
		return "", err
	}
	if s.ownAddress(ctx, rq.URL) {
		return "", errOwnAddress
	}
	res := s.Repeater.Send(ctx, rq)
	s.conceal(&res, used)
	return s.resultText(sid, res, a.Limit)
}

func (s *Server) resultText(sid string, res repeater.Result, limit int) (string, error) {
	if res.Error != "" && res.Status == 0 {
		return "", errors.New(res.Error)
	}
	body := s.redact(res.Body)
	if res.BodyBase64 != "" {
		body = "(binary)"
	}
	where := fmt.Sprintf("#%d", res.ExchangeID)
	if live := s.Mgr.Live(); live != nil && live.ID != sid {
		where = fmt.Sprintf(`exchange %d of session "live", which is not the current one`, res.ExchangeID)
	}
	return fmt.Sprintf("%d in %.0f ms, recorded as %s\n%s\n%s", res.Status, res.TimeMs, where,
		s.redact(headerText(res.Headers, false)), preview(body, "response", limitOr(limit, aiBodyPreview, aiPage))), nil
}

type interceptArgs struct {
	ID  uint64
	All bool
	intercept.Decision
}

type linkArgs struct {
	Action, Domain string
	Recheck        bool
}

func (s *Server) aiIntercept(ctx context.Context, _ string, a interceptArgs) (string, error) {
	if a.All {
		if a.Action != "forward" && a.Action != "drop" {
			return "", errors.New(`action must be "forward" or "drop"`)
		}
		return s.self(ctx, "POST", "/api/intercept/"+a.Action+"-all", nil)
	}
	it, ok := s.Intercept.Get(a.ID)
	if !ok {
		return "", intercept.ErrNotFound
	}
	d := a.Decision
	if d.Action == "forward" && it.Message != nil { // what isn't given stays as it is
		if d.Head == "" {
			d.Head = it.Message.Head
		}
		if d.Body == "" {
			d.Body, d.KeepBody = it.Message.Body, true
		}
	}
	return s.self(ctx, "POST", fmt.Sprintf("/api/intercept/items/%d", a.ID), d)
}

func (s *Server) aiTools() []ai.Tool {
	esc := url.PathEscape
	const (
		sends    = "Sends traffic to a server, possibly with captured logins."
		changes  = "Changes your ProxyScope settings."
		destroys = "Deletes data for good."
	)
	return append([]ai.Tool{
		{Name: "search_traffic", Label: "Search captured traffic", Desc: "List or count captured exchanges. Combine filters; choose sort, fields and page. groupBy returns counts, failures and timing per group instead of a list.",
			Params: schema("q text in URL, tag or note; regex:boolean q is a regular expression; body:boolean also search q in headers and bodies (slower); host part of the host; method; " +
				"status code (404), class (4xx) or error; type part of the content type, or websocket or tunnel; highlight color or any; inScope:boolean; " +
				"after:integer only IDs above; before:integer only IDs below; sinceMinutes:integer; minMs:integer; minBytes:integer response size; " +
				"groupBy:endpoint|host|status|method|type; sort:newest|oldest|slowest|largest default newest; " +
				"fields:[]time|method|status|url|host|path|type|bytes|reqBytes|ms|tags|error|highlight|note columns to return; " +
				"offset:integer; limit:integer 1-200, default 25; session default is the one the user views"), Run: tool(s.aiSearch)},
		{Name: "get_exchange", Label: "Read requests and responses", Desc: "Read one exchange. By default a summary: main headers and the start of both bodies. For more, pick a part and narrow it with outline, jsonPath or grep, which can be combined.",
			Params: schema("id:integer*; part:summary|request|response|frames; section:headers|body; outline:boolean keys, types and array lengths of a JSON body, without data, of arrays only the first item; " +
				"jsonPath such as data.items[0].id, items[].id (all) or items[10:20]; grep regular expression; context:integer characters around a match, default 120; " +
				"offset:integer characters, or matches with grep; limit:integer characters (default 4000, max 10000), or matches with grep (default 10, max 100); session"), Run: tool(s.aiGetExchange)},
		{Name: "compare_exchanges", Label: "Compare requests and responses", Desc: "List only what differs between two exchanges: status, headers and body values. Good for comparing users, a failure with a success, or before with after.",
			Params: schema("a:integer*; b:integer*; part:request|response default response; offset:integer; limit:integer 1-200, default 50; session"), Run: tool(s.aiCompare)},
		{Name: "analytics", Label: "Read analytics and the site tree", Desc: "Aggregated view of the capture. links: broken and never visited references.",
			Params: schema("section:domains|tree|get_params|body_params|mime|technologies|links*; domain this host and its subdomains; path narrows the tree, e.g. example.com/api; " +
				"depth:integer tree levels below path, default 2; match only rows containing this text; offset:integer; limit:integer 1-200, default 40"), Run: tool(s.aiAnalytics)},
		{Name: "security_findings", Label: "Read security findings", Desc: "List findings, or with rule its explanation, fix and evidence.",
			Params: schema("severity:info|low|medium|high|critical at least; rule rule ID; host; offset:integer; limit:integer 1-100, default 30"), Run: tool(s.aiFindings)},
		{Name: "list_sessions", Label: "List capture sessions", Desc: "List capture files, last changed first.",
			Params: schema("match text in ID or name; offset:integer; limit:integer 1-100, default 30"), Run: tool(s.aiSessions)},
		{Name: "get_settings", Label: "Read settings", Desc: "Read current settings.", Params: schema("section:scope|capture|intercept|security|modules*"), Run: tool(s.aiGetSettings)},
		{Name: "intercept_queue", Label: "Read held requests", Desc: "List held requests and responses, or read one by id.",
			Params: schema("id:integer; offset:integer held items, or characters of the body with id; limit:integer items (default 30, max 100), or characters (default 4000, max 10000)"),
			Run: tool(func(ctx context.Context, _ string, a struct {
				ID            uint64
				Offset, Limit int
			}) (string, error) {
				if a.ID != 0 {
					it, ok := s.Intercept.Get(a.ID)
					if !ok || it.Message == nil {
						return "", intercept.ErrNotFound
					}
					return fmt.Sprintf("%s %s %s\n%s\n\n%s", it.Phase, it.Method, it.URL, s.redact(it.Message.Head),
						pageText(s.redact(it.Message.Body), a.Offset, limitOr(a.Limit, 4000, aiPage))), nil
				}
				held := s.Intercept.List()
				return fmt.Sprintf("interception on: %v\n", s.Intercept.Settings().Enabled) + pageRows(len(held), a.Offset, limitOr(a.Limit, 30, 100), func(i int) string {
					return fmt.Sprintf("%d %s %s %s", held[i].ID, held[i].Phase, held[i].Method, clipText(held[i].URL, 300))
				}), nil
			})},
		{Name: "scripts", Label: "Read repeater scripts", Desc: "List saved repeater scripts, or read one by name.",
			Params: schema("name; offset:integer scripts, or characters with name; limit:integer scripts (default 30, max 100), or characters (default 4000, max 10000)"),
			Run: tool(func(ctx context.Context, _ string, a struct {
				Name          string
				Offset, Limit int
			}) (string, error) {
				if a.Name == "" {
					list, err := s.Scripts.List()
					return pageRows(len(list), a.Offset, limitOr(a.Limit, 30, 100), func(i int) string { return list[i].Name }), err
				}
				doc, err := s.Scripts.Get(a.Name)
				if err != nil {
					return "", err
				}
				var d struct{ Script string }
				if err := json.Unmarshal(doc, &d); err != nil {
					return "", err
				}
				return pageText(s.redact(d.Script), a.Offset, limitOr(a.Limit, 4000, aiPage)), nil
			})},
		{Name: "script_output", Label: "Read script output", Desc: "More of the output of a script run.",
			Params: schema("run:integer*; match only rows containing this text, e.g. FAILED; offset:integer; limit:integer 1-200, default 30"), Run: tool(s.aiScriptOutput)},
		{Name: "add_note", Label: "Write case notes", Desc: "Record a confirmed fact for later questions. The user sees and can edit the notes.",
			Params: schema("text:string* at most 300 characters, with #IDs; replaces:integer number of a note of yours that it corrects; important:boolean somebody must act on it"), Run: tool(s.aiAddNote)},
		{Name: "find_artifacts", Label: "Look up artifacts", Desc: "Reusable values from the traffic (username, id, token, phone, card, location…), latest first. Write {{artifact:ID}} in a request or script to use one, even if hidden.",
			Params: schema("kind; host; match; offset:integer; limit:integer"), Run: tool(s.aiFindArtifacts)},
		{Name: "add_artifact", Label: "Record artifacts", Desc: "Record a reusable value that no pattern finds.",
			Params: schema("kind:string*; value:string*; name; from:integer exchange"), Run: tool(s.aiAddArtifact)},
		{Name: "save_pattern", Label: "Create artifact patterns", Desc: "Capture artifacts with an RE2 regex; group 1 is the value. It sees decoded lines name=value (URL, form and JSON fields: user.id=5), cookie name=value, path users=5, Header: value; and text bodies.",
			Params: schema("name:string*; kind:string*; regex:string*"), Run: tool(s.aiSavePattern)},
		{Name: "decode", Label: "Encode and decode text", Desc: "Encode or decode text.",
			Params: schema("op:base64_decode|base64_encode|hex_decode|hex_encode|url_decode|url_encode|html_decode*; text:string*"), Run: tool(aiDecode)},
		{Name: "highlight", Label: "Highlight and annotate requests", Desc: `Mark exchanges for the user. color: red, orange, yellow, green, blue, purple, or "" to clear.`,
			Params: schema("ids:[]integer*; color; note"),
			Run: tool(func(ctx context.Context, sid string, a struct {
				IDs   []uint64 `json:"ids"`
				Color *string  `json:"color,omitempty"`
				Note  *string  `json:"note,omitempty"`
			}) (string, error) {
				_, err := s.self(ctx, "PUT", "/api/sessions/"+esc(sid)+"/marks", a)
				return "", err
			})},
		{Name: "passive_scan", Label: "Run passive security scans", Desc: "Scan captured traffic for issues; sends nothing to the target. Runs in the background; read security_findings later.",
			Params: schema("action:start|pause|stop|rescan*"),
			Run: tool(func(ctx context.Context, sid string, a struct{ Action string }) (string, error) {
				if !slices.Contains([]string{"start", "pause", "stop", "rescan"}, a.Action) {
					return "", fmt.Errorf("unknown action %q", a.Action)
				}
				sess, err := s.Mgr.Get(sid)
				if err != nil {
					return "", err
				}
				// "start" continues whatever is paused, which must not be an active scan.
				if rep := s.Security.Report(sess, s.securitySettings()); rep.Mode == "active" && (rep.State == security.StatePaused || rep.State == security.StateRunning) {
					return "", errors.New("an active scan is in progress; use active_scan")
				}
				return "", s.Security.Do(sess, a.Action)
			})},

		{Name: "send_request", Label: "Send requests", Risky: true, Risk: sends, Desc: "Send an HTTP request and record it. from: exchange id to copy; captured headers and cookies are reused on the same server. Give only what changes; url may be a path. A null header removes it.",
			Params: schema("from:integer; method; url; headers:object; body; limit:integer characters of the answer to return, default 1200, max 10000"), Run: tool(s.aiSend), Preview: s.previewRequest, Ask: s.leaksArtifact},
		{Name: "send_raw", Label: "Send raw requests", Risky: true, Risk: sends, Desc: "Send exact HTTP/1.1 bytes, for malformed requests. With an artifact in the body, set fixContentLength. target: http(s)://host[:port].",
			Params:  schema("target:string*; raw:string*; fixCRLF:boolean; fixContentLength:boolean; limit:integer characters of the answer to return, default 1200, max 10000"),
			Preview: s.previewRaw, Ask: s.leaksArtifact,
			Run: tool(func(ctx context.Context, sid string, a struct {
				Target, Raw               string
				FixCRLF, FixContentLength bool
				Limit                     int
			}) (string, error) {
				if s.ownAddress(ctx, a.Target) {
					return "", errOwnAddress
				}
				raw, used, err := s.fill(sid, nil, a.Raw, asIs)
				if err != nil {
					return "", err
				}
				res := s.Repeater.SendRaw(ctx, repeater.RawRequest{Target: a.Target, Raw: raw, NormalizeCRLF: a.FixCRLF,
					UpdateContentLength: a.FixContentLength, Record: true, Tags: []string{"ai"}}).Result
				s.conceal(&res, used)
				return s.resultText(sid, res, a.Limit)
			})},
		{Name: "check_links", Label: "Check for dead links", Risky: true, Risk: "Requests every link the capture never visited, on captured or in-scope hosts.", Desc: "Request unvisited links to find broken ones. Runs in the background; read analytics section links later.",
			Params: schema("action:check|stop*; domain; recheck:boolean"), Preview: s.previewLinks,
			Run: tool(func(ctx context.Context, sid string, a linkArgs) (string, error) {
				if a.Action != "check" && a.Action != "stop" {
					return "", fmt.Errorf("unknown action %q", a.Action)
				}
				q := "?domain=" + url.QueryEscape(a.Domain)
				if a.Recheck {
					q += "&recheck=1"
				}
				return s.self(ctx, "POST", "/api/sessions/"+esc(sid)+"/links/"+a.Action+q, nil)
			})},
		{Name: "active_scan", Label: "Run active security scans", Risky: true, Risk: "Sends attack payloads to the configured targets.", Desc: "Probe the configured targets with attack payloads. Runs in the background; read security_findings later.",
			Params: schema("action:start|pause|stop|rescan*"), Preview: s.previewActiveScan,
			Run: tool(func(ctx context.Context, sid string, a struct{ Action string }) (string, error) {
				do, ok := map[string]string{"start": "active", "pause": "pause", "stop": "stop", "rescan": "active-rescan"}[a.Action]
				if !ok {
					return "", fmt.Errorf("unknown action %q", a.Action)
				}
				sess, err := s.Mgr.Get(sid)
				if err != nil {
					return "", err
				}
				return "", s.Security.Do(sess, do)
			})},
		{Name: "intercept_decide", Label: "Forward, edit or drop held requests", Risky: true, Risk: "Decides what happens to live traffic.", Desc: "Decide about a held item, or all. Give head or body only to change them. response {head, body} answers the client when dropping a request.",
			Params: schema("id:integer; all:boolean; action:forward|drop*; head; body; interceptResponse:boolean; response:object"), Run: tool(s.aiIntercept), Preview: s.previewIntercept},
		{Name: "set_intercept", Label: "Turn interception on and off", Risky: true, Risk: "Holds live traffic until someone decides.", Desc: "Change interception settings; give only what changes.",
			Params: schema("enabled:boolean; interceptResponses:boolean; urlMatch; methods:[]string; skipStatic:boolean; timeoutSec:integer"),
			Run: func(ctx context.Context, _ string, raw json.RawMessage) (string, error) {
				set := s.Intercept.Settings()
				set.Methods = slices.Clone(set.Methods)
				if err := json.Unmarshal(raw, &set); err != nil {
					return "", err
				}
				_, err := s.self(ctx, "PUT", "/api/intercept/settings", set)
				return "", err
			}},
		{Name: "set_scope", Label: "Change the scope", Risky: true, Risk: changes + " Traffic out of scope is not recorded.", Desc: "Replace the recording scope (URL prefixes, *.host allowed). An empty include records everything.",
			Params: schema("include:[]string*; exclude:[]string*"),
			Run: func(ctx context.Context, _ string, raw json.RawMessage) (string, error) {
				return s.self(ctx, "PUT", "/api/settings/scope", raw)
			}},
		{Name: "set_capture_rules", Label: "Change capture rules", Risky: true, Risk: changes + " Ignored types are recorded without body or not at all.", Desc: "Replace the ignored MIME types.",
			Params: schema("ignoreMime:[]string*; mode:metadata|drop*"),
			Run: func(ctx context.Context, _ string, raw json.RawMessage) (string, error) {
				return s.self(ctx, "PUT", "/api/settings/capture", raw)
			}},
		{Name: "set_security_settings", Label: "Change security settings", Risky: true, Risk: changes + " This includes which servers an active scan may attack.", Desc: "Change security settings; same shape as get_settings, only what changes. Auth profiles can't be changed.",
			Params: schema("settings:object*"),
			Run: tool(func(ctx context.Context, _ string, a struct{ Settings json.RawMessage }) (string, error) {
				set, err := security.ParseSettings(s.Rules.Security())
				if err != nil {
					return "", err
				}
				b, _ := json.Marshal(set)
				var next security.Settings // a deep copy: decoding would write into the shared maps
				if err := errors.Join(json.Unmarshal(b, &next), json.Unmarshal(a.Settings, &next)); err != nil {
					return "", err
				}
				next.Active.Profiles = set.Active.Profiles
				_, err = s.self(ctx, "PUT", "/api/settings/security", next)
				return "", err
			})},
		{Name: "set_module", Label: "Turn modules on and off", Risky: true, Risk: "Modules can change or block live traffic.", Desc: "Enable or disable a module.",
			Params: schema("name:string*; enabled:boolean*"),
			Run: tool(func(ctx context.Context, _ string, a struct {
				Name    string
				Enabled bool
			}) (string, error) {
				return s.self(ctx, "POST", "/api/modules/"+esc(a.Name)+"/enabled", map[string]bool{"enabled": a.Enabled})
			})},
		{Name: "session_control", Label: "Start, resume and rename sessions", Risky: true, Risk: "Changes which file traffic is recorded to.", Desc: "new: start a new capture. resume: continue recording into an older one. rename: set a display name.",
			Params: schema("action:new|resume|rename*; session; name"),
			Run: tool(func(ctx context.Context, _ string, a struct{ Action, Session, Name string }) (string, error) {
				switch a.Action {
				case "new":
					return s.self(ctx, "POST", "/api/sessions/live/rotate", nil)
				case "resume":
					return s.self(ctx, "POST", "/api/sessions/"+esc(a.Session)+"/resume", nil)
				case "rename":
					return s.self(ctx, "PUT", "/api/sessions/"+esc(a.Session)+"/name", map[string]string{"name": a.Name})
				}
				return "", fmt.Errorf("unknown action %q", a.Action)
			})},
		{Name: "delete_session", Label: "Delete sessions", Risky: true, Risk: destroys, Desc: "Delete a capture file with its notes, artifacts and findings.", Params: schema("session:string*"),
			Run: tool(func(ctx context.Context, _ string, a struct{ Session string }) (string, error) {
				return s.self(ctx, "DELETE", "/api/sessions/"+esc(a.Session), nil)
			})},
		{Name: "save_script", Label: "Save repeater scripts", Risky: true, Risk: "Replaces a saved script of the same name.", Desc: "Save a script for the user; it is written like for run_script. An existing script keeps its data and options.",
			Params: schema("name:string*; script:string*"),
			Run: tool(func(ctx context.Context, _ string, a struct{ Name, Script string }) (string, error) {
				doc := map[string]any{}
				if old, err := s.Scripts.Get(a.Name); err == nil {
					if err := json.Unmarshal(old, &doc); err != nil {
						return "", err
					}
				}
				doc["version"], doc["mode"], doc["script"] = 2, "script", a.Script
				_, err := s.self(ctx, "PUT", "/api/scripts/"+esc(a.Name), doc)
				return "", err
			})},
		{Name: "run_script", Label: "Run repeater scripts", Risky: true, EachTime: true, Risk: "Sends as many requests as you approve, possibly with captured logins.", Desc: "Run a script in the user's browser and get its output. Prefer few requests. " + scriptHelp,
			Params: schema("script its text; name or a saved script; hosts:[]string* every host[:port] it contacts; maxRequests:integer* 1-500"), Prepare: s.prepareScript},
		{Name: "delete_script", Label: "Delete repeater scripts", Risky: true, Risk: destroys, Desc: "Delete a saved repeater script.", Params: schema("name:string*"),
			Run: tool(func(ctx context.Context, _ string, a struct{ Name string }) (string, error) {
				return s.self(ctx, "DELETE", "/api/scripts/"+esc(a.Name), nil)
			})},
	}, s.scratchTools()...)
}
