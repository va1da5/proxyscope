package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"proxyscope/internal/ai"
	"proxyscope/internal/artifacts"
	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/store"
)

func (s *Server) patterns() []artifacts.Pattern {
	set, _ := artifacts.Parse(s.Rules.Artifacts()) // validated when saved
	return set.All()
}

// artifacts returns the artifacts of sess and has new traffic searched in the background.
func (s *Server) artifacts(sess *store.Session, save bool) (*artifacts.Set, error) {
	x, err := s.finds.Get(sess)
	if err == nil {
		x.Update(sess, s.patterns(), save)
	}
	return x, err
}

func (s *Server) listArtifacts(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	x, err := s.artifacts(sess, sess != s.Mgr.Live())
	if err != nil {
		writeErr(w, err)
		return
	}
	items, pending := x.List(sess)
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "pending": pending})
}

// setArtifact adds a value, or removes the one with the given id.
func (s *Server) setArtifact(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	var a struct {
		Remove            int
		Kind, Name, Value string
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&a)
	var x *artifacts.Set
	if err == nil {
		x, err = s.finds.Get(sess)
	}
	if err == nil && a.Remove != 0 {
		err = x.Remove(a.Remove)
	} else if err == nil {
		_, err = x.Add(a.Kind, a.Name, a.Value, artifacts.ByUser, 0, "")
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.listArtifacts(w, r)
}

func (s *Server) getPatterns(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.patterns())
}

func (s *Server) setPattern(w http.ResponseWriter, r *http.Request) {
	var a struct {
		artifacts.Pattern
		Remove bool `json:"remove"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&a)
	if err == nil {
		err = s.savePattern(a.Pattern, a.Remove)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.getPatterns(w, r)
}

func (s *Server) savePattern(p artifacts.Pattern, remove bool) error {
	return s.Rules.UpdateArtifacts(func(raw json.RawMessage) (json.RawMessage, error) {
		set, err := artifacts.Parse(raw)
		if err != nil {
			return nil, err
		}
		if remove {
			set.Remove(p.Name)
		} else if err := set.Set(p); err != nil {
			return nil, err
		}
		return json.Marshal(set)
	})
}

// aiArtifacts waits a little for the search, so that the assistant doesn't miss values in new traffic.
func (s *Server) aiArtifacts(sid string) (items []artifacts.Item, note string, err error) {
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return nil, "", err
	}
	x, err := s.artifacts(sess, sess != s.Mgr.Live())
	if err != nil {
		return nil, "", err
	}
	x.Wait(20 * time.Second)
	items, pending := x.List(sess)
	if pending > 0 {
		note = fmt.Sprintf("\n[%d exchanges are still being searched; look again later]", pending)
	}
	return items, note, nil
}

func (s *Server) artifactRow(it artifacts.Item) string {
	row := fmt.Sprintf("%d %s %s", it.ID, it.Kind, s.shownValue(it))
	if len(it.Names) > 0 {
		row += " in " + strings.Join(it.Names[:min(len(it.Names), 3)], ", ")
	}
	if len(it.Hosts) > 0 {
		row += " · " + strings.Join(it.Hosts[:min(len(it.Hosts), 3)], ", ")
	}
	if it.Last > 0 {
		row += fmt.Sprintf(" · #%d", it.Last)
	}
	return row
}

// shownValue is the value as the assistant may see it.
func (s *Server) shownValue(it artifacts.Item) string {
	if it.Secret && !s.aiSettings().SendSecrets {
		return fmt.Sprintf("(hidden, %d chars)", len(it.Value))
	}
	return clipText(it.Value, 200)
}

func (s *Server) aiFindArtifacts(_ context.Context, sid string, a struct {
	Kind, Host, Match string
	Offset, Limit     int
}) (string, error) {
	items, note, err := s.aiArtifacts(sid)
	if err != nil {
		return "", err
	}
	kinds := map[string]int{}
	for _, it := range items {
		kinds[it.Kind]++
	}
	match := strings.ToLower(a.Match)
	items = slices.DeleteFunc(items, func(it artifacts.Item) bool {
		// Only what the row shows is searched, or a hidden value could be guessed bit by bit.
		text := strings.ToLower(s.shownValue(it) + "\n" + strings.Join(it.Names, "\n"))
		return a.Kind != "" && !strings.EqualFold(a.Kind, it.Kind) || !strings.Contains(text, match) ||
			a.Host != "" && !slices.ContainsFunc(it.Hosts, func(h string) bool { return strings.Contains(h, strings.ToLower(a.Host)) })
	})
	if len(items) == 0 {
		var all []string
		for _, k := range slices.Sorted(maps.Keys(kinds)) {
			all = append(all, fmt.Sprintf("%s (%d)", k, kinds[k]))
		}
		if len(all) == 0 {
			return "no artifacts were found in this session" + note, nil
		}
		return "nothing matches; the kinds are " + strings.Join(all, ", ") + note, nil
	}
	return pageRows(len(items), a.Offset, limitOr(a.Limit, 30, 200), func(i int) string { return s.artifactRow(items[i]) }) + note, nil
}

func (s *Server) aiAddArtifact(_ context.Context, sid string, a struct {
	Kind, Value, Name string
	From              uint64
}) (string, error) {
	if strings.Contains(a.Value, ai.Masked) {
		return "", errors.New(ai.Masked + " is a placeholder, not the real value; use save_pattern to capture hidden values")
	}
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	host := ""
	if a.From != 0 {
		ex, err := sess.Exchange(a.From)
		if err != nil {
			return "", fmt.Errorf("exchange #%d: %w", a.From, err)
		}
		host = artifacts.Host(ex.Request.URL)
	}
	x, err := s.finds.Get(sess)
	if err != nil {
		return "", err
	}
	it, err := x.Add(a.Kind, a.Name, a.Value, artifacts.ByAI, a.From, host)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("saved as artifact %d", it.ID), nil
}

func (s *Server) aiSavePattern(_ context.Context, sid string, a struct{ Name, Kind, Regex string }) (string, error) {
	if err := s.savePattern(artifacts.Pattern{Name: a.Name, Kind: a.Kind, Regex: a.Regex, AI: true}, false); err != nil {
		return "", err
	}
	items, note, err := s.aiArtifacts(sid)
	if err != nil {
		return "", err
	}
	items = slices.DeleteFunc(items, func(it artifacts.Item) bool { return it.By != strings.TrimSpace(a.Name) })
	if len(items) == 0 {
		return "saved; it finds nothing new in this session" + note, nil
	}
	return "saved; it finds:\n" + pageRows(len(items), 0, 10, func(i int) string { return s.artifactRow(items[i]) }) + note, nil
}

// refRe matches a reference to an artifact, also URL-encoded as scripts do it.
var refRe = regexp.MustCompile(`(?i)\{\{artifact:(\d+)\}\}|%7B%7Bartifact(?::|%3A)(\d+)%7D%7D`)

func refIDs(text string) (ids []int) {
	for _, m := range refRe.FindAllStringSubmatch(text, -1) {
		if id, err := strconv.Atoi(m[1] + m[2]); err == nil && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// plainRefs undoes the URL encoding of references, for people.
func plainRefs(s string) string { return refRe.ReplaceAllString(s, "{{artifact:$1$2}}") }

func asIs(v string) string { return v }

func inURL(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }

func inJSON(v string) string {
	b, _ := json.Marshal(v)
	return string(b[1 : len(b)-1])
}

// inBody picks the encoding a value needs in a body.
func inBody(contentType, body string) func(string) string {
	contentType, body = strings.ToLower(contentType), strings.TrimSpace(body)
	switch {
	case strings.Contains(contentType, "json"), contentType == "" && (strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[")) && json.Valid([]byte(refRe.ReplaceAllString(body, "0"))):
		return inJSON
	case strings.Contains(contentType, "x-www-form-urlencoded"), contentType == "" && !strings.ContainsAny(body, " \n<\"") && strings.Contains(body, "="):
		return inURL
	}
	return asIs
}

// fill replaces references in text by the values, encoded by enc. With only, other artifacts are refused.
func (s *Server) fill(sid string, only []int, text string, enc func(string) string) (string, []artifacts.Item, error) {
	ids := refIDs(text)
	if len(ids) == 0 {
		return text, nil, nil
	}
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", nil, err
	}
	x, err := s.finds.Get(sess)
	if err != nil {
		return "", nil, err
	}
	used := map[int]artifacts.Item{}
	for _, id := range ids {
		it, ok := x.Get(id)
		if !ok {
			return "", nil, fmt.Errorf("there is no artifact %d", id)
		}
		if only != nil && !slices.Contains(only, id) {
			return "", nil, fmt.Errorf("artifact %d is not written in the approved script", id)
		}
		used[id] = it
	}
	text = refRe.ReplaceAllStringFunc(text, func(m string) string {
		v := used[refIDs(m)[0]].Value
		if strings.HasPrefix(m, "%") {
			return inURL(v)
		}
		return enc(v)
	})
	return text, slices.Collect(maps.Values(used)), nil
}

// fillRequest puts artifacts into the URL, headers and body of a request.
func (s *Server) fillRequest(sid string, only []int, rq *repeater.Request) (used []artifacts.Item, err error) {
	if only == nil {
		only = []int{}
	}
	return s.fillParts(sid, only, &rq.URL, rq.Headers, &rq.Body, "")
}

func (s *Server) fillParts(sid string, only []int, rawURL *string, headers []capture.Header, body *string, contentType string) (used []artifacts.Item, err error) {
	put := func(text *string, enc func(string) string) {
		if err == nil {
			var u []artifacts.Item
			*text, u, err = s.fill(sid, only, *text, enc)
			used = append(used, u...)
		}
	}
	if t := capture.Get(headers, "Content-Type"); t != "" {
		contentType = t
	}
	bodyEnc := inBody(contentType, *body)
	put(rawURL, inURL)
	for i := range headers {
		put(&headers[i].Value, asIs)
	}
	put(body, bodyEnc)
	return used, err
}

// fillArgs puts artifacts into the arguments, before they are merged with a captured request: a captured
// page could contain references too, and must not get at the values.
func (s *Server) fillArgs(sid string, a *sendArgs) ([]artifacts.Item, error) {
	var headers []capture.Header
	for name, v := range a.Headers {
		if v != nil {
			headers = append(headers, capture.Header{Name: name, Value: *v})
		}
	}
	body, contentType := "", ""
	if a.Body != nil {
		body = *a.Body
		if sess, err := s.Mgr.Get(sid); err == nil && a.From != 0 { // the body is written for the captured type
			if ex, err := sess.Exchange(a.From); err == nil {
				contentType = capture.Get(ex.Request.Headers, "Content-Type")
			}
		}
	}
	used, err := s.fillParts(sid, nil, &a.URL, headers, &body, contentType)
	if err != nil {
		return nil, err
	}
	for _, h := range headers {
		a.Headers[h.Name] = &h.Value
	}
	if a.Body != nil {
		a.Body = &body
	}
	return used, nil
}

// unseen returns the hosts (see artifacts.Host) where a secret was never seen: sending it there gives it
// away. A host seen only encrypted doesn't cover sending it unencrypted.
func unseen(it artifacts.Item, hosts []string) []string {
	if !it.Secret {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(hosts), func(h string) bool { return slices.Contains(it.Hosts, h) || slices.Contains(it.Hosts, "http://"+h) })
}

// usedText tells the user which artifacts a request to hosts contains.
func usedText(used []artifacts.Item, hosts []string) string {
	var b strings.Builder
	seen := map[int]bool{}
	for _, it := range used {
		if seen[it.ID] {
			continue
		}
		seen[it.ID] = true
		fmt.Fprintf(&b, "\nartifact %d: %s", it.ID, it.Kind)
		if !it.Secret {
			b.WriteString(" " + clipText(it.Value, 100))
		}
		if len(it.Names) > 0 {
			b.WriteString(" from " + it.Names[0])
		}
		if len(it.Hosts) > 0 {
			b.WriteString(" of " + it.Hosts[0])
		}
		if other := unseen(it, hosts); len(other) > 0 {
			b.WriteString("\n⚠ This secret was never seen on " + strings.Join(other, ", ") + "; sending it there gives it away")
		}
	}
	return b.String()
}

func (s *Server) previewRaw(sid string, raw json.RawMessage) string {
	var a struct{ Target, Raw string }
	if json.Unmarshal(raw, &a) != nil {
		return ""
	}
	_, used, err := s.fill(sid, nil, a.Raw, asIs)
	if err != nil {
		return "This will fail: " + err.Error()
	}
	return strings.TrimSpace(usedText(used, []string{artifacts.Host(a.Target)}))
}

// leaksArtifact reports whether a send_request or send_raw call takes a secret to a host where it was never seen.
func (s *Server) leaksArtifact(sid string, raw json.RawMessage) bool {
	var a struct {
		sendArgs
		Target string
		Raw    string
	}
	if json.Unmarshal(raw, &a) != nil {
		return true
	}
	target := a.Target
	_, used, err := s.fill(sid, nil, a.Raw, asIs)
	if a.Raw == "" {
		used, err = s.fillArgs(sid, &a.sendArgs)
		if err == nil {
			var rq repeater.Request
			rq, _, err = s.buildRequest(sid, a.sendArgs)
			target = rq.URL
		}
	}
	if err != nil {
		return true
	}
	return slices.ContainsFunc(used, func(it artifacts.Item) bool { return len(unseen(it, []string{artifacts.Host(target)})) > 0 })
}

// conceal puts the references back where an answer repeats a hidden value that was sent.
// Values under 4 characters stay: they would match everywhere.
func (s *Server) conceal(res *repeater.Result, used []artifacts.Item) {
	if s.aiSettings().SendSecrets {
		return
	}
	for _, it := range used {
		if !it.Secret || len(it.Value) < 4 {
			continue
		}
		ref := fmt.Sprintf("{{artifact:%d}}", it.ID)
		r := strings.NewReplacer(it.Value, ref, url.QueryEscape(it.Value), ref, inURL(it.Value), ref, inJSON(it.Value), ref)
		res.Body, res.Error = r.Replace(res.Body), r.Replace(res.Error)
		for i := range res.Headers {
			res.Headers[i].Value = r.Replace(res.Headers[i].Value)
		}
	}
}
