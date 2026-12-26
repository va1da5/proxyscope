package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/artifacts"
	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/store"
)

// Scripts launched by the assistant run in a ProxyScope tab, like the user's own. The tab only runs the
// code: which hosts it may contact and how many requests it may send is enforced here.

const (
	maxScriptRequests = 500
	scriptTime        = 10 * time.Minute
	keptOutputs       = 10
)

// scriptHelp describes the script API to the model.
const scriptHelp = `JavaScript with: async function run(item, ctx) {…}, called once, or once per item if there is function data() {return [...]}; optional async function setup(ctx), whose result is ctx.state. ` +
	`Helpers: await send({method, url, headers, query, json, form, body, from}) → {status, ok, headers (lower case), body, json(), time, exchangeId}; ` +
	`from: exchange ID whose captured headers and login are reused on the same server (url may then be a path); ` +
	`expect(x).toBe/toEqual/toContain/toMatch/toBeLessThan/toHaveStatus/toHaveProperty(…), also .not; log(…); await sleep(ms); range(a, b); randomString(n); uuid(). fetch and imports don't exist.`

type scriptRun struct {
	ctx     context.Context
	sid     string
	name    string
	doc     json.RawMessage
	hosts   []string
	refs    []int         // artifacts named in the script the user approved
	origins []string      // hosts the user was shown for them, see artifacts.Host
	claimed chan struct{} // closed when a tab took it
	gone    chan struct{} // closed when that tab went away
	result  chan scriptResult

	mu    sync.Mutex
	taken bool
	most  int
	used  int
}

type scriptResult struct {
	Status  string   `json:"status"` // done, stopped or error
	Message string   `json:"message"`
	Total   int      `json:"total"`
	Passed  int      `json:"passed"`
	Failed  int      `json:"failed"`
	Errors  int      `json:"errors"`
	Logs    []string `json:"logs"`
	Rows    []struct {
		Item       string   `json:"item"`
		Status     int      `json:"status"`
		TimeMs     float64  `json:"timeMs"`
		Pass       bool     `json:"pass"`
		Error      string   `json:"error"`
		Checks     []string `json:"checks"` // failed ones
		ExchangeID uint64   `json:"exchangeId"`
		Returned   string   `json:"returned"`
		Logs       []string `json:"logs"`
	} `json:"rows"`
}

type runScriptArgs struct {
	Script, Name string
	Hosts        []string
	MaxRequests  int
}

var scriptData = regexp.MustCompile(`\bfunction\s*\*?\s*data\s*\(`)

// prepareScript fixes the script's text, so that what the user approves is what runs, even if the saved
// script changes in the meantime.
func (s *Server) prepareScript(sid string, raw json.RawMessage) (string, func(context.Context) (string, error), error) {
	var a runScriptArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", nil, fmt.Errorf("bad arguments: %w", err)
	}
	if (a.Script == "") == (a.Name == "") {
		return "", nil, errors.New("give either script or name")
	}
	if a.MaxRequests < 1 || a.MaxRequests > maxScriptRequests {
		return "", nil, fmt.Errorf("maxRequests must be 1 to %d", maxScriptRequests)
	}
	if len(a.Hosts) == 0 {
		return "", nil, errors.New("give the hosts the script contacts")
	}
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", nil, err
	}
	seen := map[string]bool{}
	for _, su := range sess.List(store.Filter{}) {
		seen[strings.ToLower(su.Host)] = true
	}
	r := &scriptRun{sid: sid, name: a.Name, most: a.MaxRequests, claimed: make(chan struct{}), gone: make(chan struct{}), result: make(chan scriptResult, 1)}
	hosts := []string{}
	for _, h := range a.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if u, err := url.Parse("http://" + h); err != nil || h == "" || u.Host != h || strings.Contains(h, "*") {
			return "", nil, fmt.Errorf("%q is not a host name with an optional port", h)
		}
		r.hosts = append(r.hosts, h)
		if !seen[h] {
			h += " (⚠ not in the captured traffic)"
		}
		hosts = append(hosts, h)
	}
	title, script := "New script", a.Script
	if a.Name != "" {
		title = fmt.Sprintf("Saved script %q", a.Name)
		if r.doc, err = s.Scripts.Get(a.Name); err != nil {
			return "", nil, err
		}
		var d struct {
			Mode, Script string
			Data         struct {
				Source, Text string
				FileText     *string
			}
		}
		if err := json.Unmarshal(r.doc, &d); err != nil {
			return "", nil, err
		}
		if d.Mode == "raw" {
			return "", nil, fmt.Errorf("%q is a raw request, not a script; use send_raw", a.Name)
		}
		script = d.Script
		if d.Data.Source != "none" && d.Data.Source != "script" { // the items can decide what is sent
			if d.Data.FileText != nil {
				d.Data.Text = *d.Data.FileText
			}
			script += "\n\nRuns once for each item of this " + d.Data.Source + " data:\n" + d.Data.Text
		}
	} else {
		r.name = "script"
		source := "none"
		if scriptData.MatchString(a.Script) {
			source = "script"
		}
		r.doc, _ = json.Marshal(map[string]any{"version": 2, "mode": "script", "script": a.Script, "data": map[string]string{"source": source}})
	}
	r.refs = refIDs(script)
	_, used, err := s.fill(sid, nil, script, asIs)
	if err != nil {
		return "", nil, err
	}
	for _, h := range r.hosts {
		if strings.Contains(strings.ToLower(script), "http://"+h) {
			h = "http://" + h
		}
		r.origins = append(r.origins, h)
	}
	text := fmt.Sprintf("%s\nMay contact only: %s\nAt most %d requests, possibly with captured logins%s\n\n%s", title, strings.Join(hosts, ", "), a.MaxRequests, usedText(used, r.origins), script)
	return text, func(ctx context.Context) (string, error) { return s.launchScript(ctx, r) }, nil
}

func (s *Server) launchScript(ctx context.Context, r *scriptRun) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, scriptTime)
	defer cancel() // ends everything the script still sends, and tells the tab to stop
	r.ctx = runCtx
	s.scriptMu.Lock()
	s.scriptSeq++
	n := s.scriptSeq
	id := strconv.Itoa(n)
	if s.scriptRuns == nil {
		s.scriptRuns, s.scriptOut = map[string]*scriptRun{}, map[int][]string{}
	}
	s.scriptRuns[id] = r
	s.scriptMu.Unlock()
	defer func() {
		s.scriptMu.Lock()
		delete(s.scriptRuns, id)
		s.scriptMu.Unlock()
	}()
	s.Hub.Publish(store.Event{Type: "ai-script", Data: map[string]string{"id": id}})
	select {
	case <-r.claimed:
	case <-time.After(s.scriptClaim()):
		return "", errors.New("the script did not run: scripts run in a ProxyScope browser tab, and none is open")
	case <-runCtx.Done():
		return "", runCtx.Err()
	}
	var res scriptResult
	select {
	case res = <-r.result:
	case <-r.gone:
		select {
		case res = <-r.result: // it finished and then left
		default:
			return "", fmt.Errorf("the ProxyScope tab was closed or reloaded while the script ran; %d requests were sent", r.sent())
		}
	case <-runCtx.Done():
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("the script was stopped after %s; %d requests were sent", scriptTime, r.sent())
	}
	lines := res.lines()
	s.scriptMu.Lock()
	s.scriptOut[n] = lines
	delete(s.scriptOut, n-keptOutputs)
	s.scriptMu.Unlock()
	head := fmt.Sprintf("run %d %s: %d items, %d passed, %d with failed checks, %d errors; %d of %d requests used\n",
		n, res.Status, res.Total, res.Passed, res.Failed, res.Errors, r.sent(), r.most)
	if res.Message != "" {
		head += clipText(res.Message, 1000) + "\n"
	}
	return head + pageRows(len(lines), 0, 30, func(i int) string { return lines[i] }), nil
}

func (s *Server) scriptClaim() time.Duration {
	if s.scriptWait > 0 {
		return s.scriptWait // tests
	}
	return 10 * time.Second
}

func (r *scriptRun) sent() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.used
}

func (res *scriptResult) lines() []string {
	lines := []string{}
	for _, l := range res.Logs {
		lines = append(lines, "log: "+clipText(l, 500))
	}
	for i, row := range res.Rows {
		l := fmt.Sprintf("%d. ok", i+1)
		if !row.Pass {
			l = fmt.Sprintf("%d. FAILED", i+1)
		}
		if row.Item != "" {
			l += " item " + clipText(row.Item, 100)
		}
		if row.Status > 0 {
			l += fmt.Sprintf(", status %d in %.0f ms", row.Status, row.TimeMs)
		}
		if row.ExchangeID > 0 {
			l += fmt.Sprintf(", #%d", row.ExchangeID)
		}
		if row.Error != "" {
			l += ", error: " + clipText(row.Error, 300)
		}
		for _, c := range row.Checks {
			l += ", failed: " + clipText(c, 200)
		}
		if row.Returned != "" {
			l += ", returned " + clipText(row.Returned, 1000)
		}
		for _, x := range row.Logs {
			l += "\n  log: " + clipText(x, 500)
		}
		lines = append(lines, l)
	}
	return lines
}

func (s *Server) aiScriptOutput(_ context.Context, _ string, a struct {
	Run, Offset, Limit int
	Match              string
}) (string, error) {
	s.scriptMu.Lock()
	lines, ok := s.scriptOut[a.Run]
	s.scriptMu.Unlock()
	if !ok {
		return "", fmt.Errorf("there is no output of run %d; the last %d runs are kept", a.Run, keptOutputs)
	}
	lines = slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.Contains(strings.ToLower(l), strings.ToLower(a.Match)) })
	return pageRows(len(lines), a.Offset, limitOr(a.Limit, 30, 200), func(i int) string { return lines[i] }), nil
}

// send performs one request of the script, within the limits the user approved.
func (r *scriptRun) send(s *Server, rq repeater.Request, from uint64) repeater.Result {
	fail := func(format string, args ...any) repeater.Result {
		return repeater.Result{Headers: []capture.Header{}, Error: fmt.Sprintf(format, args...)}
	}
	used, err := s.fillRequest(r.sid, r.refs, &rq)
	if err != nil {
		return fail("not sent: %v", err)
	}
	if from != 0 {
		a := sendArgs{From: from, Method: rq.Method, URL: rq.URL, Headers: map[string]*string{}}
		for _, h := range rq.Headers {
			a.Headers[h.Name] = &h.Value
		}
		if rq.Body != "" || rq.BodyBase64 != "" {
			a.Body = &rq.Body
		}
		built, _, err := s.buildRequest(r.sid, a)
		if err != nil {
			return fail("%v", err)
		}
		if rq.BodyBase64 != "" {
			built.BodyBase64 = rq.BodyBase64
		}
		built.TimeoutMs, built.RunID = rq.TimeoutMs, rq.RunID
		rq = built
	}
	u, err := url.Parse(rq.URL)
	if err != nil {
		return fail("%v", err)
	}
	if !slices.Contains(r.hosts, strings.ToLower(u.Host)) {
		return fail("not sent: the user approved only these hosts: %s", strings.Join(r.hosts, ", "))
	}
	if s.ownAddress(r.ctx, rq.URL) {
		return fail("not sent: %v", errOwnAddress)
	}
	origin := artifacts.Host(rq.URL)
	for _, it := range used {
		if len(unseen(it, []string{origin})) > 0 && !slices.Contains(r.origins, origin) {
			return fail("not sent: artifact %d is secret and was never seen on %s; write that address in full in the script, so that the user can approve it", it.ID, origin)
		}
	}
	r.mu.Lock()
	if r.used >= r.most {
		r.mu.Unlock()
		return fail("not sent: the approved limit of %d requests is reached", r.most)
	}
	r.used++
	r.mu.Unlock()
	// A redirect could lead to a host that wasn't approved, and everything must be on record.
	rq.FollowRedirects, rq.Record, rq.Tags = false, true, []string{"ai"}
	res := s.Repeater.Send(r.ctx, rq)
	s.conceal(&res, used)
	return res
}

func (s *Server) script(id string) *scriptRun {
	s.scriptMu.Lock()
	defer s.scriptMu.Unlock()
	return s.scriptRuns[id]
}

// aiScriptRun hands a script to the first tab that asks. The answer stays open while the script runs, so
// that each side notices when the other one ends it.
func (s *Server) aiScriptRun(w http.ResponseWriter, req *http.Request) {
	r := s.script(req.PathValue("id"))
	if r != nil {
		r.mu.Lock()
		taken := r.taken
		r.taken = true
		r.mu.Unlock()
		if taken {
			r = nil
		}
	}
	if r == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "another tab runs this script"})
		return
	}
	defer close(r.gone)
	close(r.claimed)
	writeJSON(w, http.StatusOK, map[string]any{"name": r.name, "doc": r.doc})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	select {
	case <-r.ctx.Done():
	case <-req.Context().Done():
	}
}

func (s *Server) aiScriptResult(w http.ResponseWriter, req *http.Request) {
	r := s.script(req.PathValue("id"))
	if r == nil {
		writeErr(w, store.ErrNotFound)
		return
	}
	var res scriptResult
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 16<<20)).Decode(&res); err != nil {
		res = scriptResult{Status: "error", Message: "the output could not be read: " + err.Error()}
	}
	select {
	case r.result <- res:
	default:
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}
