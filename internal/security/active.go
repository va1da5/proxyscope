package security

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/store"
)

// SendFunc sends one request (repeater.Sender.Send).
type SendFunc func(context.Context, repeater.Request) repeater.Result

var (
	errNoTargets = errors.New("active scanning is off: add active targets (URL prefixes) in the security settings first")
	// errExpired: requests that worked in the capture now get 401/403. The scan pauses so the user can refresh credentials.
	errExpired = errors.New("requests that succeeded in the capture now get 401/403: the credentials look expired. Update the auth profiles or capture a fresh login, then resume")
	errStopped = errors.New("stopped")
	// errRefused: one baseline refused although the capture succeeded. The endpoint is not done:
	// if the refusals turn into errExpired, the job goes back and retries it.
	errRefused = errors.New("baseline refused")
)

const (
	maxParamsPerEndpoint = 20
	expiredAfter         = 3                   // consecutive refused baselines
	probeHost            = "psx-probe.invalid" // reserved TLD: never resolves, so redirects there go nowhere
)

// prober sends probe requests. Every request passes target, method and rate checks here, and
// redirects are never followed, so a probe can't be led to a host outside the targets.
type prober struct {
	send     SendFunc
	targets  rules.Scope
	methods  map[string]bool
	profiles map[string]map[string]string
	interval time.Duration
	mu       sync.Mutex // guards last, sent, profiles and primary while discovery runs in parallel
	primary  string
	gate     func(context.Context) (resumed bool, err error) // blocks while paused; errStopped when stopped
	reload   func() ActiveSettings                           // fresh profiles after a pause (nil: keep)
	last     time.Time
	sent     int
	refused  int // consecutive baselines refused although the capture succeeded
}

func newProber(set ActiveSettings, send SendFunc, gate func(context.Context) (bool, error)) (*prober, error) {
	if len(set.Targets) == 0 {
		return nil, errNoTargets
	}
	sc, err := rules.NormalizeScope(rules.Scope{Include: set.Targets})
	if err != nil {
		return nil, fmt.Errorf("active targets: %w", err)
	}
	p := &prober{send: send, targets: sc, methods: map[string]bool{}, profiles: set.Profiles, primary: set.Primary,
		interval: time.Duration(float64(time.Second) / set.rate()), gate: gate}
	for _, m := range set.EffectiveMethods() {
		p.methods[m] = true
	}
	return p, nil
}

func (p *prober) allowed(method, rawURL string) bool {
	if !p.methods[method] || len(p.targets.Include) == 0 {
		return false
	}
	ok, err := rules.TestScope(p.targets, rawURL)
	return err == nil && ok
}

var errSkip = errors.New("not allowed")

// wait blocks while the scan is paused. After a pause it reloads the profiles, since the user
// may have pasted fresh credentials.
func (p *prober) wait(ctx context.Context) error {
	resumed, err := p.gate(ctx)
	if err == nil && resumed && p.reload != nil {
		set := p.reload()
		p.mu.Lock()
		p.profiles, p.primary = set.Profiles, set.Primary
		p.mu.Unlock()
	}
	return err
}

// identity returns the current profiles and primary profile (they change when a paused scan
// resumes with refreshed credentials, possibly while other workers run).
func (p *prober) identity() (map[string]map[string]string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.profiles, p.primary
}

// refusal counts a baseline refused although the capture succeeded; it reports whether enough
// refusals came in a row (across workers) to call the credentials expired.
func (p *prober) refusal(refused bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !refused {
		p.refused = 0
		return false
	}
	if p.refused++; p.refused >= expiredAfter {
		p.refused = 0
		return true
	}
	return false
}

// sentCount is the number of probe requests sent so far.
func (p *prober) sentCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sent
}

// do sends rq if its method and URL are allowed. Probe traffic is recorded with the tags probe and probe:<rule>.
func (p *prober) do(ctx context.Context, rq repeater.Request, rule string) (repeater.Result, error) {
	if !p.allowed(rq.Method, rq.URL) {
		return repeater.Result{}, errSkip
	}
	if err := p.wait(ctx); err != nil {
		return repeater.Result{}, err
	}
	// Reserve the next send slot under the lock, so parallel discovery workers share one rate limit.
	p.mu.Lock()
	slot := p.last.Add(p.interval)
	if now := time.Now(); slot.Before(now) {
		slot = now
	}
	p.last = slot
	p.sent++
	p.mu.Unlock()
	if err := sleepCtx(ctx, time.Until(slot)); err != nil {
		return repeater.Result{}, err
	}
	rq.FollowRedirects = false
	rq.Record, rq.Tags = true, []string{"probe", "probe:" + rule}
	timeout := probeTimeout
	if d, ok := ctx.Value(timeoutKey{}).(time.Duration); ok {
		timeout = d
	}
	rq.TimeoutMs = int(timeout / time.Millisecond)
	return p.send(ctx, rq), nil
}

// ---------- work list ----------

type endpoint struct {
	key string
	id  uint64 // captured exchange to replay
}

var staticExt = map[string]bool{".js": true, ".mjs": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
	".map": true, ".mp4": true, ".webm": true, ".mp3": true, ".pdf": true}

// activeWork lists the hosts and distinct endpoints of sess that probes may target, in a stable order.
func activeWork(sess *store.Session, p *prober) (hosts []string, eps []endpoint) {
	seenHost, seenEp := map[string]bool{}, map[string]bool{}
	for _, su := range sess.List(store.Filter{}) {
		if su.Kind != "http" || su.Status == 0 || slices.Contains(su.Tags, "probe") {
			continue
		}
		u, err := url.Parse(su.URL)
		if err != nil {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if !seenHost[origin] && p.allowed("GET", origin+"/") {
			seenHost[origin] = true
			hosts = append(hosts, origin)
		}
		ct := mediaType(su.ContentType)
		if !p.allowed(su.Method, su.URL) || Destructive(u) || staticExt[strings.ToLower(path.Ext(u.Path))] ||
			strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "font/") || ct == "text/css" || strings.Contains(ct, "javascript") {
			continue
		}
		key := endpointKey(su.Method, u)
		if !seenEp[key] {
			seenEp[key] = true
			eps = append(eps, endpoint{key: key, id: su.ID})
		}
	}
	return hosts, eps
}

// destructivePath matches URLs that end a session or change data even with GET (/logout,
// /account/delete…). Probing or crawling them would log the scan out or destroy test data.
var destructivePath = regexp.MustCompile(`(?i)(?:^|[/_-])(?:log-?out|sign-?out|log-?off|sign-?off|delete|remove|destroy|unsubscribe|deactivate|revoke|disable)(?:$|[/._?-])`)

// Destructive reports whether requesting u may end a session or change data.
func Destructive(u *url.URL) bool { return destructivePath.MatchString(u.Path) }

// endpointKey identifies an endpoint: method, origin, path pattern and parameter names.
func endpointKey(method string, u *url.URL) string {
	params := []string{}
	for k := range u.Query() {
		params = append(params, k)
	}
	sort.Strings(params)
	return method + " " + u.Scheme + "://" + u.Host + pathPattern(u.Path) + "?" + strings.Join(params, "&")
}

// schemaWork loads the schemas and returns their operations that aren't captured endpoints already.
func (p *prober) schemaWork(ctx context.Context, sess *store.Session, sources []string, have map[string]bool) ([]endpoint, []apiOp, []string, error) {
	ops, notes, err := p.loadSchemas(ctx, sess, sources)
	var eps []endpoint
	var keep []apiOp
	for _, op := range ops {
		u, perr := url.Parse(op.url)
		if perr != nil {
			continue
		}
		if Destructive(u) {
			if len(op.findings) == 0 {
				continue
			}
			op.noProbe = true // keep its schema findings, but never send it
		}
		key := endpointKey(op.method, u)
		if op.method == "POST" && strings.Contains(op.body, `"query"`) { // GraphQL operations share one URL
			key += " " + op.body[:min(len(op.body), 120)]
		}
		if have[key] && len(op.findings) == 0 {
			continue
		}
		have[key] = true
		eps = append(eps, endpoint{key: "schema " + key})
		keep = append(keep, op)
	}
	return eps, keep, notes, err
}

// ---------- probes ----------

// baseRequest turns a captured exchange into a replayable request (minus Host: the URL decides the target).
func baseRequest(ex *capture.Exchange) repeater.Request {
	rq := repeater.Request{Method: ex.Request.Method, URL: ex.Request.URL, Body: string(ex.Request.Body)}
	for _, h := range ex.Request.Headers {
		if !strings.EqualFold(h.Name, "Host") {
			rq.Headers = append(rq.Headers, h)
		}
	}
	return rq
}

func withHeaders(rq repeater.Request, drop []string, add map[string]string) repeater.Request {
	out := rq
	out.Headers = nil
	for _, h := range rq.Headers {
		skip := false
		for _, d := range drop {
			skip = skip || strings.EqualFold(h.Name, d)
		}
		for k := range add {
			skip = skip || strings.EqualFold(h.Name, k)
		}
		if !skip {
			out.Headers = append(out.Headers, h)
		}
	}
	for k, v := range add {
		out.Headers = append(out.Headers, capture.Header{Name: k, Value: v})
	}
	return out
}

func header(hs []capture.Header, name string) string { return capture.Get(hs, name) }

func ok2xx(r repeater.Result) bool { return r.Error == "" && r.Status >= 200 && r.Status < 300 }

func describe(rq repeater.Request, r repeater.Result) string {
	if r.Error != "" {
		return rq.Method + " " + rq.URL + " → error: " + r.Error
	}
	return fmt.Sprintf("%s %s → %d (%d bytes)", rq.Method, rq.URL, r.Status, len(r.Body))
}

// authHeaders carry identity; anonymous and other-user replays remove all of them.
var authHeaders = []string{"Cookie", "Authorization", "X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token"}

// endpointProbes runs every probe for one captured exchange.
func (p *prober) endpointProbes(ctx context.Context, ex *capture.Exchange) ([]Finding, error) {
	var out []Finding
	if err := p.wait(ctx); err != nil { // before building the request, so it uses credentials refreshed during a pause
		return nil, err
	}
	base := baseRequest(ex)
	profiles, primary := p.identity()
	if hs, ok := profiles[primary]; ok {
		base = withHeaders(base, authHeaders, hs)
	}
	baseline, err := p.do(ctx, base, "baseline")
	if err != nil {
		return nil, err
	}
	if baseline.Error != "" {
		// Timed out or couldn't connect: every other probe of this endpoint would hang the same way.
		// Skipped without counting toward expired credentials, which only 401/403 suggest.
		return nil, nil
	}
	// Expired-session detection: what worked in the capture is now refused.
	refused := ex.HasResponse && ex.Response.Status < 300 && (baseline.Status == 401 || baseline.Status == 403)
	if p.refusal(refused) {
		return nil, errExpired
	}
	if refused {
		return nil, errRefused
	}
	// The other probes of this endpoint get a timeout fitted to its speed, so one slow or
	// hanging endpoint can't hold the scan for 20 s per request.
	ctx = context.WithValue(ctx, timeoutKey{}, fitTimeout(baseline.TimeMs))

	fs, err := p.accessControl(ctx, base, baseline)
	if err != nil {
		return out, err
	}
	out = append(out, fs...)
	if fs, err = p.headerProbes(ctx, base); err != nil {
		return out, err
	}
	out = append(out, fs...)
	fs, err = p.paramProbes(ctx, base, baseline)
	return append(out, fs...), err
}

func (p *prober) accessControl(ctx context.Context, base repeater.Request, baseline repeater.Result) ([]Finding, error) {
	authed := false
	for _, h := range authHeaders {
		authed = authed || header(base.Headers, h) != ""
	}
	if !authed || !ok2xx(baseline) || len(baseline.Body) == 0 {
		return nil, nil
	}
	var out []Finding
	anonRq := withHeaders(base, authHeaders, nil)
	anon, err := p.do(ctx, anonRq, "active-auth-bypass")
	if err != nil {
		return nil, err
	}
	anonOK := ok2xx(anon) && similar(baseline.Body, anon.Body)
	if anonOK {
		if looksProtected(base, baseline) {
			out = append(out, Finding{Rule: "active-auth-bypass", Evidence: "with credentials: " + describe(base, baseline) +
				"\nwithout credentials: " + describe(anonRq, anon) + " — same content"})
		}
		return out, nil // public (or unprotected): user-to-user checks would only repeat this
	}

	profiles, primary := p.identity()
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		hs := profiles[name]
		if name == primary || sameIdentity(base.Headers, hs) {
			continue // the baseline was sent as this profile
		}
		rq := withHeaders(base, authHeaders, hs)
		r, err := p.do(ctx, rq, "active-access-control")
		if err != nil {
			return out, err
		}
		if ok2xx(r) && similar(baseline.Body, r.Body) {
			out = append(out, Finding{Rule: "active-access-control", Where: "as " + name, Evidence: "captured user: " + describe(base, baseline) +
				"\nas " + name + ": " + describe(rq, r) + " — same content\nanonymous: " + describe(anonRq, anon) + " — refused"})
		}
	}

	// Forged JWTs: only meaningful because the anonymous request was refused.
	if tok := bearer(base.Headers); tok != "" {
		parts := strings.Split(tok, ".")
		if len(parts) == 3 {
			forged := map[string]string{
				"active-jwt-none":       base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + ".",
				"active-jwt-unverified": parts[0] + "." + parts[1] + "." + corrupt(parts[2]),
			}
			for _, rule := range []string{"active-jwt-none", "active-jwt-unverified"} {
				rq := withHeaders(base, []string{"Authorization"}, map[string]string{"Authorization": "Bearer " + forged[rule]})
				r, err := p.do(ctx, rq, rule)
				if err != nil {
					return out, err
				}
				if ok2xx(r) && similar(baseline.Body, r.Body) {
					out = append(out, Finding{Rule: rule, Evidence: "forged token " + forged[rule][:min(60, len(forged[rule]))] + "…\n" + describe(rq, r) + " — same content as the real token"})
				}
			}
		}
	}
	return out, nil
}

// protectedPath matches paths that normally need a logged-in user.
var protectedPath = regexp.MustCompile(`(?i)/(?:api|graphql|admin\w*|account\w*|users?|me|profile|settings|dashboard|private|internal|orders?|billing|invoices?|payments?|manage\w*|console|secure|my)(?:[/?.]|$)`)

// looksProtected: the same response with and without credentials is only an auth bypass when
// the endpoint should need them. Browsers send cookies to public pages too, so a public page
// captured while logged in must not be reported.
func looksProtected(rq repeater.Request, r repeater.Result) bool {
	u, err := url.Parse(rq.URL)
	if err != nil {
		return false
	}
	ct := mediaType(header(r.Headers, "Content-Type"))
	return protectedPath.MatchString(u.Path) || strings.Contains(ct, "json") || strings.Contains(ct, "xml")
}

func bearer(hs []capture.Header) string {
	v := header(hs, "Authorization")
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return ""
}

func corrupt(sig string) string {
	if sig == "" {
		return "AAAA"
	}
	b := []byte(sig)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func sameIdentity(hs []capture.Header, profile map[string]string) bool {
	for k, v := range profile {
		if header(hs, k) != v {
			return false
		}
	}
	return len(profile) > 0
}

func (p *prober) headerProbes(ctx context.Context, base repeater.Request) ([]Finding, error) {
	var out []Finding
	origin := "https://" + probeHost
	rq := withHeaders(base, []string{"Origin"}, map[string]string{"Origin": origin})
	r, err := p.do(ctx, rq, "active-cors")
	if err != nil {
		return nil, err
	}
	if header(r.Headers, "Access-Control-Allow-Origin") == origin && strings.EqualFold(header(r.Headers, "Access-Control-Allow-Credentials"), "true") {
		out = append(out, Finding{Rule: "active-cors", Evidence: "Origin: " + origin + "\n" + describe(rq, r) +
			"\nAccess-Control-Allow-Origin: " + origin + "\nAccess-Control-Allow-Credentials: true"})
	}

	rq = withHeaders(base, []string{"X-Forwarded-Host"}, map[string]string{"X-Forwarded-Host": probeHost})
	if r, err = p.do(ctx, rq, "active-host-header"); err != nil {
		return out, err
	}
	if loc := header(r.Headers, "Location"); strings.Contains(loc, probeHost) {
		out = append(out, Finding{Rule: "active-host-header", Evidence: "X-Forwarded-Host: " + probeHost + "\n" + describe(rq, r) + "\nLocation: " + loc})
	} else if i := strings.Index(r.Body, probeHost); i >= 0 {
		out = append(out, Finding{Rule: "active-host-header", Evidence: "X-Forwarded-Host: " + probeHost + "\n" + describe(rq, r) + "\n…" + around(r.Body, i, len(probeHost)) + "…"})
	}
	return out, nil
}

// param is one injectable value: a query parameter, a form field or a top-level JSON string field.
type param struct {
	name, value, where string // where: query, form, json
}

func params(rq repeater.Request) []param {
	var out []param
	if u, err := url.Parse(rq.URL); err == nil {
		for k, vs := range u.Query() {
			if k == "query" && gqlDoc.MatchString(vs[0]) {
				continue // a GraphQL document: payloads go into its variables instead
			}
			if k == "variables" && strings.HasPrefix(vs[0], "{") {
				var vars map[string]any
				if json.Unmarshal([]byte(vs[0]), &vars) == nil {
					for vk, vv := range vars {
						if s, ok := vv.(string); ok {
							out = append(out, param{vk, s, "gql-query"})
						}
					}
				}
				continue
			}
			out = append(out, param{k, vs[0], "query"})
		}
	}
	ct := mediaType(header(rq.Headers, "Content-Type"))
	switch {
	case ct == "application/x-www-form-urlencoded":
		if vs, err := url.ParseQuery(rq.Body); err == nil {
			for k, v := range vs {
				out = append(out, param{k, v[0], "form"})
			}
		}
	case strings.Contains(ct, "json"):
		// shortcut: only top-level string fields are probed; nested objects need a JSON path walker.
		var m map[string]any
		if json.Unmarshal([]byte(rq.Body), &m) == nil {
			if vars, ok := m["variables"].(map[string]any); ok && m["query"] != nil { // GraphQL: inject into variables
				for k, v := range vars {
					if s, ok := v.(string); ok {
						out = append(out, param{k, s, "gql-json"})
					}
				}
				break
			}
			for k, v := range m {
				if s, ok := v.(string); ok {
					out = append(out, param{k, s, "json"})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].where+out[i].name < out[j].where+out[j].name })
	return out[:min(len(out), maxParamsPerEndpoint)]
}

// withParam returns rq with one parameter set to v.
func withParam(rq repeater.Request, pa param, v string) repeater.Request {
	out := rq
	switch pa.where {
	case "query":
		u, _ := url.Parse(rq.URL)
		q := u.Query()
		q.Set(pa.name, v)
		u.RawQuery = q.Encode()
		out.URL = u.String()
	case "form":
		q, _ := url.ParseQuery(rq.Body)
		q.Set(pa.name, v)
		out.Body = q.Encode()
	case "json":
		var m map[string]any
		json.Unmarshal([]byte(rq.Body), &m)
		m[pa.name] = v
		b, _ := json.Marshal(m)
		out.Body = string(b)
	case "gql-json":
		var m map[string]any
		json.Unmarshal([]byte(rq.Body), &m)
		m["variables"].(map[string]any)[pa.name] = v
		b, _ := json.Marshal(m)
		out.Body = string(b)
	case "gql-query":
		u, _ := url.Parse(rq.URL)
		q := u.Query()
		var vars map[string]any
		json.Unmarshal([]byte(q.Get("variables")), &vars)
		vars[pa.name] = v
		b, _ := json.Marshal(vars)
		q.Set("variables", string(b))
		u.RawQuery = q.Encode()
		out.URL = u.String()
	}
	return out
}

var gqlDoc = regexp.MustCompile(`^\s*(?:query|mutation|subscription|\{)`)

var (
	passwdRe   = regexp.MustCompile(`root:[^:\n]*:0:0:`)
	winIniRe   = regexp.MustCompile(`\[(?:fonts|extensions)\]`)
	fileParam  = regexp.MustCompile(`(?i)file|path|page|template|include|doc|folder|dir|load|read|view|lang`)
	redirParam = regexp.MustCompile(`(?i)redir|return|next|url|continue|dest|goto|target|callback|forward|to$`)
)

func (p *prober) paramProbes(ctx context.Context, base repeater.Request, baseline repeater.Result) ([]Finding, error) {
	var out []Finding
	for _, pa := range params(base) {
		fs, err := p.paramProbe(ctx, base, baseline, pa)
		out = append(out, fs...)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// paramProbe runs the payloads for one parameter. A harmless unique value goes first: probes that
// can only succeed when the value comes back (XSS and template injection in the body, CRLF in a
// header) are skipped when it doesn't, and command injection is skipped when the value changes
// nothing at all. SQL, path traversal and redirect probes always run: a value used only in a query,
// or a file name with a fallback page, can still be exploitable.
func (p *prober) paramProbe(ctx context.Context, base repeater.Request, baseline repeater.Result, pa param) ([]Finding, error) {
	var out []Finding
	send := func(v, rule string) (repeater.Request, repeater.Result, error) {
		rq := withParam(base, pa, v)
		r, err := p.do(ctx, rq, rule)
		return rq, r, err
	}
	add := func(rule, ev string) {
		out = append(out, Finding{Rule: rule, Where: pa.where + " " + pa.name, Evidence: ev})
	}

	canary := "psx" + randHex(4)
	_, cr, err := send(pa.value+canary, "canary")
	if err != nil {
		return out, err
	}
	inBody := strings.Contains(cr.Body, canary)
	inHeader := slices.ContainsFunc(cr.Headers, func(h capture.Header) bool { return strings.Contains(h.Value, canary) })
	ignored := !inBody && !inHeader && cr.Error == "" && cr.Status == baseline.Status && cr.Body == baseline.Body

	// Reflected XSS: a unique marker with HTML characters comes back raw in HTML.
	if inBody && strings.Contains(mediaType(header(cr.Headers, "Content-Type")), "html") {
		marker := "psx" + randHex(4) + `'"<x>`
		rq, r, err := send(pa.value+marker, "active-xss")
		if err != nil {
			return out, err
		}
		if i := strings.Index(r.Body, marker); i >= 0 && strings.Contains(mediaType(header(r.Headers, "Content-Type")), "html") {
			add("active-xss", describe(rq, r)+"\n…"+around(r.Body, i, len(marker))+"…")
		}
	}

	// SQL injection: a quote causes a database error the baseline doesn't show.
	for _, q := range []string{"'", `"`} {
		rq, r, err := send(pa.value+q, "active-sqli")
		if err != nil {
			return out, err
		}
		if name, m := sqlError(r.Body); m != "" {
			if _, before := sqlError(baseline.Body); before == "" {
				add("active-sqli", describe(rq, r)+"\n"+name+" error: "+m)
				break
			}
		}
	}
	// Template injection: 1337*1337 evaluated where the value is shown.
	if inBody {
		rq, r, err := send("{{1337*1337}}${1337*1337}<%=1337*1337%>#{1337*1337}", "active-ssti")
		if err != nil {
			return out, err
		}
		if i := strings.Index(r.Body, "1787569"); i >= 0 && !strings.Contains(baseline.Body, "1787569") {
			add("active-ssti", describe(rq, r)+"\n…"+around(r.Body, i, 7)+"…")
		}
	}

	// Command injection: the shell computes 7*191 between markers, so a mere echo of the input
	// doesn't match. Not gated on the echo (a command's output can show without its input), but
	// skipped when the value changes nothing: shown output would have changed the response.
	for _, sep := range []string{";", "|", "$(", "`"} {
		if ignored {
			break
		}
		v := pa.value + sep + "echo psx$((7*191))psx"
		if sep == "$(" {
			v += ")"
		} else if sep == "`" {
			v += "`"
		}
		rq, r, err := send(v, "active-command-injection")
		if err != nil {
			return out, err
		}
		if i := strings.Index(r.Body, "psx1337psx"); i >= 0 {
			add("active-command-injection", describe(rq, r)+"\n…"+around(r.Body, i, 10)+"…")
			break
		}
	}

	// Path traversal, for file-like parameters.
	if fileParam.MatchString(pa.name) || strings.ContainsAny(pa.value, "./\\") {
		for _, v := range []string{"../../../../../../../../../../etc/passwd", "....//....//....//....//....//....//etc/passwd", `..\..\..\..\..\..\..\..\windows\win.ini`} {
			rq, r, err := send(v, "active-path-traversal")
			if err != nil {
				return out, err
			}
			if m := passwdRe.FindStringIndex(r.Body); m != nil && !passwdRe.MatchString(baseline.Body) {
				add("active-path-traversal", describe(rq, r)+"\n…"+around(r.Body, m[0], m[1]-m[0])+"…")
				break
			}
			if m := winIniRe.FindStringIndex(r.Body); m != nil && !winIniRe.MatchString(baseline.Body) {
				add("active-path-traversal", describe(rq, r)+"\n…"+around(r.Body, m[0], m[1]-m[0])+"…")
				break
			}
		}
	}

	// Open redirect, for redirect-like parameters.
	if redirParam.MatchString(pa.name) || strings.HasPrefix(pa.value, "/") || strings.HasPrefix(pa.value, "http") {
		for _, v := range []string{"https://" + probeHost + "/", "//" + probeHost + "/"} {
			rq, r, err := send(v, "active-open-redirect")
			if err != nil {
				return out, err
			}
			if loc, err := url.Parse(header(r.Headers, "Location")); err == nil && r.Status >= 300 && r.Status < 400 && loc.Hostname() == probeHost {
				add("active-open-redirect", describe(rq, r)+"\nLocation: "+loc.String())
				break
			}
		}
	}

	// Header injection, where the value lands in a response header.
	if inHeader {
		rq, r, err := send(pa.value+"\r\nX-Psx-Injected: 1", "active-crlf")
		if err != nil {
			return out, err
		}
		if header(r.Headers, "X-Psx-Injected") != "" {
			add("active-crlf", describe(rq, r)+"\nresponse header X-Psx-Injected: "+header(r.Headers, "X-Psx-Injected"))
		}
	}
	return out, nil
}

func sqlError(body string) (string, string) {
	lower := strings.ToLower(body)
	for _, s := range sqlRes {
		if m := s.find(body, lower); m != "" {
			return s.name, m
		}
	}
	return "", ""
}

func around(s string, i, n int) string {
	return s[max(0, i-60):min(len(s), i+n+60)]
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

const probeWhere = "found by probe"

// hostPaths are requested once per target host; their responses go through the passive
// rules, which decide by signature whether a file or page is really exposed.
var hostPaths = []string{"/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/.htpasswd", "/web.config",
	"/phpinfo.php", "/info.php", "/server-status", "/actuator", "/actuator/env", "/elmah.axd", "/trace.axd",
	"/_profiler", "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs"}

var hostRules = map[string]bool{"exposed-sensitive-file": true, "exposed-debug-endpoint": true, "api-spec-exposed": true,
	"directory-listing": true, "graphql-introspection": true}

// hostProbes requests well-known sensitive paths on one origin. Each result carries the
// synthetic exchange it came from, for grouping.
func (p *prober) hostProbes(ctx context.Context, origin string) (exs []*capture.Exchange, fss [][]Finding, specs []string, err error) {
	try := func(rq repeater.Request, rule string) error {
		r, err := p.do(ctx, rq, rule)
		if errors.Is(err, errSkip) {
			return nil
		}
		if err != nil || r.Error != "" {
			return err
		}
		if r.Status == 200 && isSchema([]byte(r.Body)) {
			specs = append(specs, rq.URL) // loaded again by loadSchemas, through the same checks
		}
		ex := resultExchange(rq, r)
		var keep []Finding
		for _, f := range Check(ex) {
			if hostRules[f.Rule] {
				f.Where = probeWhere // tells these apart from the same rule found in captured traffic
				keep = append(keep, f)
			}
		}
		if len(keep) > 0 {
			exs, fss = append(exs, ex), append(fss, keep)
		}
		return nil
	}
	for _, pth := range hostPaths {
		if err := try(repeater.Request{Method: "GET", URL: origin + pth}, "host-paths"); err != nil {
			return exs, fss, specs, err
		}
	}
	q, _ := json.Marshal(map[string]string{"query": introspectionQuery})
	gql := repeater.Request{Method: "POST", URL: origin + "/graphql", Body: string(q),
		Headers: []capture.Header{{Name: "Content-Type", Value: "application/json"}}}
	err = try(gql, "graphql-introspection")
	return exs, fss, specs, err
}

// resultExchange builds an exchange from a probe so passive rules and grouping can use it.
func resultExchange(rq repeater.Request, r repeater.Result) *capture.Exchange {
	ex := &capture.Exchange{ID: r.ExchangeID, Kind: capture.KindHTTP, HasResponse: true}
	ex.Request.Method, ex.Request.URL, ex.Request.Headers, ex.Request.Body = rq.Method, rq.URL, rq.Headers, []byte(rq.Body)
	ex.Response.Status = r.Status
	for _, h := range r.Headers {
		if !strings.EqualFold(h.Name, "Content-Encoding") { // the body is already decoded
			ex.Response.Headers = append(ex.Response.Headers, h)
		}
	}
	body := []byte(r.Body)
	if r.BodyBase64 != "" {
		body, _ = base64.StdEncoding.DecodeString(r.BodyBase64)
	}
	ex.Response.Body, ex.Response.BodySize = body, int64(len(body))
	return ex
}

// similar reports whether two response bodies carry the same content, ignoring small dynamic
// parts (timestamps, tokens): word-set overlap of at least 90% and lengths within 20%.
func similar(a, b string) bool {
	if a == b {
		return true
	}
	la, lb := len(a), len(b)
	if la == 0 || lb == 0 || float64(min(la, lb))/float64(max(la, lb)) < 0.8 {
		return false
	}
	words := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, w := range wordRe.FindAllString(s[:min(len(s), 256<<10)], -1) {
			m[w] = true
		}
		return m
	}
	x, y := words(a), words(b)
	inter := 0
	for w := range x {
		if y[w] {
			inter++
		}
	}
	union := len(x) + len(y) - inter
	return union > 0 && float64(inter)/float64(union) >= 0.9
}

var wordRe = regexp.MustCompile(`[A-Za-z0-9_@.\-]{2,}`)

func appendNew(list []string, vs ...string) []string {
	for _, v := range vs {
		if !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}

// probeTimeout applies until an endpoint's own speed is known (fitTimeout). A variable for tests.
var probeTimeout = 10 * time.Second

type timeoutKey struct{}

// fitTimeout is the probe timeout for an endpoint whose baseline took ms: 4× that plus 2 s,
// between 5 and 20 s.
func fitTimeout(ms float64) time.Duration {
	d := time.Duration(ms*4)*time.Millisecond + 2*time.Second
	return min(max(d, 5*time.Second), 20*time.Second)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
