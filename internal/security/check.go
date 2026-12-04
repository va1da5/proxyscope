package security

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"proxyscope/internal/capture"
)

// Finding is one rule hit on one exchange.
type Finding struct {
	Rule string
	// Where narrows the finding inside the exchange (a cookie, parameter or header name);
	// it is part of the grouping key.
	Where    string
	Evidence string
}

const (
	maxScanBody = 2 << 20 // bytes of a decoded body that text rules look at
	maxEvidence = 300
)

// Check runs every passive rule on one exchange.
func Check(ex *capture.Exchange) []Finding {
	fs, _ := check(ex, nil)
	return fs
}

// check runs the rules. With a cache, the body rules of a response already seen (same request
// and same body) are replayed instead of run; hit reports that.
func check(ex *capture.Exchange, cache *bodyCache) (out []Finding, hit bool) {
	if ex.Kind == capture.KindTunnel || slices.Contains(ex.Tags, "probe") { // probe traffic is judged by the active scan
		return nil, false
	}
	u, err := url.Parse(ex.Request.URL)
	if err != nil {
		return nil, false
	}
	c := &checker{ex: ex, u: u, q: u.Query()}
	c.https = u.Scheme == "https" || u.Scheme == "wss"
	c.local = isLocal(u.Hostname())
	c.reqBody = bodyText(&ex.Request.Message)
	c.request()
	if ex.HasResponse {
		c.ctype = mediaType(capture.Get(ex.Response.Headers, "Content-Type"))
		c.html = c.ctype == "text/html" || c.ctype == "application/xhtml+xml"
		c.js = strings.Contains(c.ctype, "javascript") || c.ctype == "text/ecmascript"
		var key uint64
		var cached bodyEntry
		if cache != nil {
			key = responseKey(ex)
			cached, hit = cache.get(key)
		}
		if textual(c.ctype) && !hit {
			c.body = bodyText(&ex.Response.Message)
		}
		c.response(cache, key, hit, cached)
	}
	return c.out, hit
}

type checker struct {
	ex            *capture.Exchange
	u             *url.URL
	q             url.Values
	https, local  bool
	reqBody, body string // decoded, capped; body is "" for non-text responses
	ctype         string
	html, js      bool
	out           []Finding
}

func (c *checker) add(rule, where, evidence string) {
	if len(evidence) > maxEvidence {
		evidence = evidence[:maxEvidence] + "…"
	}
	c.out = append(c.out, Finding{Rule: rule, Where: where, Evidence: evidence})
}

func (c *checker) reqHeader(name string) string { return capture.Get(c.ex.Request.Headers, name) }
func (c *checker) respHeader(name string) string {
	return capture.Get(c.ex.Response.Headers, name)
}

// ---------- request side ----------

var sensitiveParams = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "pass": true, "secret": true, "client_secret": true,
	"token": true, "access_token": true, "id_token": true, "refresh_token": true, "auth_token": true,
	"api_key": true, "apikey": true, "api-key": true, "session": true, "sessionid": true, "session_id": true,
	"sid": true, "jsessionid": true, "phpsessid": true,
}

var ssrfParams = map[string]bool{
	"url": true, "uri": true, "link": true, "src": true, "source": true, "feed": true, "webhook": true,
	"callback_url": true, "image_url": true, "imageurl": true, "img": true, "target": true, "proxy": true,
	"fetch": true, "host": true, "endpoint": true, "file": true, "path": true, "load": true, "remote": true,
}

var (
	jwtRe       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)
	jsessionRe  = regexp.MustCompile(`(?i);(jsessionid|phpsessid|sid)=[^/?;]+`)
	phpSerialRe = regexp.MustCompile(`^(?:a:\d+:\{|O:\d+:"[^"]+":\d+:\{)`)
	passwordKey = regexp.MustCompile(`(?i)(?:^|[&"'])(?:password|passwd|pwd)["']?\s*[=:]`)
)

func (c *checker) request() {
	// Secrets in the URL.
	for k, vs := range c.q {
		if sensitiveParams[strings.ToLower(k)] && len(vs) > 0 && vs[0] != "" {
			c.add("sensitive-data-in-url", k, k+"="+vs[0])
		}
	}
	if m := jsessionRe.FindString(c.u.Path); m != "" {
		c.add("sensitive-data-in-url", "path session id", m)
	}
	if m := jwtRe.FindString(c.u.RawQuery); m != "" {
		c.add("sensitive-data-in-url", "jwt", m)
	}

	// Cleartext credentials and WebSocket.
	if !c.https && !c.local {
		if v := c.reqHeader("Authorization"); v != "" {
			c.add("cleartext-credentials", "Authorization header", v)
		}
		if passwordKey.MatchString(c.reqBody) {
			c.add("cleartext-credentials", "password in body", "request body contains a password field")
		}
		if c.ex.Kind == capture.KindWebSocket {
			c.add("insecure-websocket", "", c.ex.Request.URL)
		}
	}

	// JWTs the client sends.
	if v := c.reqHeader("Authorization"); len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		c.jwt(strings.TrimSpace(v[7:]), "Authorization header")
	}
	for _, ck := range parseCookies(c.reqHeader("Cookie")) {
		c.jwt(ck.Value, "cookie "+ck.Name)
		c.serialized(ck.Value, "cookie "+ck.Name)
		c.clientRole(ck.Value, "cookie "+ck.Name)
	}

	// Serialized objects and URL-valued parameters.
	for k, vs := range c.q {
		for _, v := range vs {
			c.serialized(v, "parameter "+k)
			if ssrfParams[strings.ToLower(k)] && (strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) {
				c.add("ssrf-candidate", k, k+"="+v)
			}
		}
	}
	if strings.HasPrefix(c.reqBody, "\xac\xed\x00\x05") {
		c.add("serialized-object", "request body", "Java serialization stream (AC ED 00 05)")
	}
	c.requestOWASP()
}

func (c *checker) serialized(v, where string) {
	if strings.HasPrefix(v, "rO0AB") {
		c.add("serialized-object", where, "Java serialized object (base64 rO0AB…): "+v)
	} else if phpSerialRe.MatchString(v) {
		c.add("serialized-object", where, "PHP serialized value: "+v)
	} else if dec, err := url.QueryUnescape(v); err == nil && dec != v && phpSerialRe.MatchString(dec) {
		c.add("serialized-object", where, "PHP serialized value: "+dec)
	}
}

var sensitiveClaims = regexp.MustCompile(`(?i)^(password|passwd|pwd|secret|client_secret|ssn|credit_?card|card_?number|cvv|private_?key)$`)

// jwt checks a value that may be a JWT.
func (c *checker) jwt(v, where string) {
	v = strings.Trim(strings.TrimSpace(v), `"`)
	parts := strings.Split(v, ".")
	if len(parts) != 3 || !strings.HasPrefix(v, "eyJ") {
		return
	}
	var hdr struct{ Alg string }
	if json.Unmarshal(b64url(parts[0]), &hdr) != nil || hdr.Alg == "" {
		return
	}
	short := v[:min(len(v), 40)] + "…"
	if strings.EqualFold(hdr.Alg, "none") {
		c.add("jwt-alg-none", where, short)
	}
	if secret, ok := jwtWeakSecret(hdr.Alg, parts); ok {
		c.add("jwt-weak-secret", where, short+" verifies with the secret "+strconv.Quote(secret))
	}
	var claims map[string]any
	if json.Unmarshal(b64url(parts[1]), &claims) != nil {
		return
	}
	exp, hasExp := claims["exp"].(float64)
	iat, hasIat := claims["iat"].(float64)
	if !hasExp {
		c.add("jwt-no-exp", where, short)
	} else if hasIat && exp-iat > 7*24*3600 {
		c.add("jwt-long-lived", where, short+" valid for "+(time.Duration(exp-iat)*time.Second).String())
	}
	for k := range claims {
		if sensitiveClaims.MatchString(k) {
			c.add("jwt-sensitive-claims", where, "claim "+k+" in "+short)
		}
	}
}

// ---------- response side ----------

func (c *checker) response(cache *bodyCache, key uint64, hit bool, cached bodyEntry) {
	status := c.ex.Response.Status
	ok := status >= 200 && status < 300
	hasBody := c.ex.Response.BodySize > 0

	if c.html && ok {
		c.pageHeaders()
	}
	if ok && hasBody {
		if c.respHeader("X-Content-Type-Options") == "" {
			c.add("nosniff-missing", "", c.ex.Request.URL)
		}
		if c.respHeader("Content-Type") == "" {
			c.add("content-type-missing", "", c.ex.Request.URL)
		}
	}
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
		if v := c.respHeader(h); strings.ContainsAny(v, "0123456789") {
			c.add("version-disclosure", h, h+": "+v)
		}
	}
	c.cookies()
	c.cors()
	c.responseOWASP()
	c.redirect()
	c.caching(ok)

	// Everything below depends only on the request line, status and body, so a response seen
	// before replays its findings (counts stay right) instead of running the rules again.
	entry := cached
	if !hit {
		n := len(c.out)
		entry.refMeta = strings.Contains(strings.ToLower(c.body), `name="referrer"`)
		c.knownPaths(status)
		if c.body != "" {
			c.bodyRules(ok)
		}
		entry.fs = append([]Finding(nil), c.out[n:]...)
		c.out = c.out[:n]
		if cache != nil {
			cache.put(key, entry)
		}
	}
	c.out = append(c.out, entry.fs...)
	if c.html && ok && c.respHeader("Referrer-Policy") == "" && !entry.refMeta {
		c.add("referrer-policy-missing", "", c.ex.Request.URL)
	}
}

func (c *checker) pageHeaders() {
	if c.https {
		if hsts := c.respHeader("Strict-Transport-Security"); hsts == "" {
			c.add("hsts-missing", "", c.ex.Request.URL)
		} else if age := directiveInt(hsts, "max-age"); age < 15552000 {
			c.add("hsts-weak", "", "Strict-Transport-Security: "+hsts)
		}
	}
	csp := c.respHeader("Content-Security-Policy")
	switch {
	case csp == "" && c.respHeader("Content-Security-Policy-Report-Only") != "":
		c.add("csp-report-only", "", "Content-Security-Policy-Report-Only: "+c.respHeader("Content-Security-Policy-Report-Only"))
	case csp == "":
		c.add("csp-missing", "", c.ex.Request.URL)
	default:
		dirs := parseCSP(csp)
		script, has := dirs["script-src"]
		if !has {
			script, has = dirs["default-src"]
		}
		ev := "Content-Security-Policy: " + csp
		if !has {
			c.add("csp-permissive-source", "no script-src or default-src", ev)
		}
		strong := false
		for _, s := range script {
			if strings.HasPrefix(s, "'nonce-") || strings.HasPrefix(s, "'sha") || s == "'strict-dynamic'" {
				strong = true
			}
		}
		for _, s := range script {
			switch s {
			case "'unsafe-inline'":
				if !strong { // browsers ignore 'unsafe-inline' when a nonce or hash is present
					c.add("csp-unsafe-inline", "", ev)
				}
			case "'unsafe-eval'":
				c.add("csp-unsafe-eval", "", ev)
			case "*", "http:", "https:", "data:":
				c.add("csp-permissive-source", s, ev)
			}
		}
	}
	if _, ok := parseCSP(csp)["frame-ancestors"]; !ok && c.respHeader("X-Frame-Options") == "" {
		c.add("clickjacking", "", c.ex.Request.URL)
	}
}

var sessionCookieRe = regexp.MustCompile(`(?i)sess|sid$|^sid|token|auth|jwt|login|remember|connect\.sid|identity`)

func (c *checker) cookies() {
	for _, h := range c.ex.Response.Headers {
		if !strings.EqualFold(h.Name, "Set-Cookie") {
			continue
		}
		ck, err := http.ParseSetCookie(h.Value)
		if err != nil || ck.MaxAge < 0 || (!ck.Expires.IsZero() && ck.Expires.Before(time.Now())) || ck.Value == "" {
			continue // deletion
		}
		session := sessionCookieRe.MatchString(ck.Name)
		ev := "Set-Cookie: " + h.Value
		if c.https && !ck.Secure {
			c.add("cookie-no-secure", ck.Name, ev)
		}
		if !c.https && !c.local && session {
			c.add("cleartext-credentials", "cookie "+ck.Name, ev)
		}
		if session && !ck.HttpOnly && !jwtRe.MatchString(ck.Value) {
			c.add("cookie-no-httponly", ck.Name, ev)
		}
		if ck.SameSite == 0 || ck.SameSite == http.SameSiteDefaultMode { // 0: attribute absent
			c.add("cookie-no-samesite", ck.Name, ev)
		}
		c.cookieOWASP(ck, ev)
		c.jwt(ck.Value, "cookie "+ck.Name)
		c.serialized(ck.Value, "cookie "+ck.Name)
	}
}

func (c *checker) cors() {
	acao := strings.TrimSpace(c.respHeader("Access-Control-Allow-Origin"))
	creds := strings.EqualFold(strings.TrimSpace(c.respHeader("Access-Control-Allow-Credentials")), "true")
	switch {
	case acao == "null":
		c.add("cors-null-origin", "", "Access-Control-Allow-Origin: null")
	case acao == "*" && (creds || c.reqHeader("Authorization") != "" || c.reqHeader("Cookie") != ""):
		c.add("cors-wildcard-credentials", "", "Access-Control-Allow-Origin: * on a credentialed request")
	}
}

func (c *checker) redirect() {
	if s := c.ex.Response.Status; s < 300 || s >= 400 {
		return
	}
	loc, err := url.Parse(c.respHeader("Location"))
	if err != nil || loc.Host == "" || strings.EqualFold(loc.Hostname(), c.u.Hostname()) {
		return
	}
	for k, vs := range c.q {
		for _, v := range vs {
			pu, err := url.Parse(v)
			if err == nil && pu.Host != "" && strings.EqualFold(pu.Hostname(), loc.Hostname()) {
				c.add("open-redirect", k, k+"="+v+" → Location: "+loc.String())
				return
			}
		}
	}
}

func (c *checker) caching(ok bool) {
	if !ok || (!c.html && c.ctype != "application/json") {
		return
	}
	if c.reqHeader("Authorization") == "" && c.reqHeader("Cookie") == "" {
		return
	}
	cc := strings.ToLower(c.respHeader("Cache-Control"))
	switch {
	case strings.Contains(cc, "public"):
		c.add("cache-sensitive", "public", "Cache-Control: "+cc)
	case cc == "" && c.respHeader("Pragma") == "" && c.respHeader("Expires") == "":
		c.add("cache-sensitive", "no Cache-Control", c.ex.Request.URL)
	}
}

// knownPaths matches sensitive files and debug pages by path and body signature
// (the signature avoids reporting single-page apps that answer every path with index.html).
var knownPaths = []struct {
	rule, name string
	path       *regexp.Regexp // nil: any path and any status (framework debug error pages)
	sig        *regexp.Regexp
}{
	{"exposed-sensitive-file", ".env", regexp.MustCompile(`/\.env(\.\w+)?$`), regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]+=`)},
	{"exposed-sensitive-file", ".git", regexp.MustCompile(`/\.git/(HEAD|config)$`), regexp.MustCompile(`^ref: refs/|\[core\]`)},
	{"exposed-sensitive-file", ".htpasswd", regexp.MustCompile(`/\.htpasswd$`), regexp.MustCompile(`(?m)^[^:\s]+:\$?[\w./$]+`)},
	{"exposed-sensitive-file", ".DS_Store", regexp.MustCompile(`/\.DS_Store$`), regexp.MustCompile(`^\x00\x00\x00\x01Bud1`)},
	{"exposed-sensitive-file", "web.config", regexp.MustCompile(`(?i)/web\.config$`), regexp.MustCompile(`<configuration`)},
	{"exposed-debug-endpoint", "phpinfo", regexp.MustCompile(`(?i)phpinfo|/info\.php$`), regexp.MustCompile(`<title>PHP \d|phpinfo\(\)`)},
	{"exposed-debug-endpoint", "Spring Actuator", regexp.MustCompile(`/actuator(/|$)`), regexp.MustCompile(`"_links"|"activeProfiles"|"propertySources"`)},
	{"exposed-debug-endpoint", "server-status", regexp.MustCompile(`/server-(status|info)$`), regexp.MustCompile(`Apache Server (Status|Information)`)},
	{"exposed-debug-endpoint", "ELMAH", regexp.MustCompile(`(?i)/elmah\.axd`), regexp.MustCompile(`Error Log for`)},
	{"exposed-debug-endpoint", "trace.axd", regexp.MustCompile(`(?i)/trace\.axd`), regexp.MustCompile(`Application Trace`)},
	{"exposed-debug-endpoint", "Symfony profiler", regexp.MustCompile(`/_profiler`), regexp.MustCompile(`Symfony Profiler`)},
	{"exposed-debug-endpoint", "Django debug", nil, regexp.MustCompile(`You're seeing this error because you have <code>DEBUG = True</code>`)},
	{"permissive-crossdomain-policy", "crossdomain.xml", regexp.MustCompile(`(?i)/crossdomain\.xml$`), regexp.MustCompile(`(?i)<allow-access-from[^>]+domain\s*=\s*["']\*["']`)},
	{"permissive-crossdomain-policy", "clientaccesspolicy.xml", regexp.MustCompile(`(?i)/clientaccesspolicy\.xml$`), regexp.MustCompile(`(?i)<domain\s+uri\s*=\s*["']\*["']`)},
	{"exposed-debug-endpoint", "Laravel debug", nil, regexp.MustCompile(`Whoops! There was an error\.|Ignition|laravel-exceptions`)},
}

func (c *checker) knownPaths(status int) {
	if c.ex.Response.BodySize == 0 {
		return
	}
	body := c.body
	if body == "" { // .DS_Store and other binary files
		body = string(c.ex.Response.Body[:min(len(c.ex.Response.Body), 4096)])
	}
	for _, k := range knownPaths {
		if k.path != nil && (status != 200 || !k.path.MatchString(c.u.Path)) {
			continue
		}
		if k.sig.MatchString(body) {
			c.add(k.rule, k.name, c.ex.Request.URL)
		}
	}
}

var (
	stackRes = []pattern{
		{"Java", regexp.MustCompile(`\bat [\w$.]+\([\w$]+\.java:\d+\)`), []string{".java:"}},
		{".NET", regexp.MustCompile(`\bat [\w.<>]+\(.*\) in .+:line \d+`), []string{":line "}},
		{"Python", regexp.MustCompile(`Traceback \(most recent call last\)`), []string{"traceback (most recent call last)"}},
		{"Node.js", regexp.MustCompile(`\bat .+ \((?:/|[A-Za-z]:\\|file://)[^)]+\.[cm]?js:\d+:\d+\)`), []string{"js:"}},
		{"PHP", regexp.MustCompile(`(?:Fatal error|Parse error|Warning|Notice)(?:</b>)?:\s.+ on line (?:<b>)?\d+`), []string{" on line "}},
		{"Go", regexp.MustCompile(`goroutine \d+ \[running\]`), []string{"goroutine "}},
		{"Ruby", regexp.MustCompile(`\.rb:\d+:in [` + "`" + `']`), []string{".rb:"}},
	}
	sqlRes = []pattern{
		{"MySQL", regexp.MustCompile(`(?i)You have an error in your SQL syntax|Warning: mysqli?_|MySqlException|com\.mysql\.jdbc`), []string{"sql syntax", "mysql"}},
		{"PostgreSQL", regexp.MustCompile(`(?i)PG::SyntaxError|PSQLException|pg_query\(\)|ERROR:\s+syntax error at or near`), []string{"pg::", "psqlexception", "pg_query", "syntax error at or near"}},
		{"Oracle", regexp.MustCompile(`\bORA-\d{5}\b`), []string{"ora-"}},
		{"SQL Server", regexp.MustCompile(`(?i)Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|System\.Data\.SqlClient\.SqlException|SqlException \(0x`), []string{"unclosed quotation mark", "ole db provider", "sqlclient", "sqlexception"}},
		{"SQLite", regexp.MustCompile(`(?i)SQLITE_ERROR|SQLite3::|sqlite3\.OperationalError|near ".+": syntax error`), []string{"sqlite", "syntax error"}},
		{"generic", regexp.MustCompile(`(?i)SQLSTATE\[\w+\]|unterminated quoted string|quoted string not properly terminated`), []string{"sqlstate", "quoted string"}},
	}
	secretRes = []pattern{
		{"AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), []string{"akia", "asia"}},
		{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY`), []string{"private key"}},
		{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}`), []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}},
		{"Stripe secret key", regexp.MustCompile(`\b[sr]k_live_[0-9a-zA-Z]{20,}`), []string{"_live_"}},
		{"Slack token", regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}`), []string{"xox"}},
		{"Slack webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/T\w+/B\w+/\w+`), []string{"hooks.slack.com"}},
		{"SendGrid key", regexp.MustCompile(`\bSG\.[\w-]{22}\.[\w-]{43}\b`), []string{"sg."}},
		{"Google OAuth secret", regexp.MustCompile(`\bGOCSPX-[\w-]{28}\b`), []string{"gocspx-"}},
		{"OpenAI key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}`), []string{"t3blbkfj"}},
		{"Anthropic key", regexp.MustCompile(`\bsk-ant-[a-z0-9]{2,}-[A-Za-z0-9_-]{80,}`), []string{"sk-ant-"}},
		{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), []string{"npm_"}},
		{"database URL with password", regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@"']+:[^\s@/"']+@[\w.-]+`), []string{"postgres", "mysql://", "mongodb", "redis://", "amqp://"}},
	}
	privateIPRe   = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`)
	dirListRe     = regexp.MustCompile(`(?i)<title>\s*(?:Index of /|Directory listing for /)`)
	sourceMapRe   = regexp.MustCompile(`(?m)^//[#@] sourceMappingURL=(\S+)`)
	commentRe     = regexp.MustCompile(`(?is)<!--(.{0,500}?)-->`)
	commentWordRe = regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api[_ -]?key|credentials?|private key|access[_ ]token)\b`)
	mixedRe       = regexp.MustCompile(`(?i)<(script|iframe|img|audio|video|source|embed|object|form)\b[^>]*?\s(?:src|action|data)\s*=\s*["']?http://([^"'\s>/]+)`)
	scriptTagRe   = regexp.MustCompile(`(?i)<script\b[^>]*>`)
	attrRe        = regexp.MustCompile(`(?i)\s(src|integrity)\s*=\s*["']?([^"'\s>]+)`)
	postMsgRe     = regexp.MustCompile(`postMessage\([^;]{0,200}?,\s*["']\*["']\s*\)`)
	formRe        = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	methodPostRe  = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']?post`)
	actionRe      = regexp.MustCompile(`(?i)\baction\s*=\s*["']?([^"'\s>]*)`)
	csrfFieldRe   = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*["']?[^"'\s>]*(?:csrf|xsrf|token|authenticity|verification|nonce)`)
	passwordInRe  = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password`)
	callbackRe    = regexp.MustCompile(`^[\w.$]{1,64}$`)
)

func (c *checker) bodyRules(ok bool) {
	b := c.body
	lower := strings.ToLower(b) // once, for the keyword checks
	for _, s := range stackRes {
		if m := s.find(b, lower); m != "" {
			c.add("stack-trace", s.name, m)
			break
		}
	}
	for _, s := range sqlRes {
		if m := s.find(b, lower); m != "" {
			c.add("sql-error", s.name, m)
			break
		}
	}
	for _, s := range secretRes {
		if m := s.find(b, lower); m != "" {
			c.add("secret-in-response", s.name, m)
		}
	}
	c.bodyOWASP(lower)
	if !c.local {
		if m := privateIPRe.FindString(b); m != "" {
			c.add("private-ip-disclosure", "", m)
		}
	}
	if c.js || c.html {
		if m := postMsgRe.FindString(b); m != "" {
			c.add("postmessage-wildcard", "", m)
		}
	}
	if c.js {
		if m := sourceMapRe.FindStringSubmatch(b); m != nil && !strings.HasPrefix(m[1], "data:") {
			c.add("source-map-exposed", "", m[0])
		} else if h := c.respHeader("SourceMap") + c.respHeader("X-SourceMap"); h != "" {
			c.add("source-map-exposed", "", "SourceMap: "+h)
		}
		c.jsonp()
	}
	if c.ctype == "application/json" || c.ctype == "application/graphql-response+json" {
		c.graphql()
		if strings.Contains(b[:min(len(b), 300)], `"openapi"`) || strings.Contains(b[:min(len(b), 300)], `"swagger"`) {
			if strings.Contains(b, `"paths"`) {
				c.add("api-spec-exposed", "", c.ex.Request.URL)
			}
		}
	}
	if strings.HasPrefix(b, "\xac\xed\x00\x05") {
		c.add("serialized-object", "response body", "Java serialization stream (AC ED 00 05)")
	}
	if !c.html {
		return
	}
	if dirListRe.MatchString(b) {
		c.add("directory-listing", "", c.ex.Request.URL)
	}
	for _, m := range commentRe.FindAllStringSubmatch(b, 50) {
		if commentWordRe.MatchString(m[1]) {
			c.add("sensitive-html-comment", "", strings.TrimSpace(m[0]))
			break
		}
	}
	if c.https {
		for _, m := range mixedRe.FindAllStringSubmatch(b, 20) {
			if !isLocal(hostOnly(m[2])) {
				c.add("mixed-content", strings.ToLower(m[1]), m[0])
				break
			}
		}
	}
	if !c.https && !c.local && passwordInRe.MatchString(b) {
		c.add("cleartext-credentials", "password form", "login form served over HTTP: "+c.ex.Request.URL)
	}
	c.sri()
	c.forms()
	if ok {
		c.reflection()
	}
}

func (c *checker) sri() {
	for _, tag := range scriptTagRe.FindAllString(c.body, 200) {
		var src string
		integrity := false
		for _, a := range attrRe.FindAllStringSubmatch(tag, -1) {
			if strings.EqualFold(a[1], "src") {
				src = a[2]
			} else {
				integrity = true
			}
		}
		su, err := url.Parse(src)
		if src == "" || integrity || err != nil || su.Host == "" || strings.EqualFold(su.Hostname(), c.u.Hostname()) {
			continue
		}
		if registrable(su.Hostname()) == registrable(c.u.Hostname()) {
			continue // own CDN subdomain
		}
		c.add("sri-missing", su.Hostname(), tag)
	}
}

func (c *checker) forms() {
	for _, m := range formRe.FindAllStringSubmatch(c.body, 50) {
		c.passwordFormGet(m[1], m[2])
		if !methodPostRe.MatchString(m[1]) || csrfFieldRe.MatchString(m[2]) {
			continue
		}
		action := ""
		if a := actionRe.FindStringSubmatch(m[1]); a != nil {
			action = a[1]
		}
		c.add("csrf-token-missing", "form "+action, "<form"+m[1]+">")
	}
}

// reflection looks for query values with HTML-special characters echoed raw in the page.
func (c *checker) reflection() {
	for k, vs := range c.q {
		for _, v := range vs {
			if len(v) >= 3 && strings.ContainsAny(v, `<>"'`) && strings.Contains(c.body, v) {
				i := strings.Index(c.body, v)
				c.add("reflected-input", k, k+"="+v+" → …"+c.body[max(0, i-40):min(len(c.body), i+len(v)+40)]+"…")
				break
			}
		}
	}
}

func (c *checker) jsonp() {
	for _, name := range []string{"callback", "jsonp", "cb", "jsoncallback"} {
		cb := c.q.Get(name)
		if cb != "" && callbackRe.MatchString(cb) && strings.HasPrefix(strings.TrimLeft(c.body, " \t\r\n/*;"), cb+"(") {
			c.add("jsonp-endpoint", name, name+"="+cb)
			return
		}
	}
}

func (c *checker) graphql() {
	if strings.Contains(c.reqBody, "__schema") && strings.Contains(c.body, `"__schema"`) {
		c.add("graphql-introspection", "", c.ex.Request.URL)
	}
	if strings.Contains(c.body, `"errors"`) && strings.Contains(c.body, "Did you mean") {
		c.add("graphql-suggestions", "", c.ex.Request.URL)
	}
}

// pattern is an expensive body regex with cheap keywords: lower-cased literals the regex can't
// match without. The regex only runs when the lower-cased body contains one of them, which skips
// it for almost every response (case-insensitive alternations cost ~100 ms per MiB).
type pattern struct {
	name  string
	re    *regexp.Regexp
	hints []string
}

// find returns the first match, or "" without running the regex when no keyword is present.
func (p pattern) find(body, lower string) string {
	for _, h := range p.hints {
		if strings.Contains(lower, h) {
			return p.re.FindString(body)
		}
	}
	return ""
}

// ---------- helpers ----------

func bodyText(m *capture.Message) string {
	if len(m.Body) == 0 {
		return ""
	}
	b, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding"))
	if err != nil {
		b = m.Body
	}
	return string(b[:min(len(b), maxScanBody)])
}

func mediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func textual(ct string) bool {
	return ct == "" || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") || strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") || ct == "application/x-www-form-urlencoded" || ct == "application/graphql"
}

func isLocal(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".test") {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func hostOnly(hostport string) string {
	if u, err := url.Parse("//" + hostport); err == nil {
		return u.Hostname()
	}
	return hostport
}

// registrable is a cheap eTLD+1: the last two labels (three when the second-last is short, as in co.uk).
// shortcut: no public suffix list, so a.github.io and b.github.io count as one site; add one if that matters.
func registrable(host string) string {
	labels := strings.Split(strings.ToLower(host), ".")
	n := 2
	if len(labels) >= 3 && len(labels[len(labels)-2]) <= 3 && len(labels[len(labels)-1]) == 2 {
		n = 3
	}
	if len(labels) <= n {
		return strings.ToLower(host)
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

func parseCookies(h string) []*http.Cookie {
	if h == "" {
		return nil
	}
	cs, _ := http.ParseCookie(h)
	return cs
}

// parseCSP maps the first policy's directive names to their (lower-cased) sources.
func parseCSP(csp string) map[string][]string {
	out := map[string][]string{}
	if i := strings.IndexByte(csp, ','); i >= 0 {
		csp = csp[:i]
	}
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(strings.ToLower(d))
		if len(f) > 0 {
			if _, dup := out[f[0]]; !dup {
				out[f[0]] = f[1:]
			}
		}
	}
	return out
}

// directiveInt reads name=N from a header such as Strict-Transport-Security; -1 when absent.
func directiveInt(h, name string) int {
	for _, p := range strings.Split(h, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, name) {
			n, err := strconv.Atoi(strings.Trim(v, `"`))
			if err == nil {
				return n
			}
		}
	}
	return -1
}

func b64url(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}
