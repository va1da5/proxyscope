package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"proxyscope/internal/repeater"
)

// ---------- request side ----------

// weakJWTSecrets are defaults and tutorial values that end up in production more often than they should.
var weakJWTSecrets = []string{"", "secret", "Secret", "SECRET", "password", "123456", "12345678", "changeme", "change-me", "changeit",
	"your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "your-secret-key", "your_secret_key", "secretkey", "secret-key",
	"secret_key", "SECRET_KEY", "mysecret", "my-secret", "my_secret", "jwt", "jwt-secret", "jwt_secret", "jwtsecret", "JWT_SECRET",
	"key", "test", "testing", "admin", "default", "s3cr3t", "supersecret", "super-secret", "topsecret", "qwerty", "letmein", "dev",
	"development", "shhhhh", "keyboard cat", "secret123", "token", "signing-key", "hmac-secret", "app-secret", "auth-secret"}

// jwtWeakSecret returns the guessable secret a HS256/384/512 token was signed with, if any.
func jwtWeakSecret(alg string, parts []string) (string, bool) {
	var h func() hash.Hash
	switch strings.ToUpper(alg) {
	case "HS256":
		h = sha256.New
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil || len(sig) == 0 {
		return "", false
	}
	signed := []byte(parts[0] + "." + parts[1])
	for _, s := range weakJWTSecrets {
		m := hmac.New(h, []byte(s))
		m.Write(signed)
		if hmac.Equal(m.Sum(nil), sig) {
			return s, true
		}
	}
	return "", false
}

var roleKeys = regexp.MustCompile(`(?i)^(role|roles|is_?admin|admin|is_?staff|is_?superuser|superuser|permissions?|privileges?|access_?level|user_?type|account_?type|group|groups)$`)

// clientRole reports readable role or admin data in a cookie value (plain, URL-encoded or base64 JSON).
// Signed formats (JWT, Flask/itsdangerous "payload.timestamp.signature") are left alone.
func (c *checker) clientRole(v, where string) {
	if dec, err := url.QueryUnescape(v); err == nil {
		v = dec
	}
	v = strings.Trim(v, `"`)
	if strings.Count(v, ".") >= 2 {
		return
	}
	data := []byte(v)
	if !strings.HasPrefix(v, "{") {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(v); err == nil && len(b) > 1 && b[0] == '{' {
				data = b
				break
			}
		}
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return
	}
	for k, val := range m {
		if roleKeys.MatchString(k) {
			c.add("client-side-role", where, where+" holds "+k+"="+clip(jsonText(val), 60)+": "+clip(v, 120))
			return
		}
	}
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

var privilegeKeys = regexp.MustCompile(`(?i)^(is_?admin|admin|role|roles|permissions?|privileges?|is_?staff|is_?superuser|superuser|is_?verified|verified|email_?verified|balance|credits?|account_?type|user_?type|plan|tier)$`)

// sqlStatement matches real SQL shapes, not English that happens to say "select … from".
var sqlStatement = regexp.MustCompile(`(?is)\bselect\s+(?:\*|distinct\b|count\s*\(|[\w.]+\s*,)[^;]{0,200}?\bfrom\s+[\w."\[\]]+|\bselect\b[^;]{1,200}?\bfrom\s+[\w.]+\s+(?:where|join|inner|left|right|order\s+by|group\s+by|limit)\b|\binsert\s+into\s+[\w.]+\s*\(|\bupdate\s+[\w.]+\s+set\s+\w+\s*=|\bdelete\s+from\s+[\w.]+\s+where\b|\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\s+\w`)

// requestOWASP runs on request parameters and headers.
func (c *checker) requestOWASP() {
	// Basic auth over TLS (cleartext Basic is reported as cleartext-credentials).
	if v := c.reqHeader("Authorization"); c.https && len(v) > 6 && strings.EqualFold(v[:6], "basic ") {
		c.add("basic-auth-used", "", "Authorization: Basic … (password sent with every request)")
	}

	// A secret in our page's URL leaking to another site through Referer.
	if ref, err := url.Parse(c.reqHeader("Referer")); err == nil && ref.Host != "" && registrable(ref.Hostname()) != registrable(c.u.Hostname()) {
		for k, vs := range ref.Query() {
			if sensitiveParams[strings.ToLower(k)] && vs[0] != "" {
				c.add("token-in-referer", k, "Referer: "+clip(ref.String(), 200)+" sent to "+c.u.Host)
				break
			}
		}
		if m := jwtRe.FindString(ref.RawQuery); m != "" {
			c.add("token-in-referer", "jwt", "Referer with a JWT sent to "+c.u.Host)
		}
	}

	// Parameters: raw SQL and internal URLs.
	for _, pa := range params(repeater.Request{Method: c.ex.Request.Method, URL: c.ex.Request.URL, Headers: c.ex.Request.Headers, Body: c.reqBody}) {
		if m := sqlStatement.FindString(pa.value); m != "" {
			c.add("sql-in-parameter", pa.name, pa.name+"="+clip(pa.value, 200))
		}
		if !c.local {
			if pu, err := url.Parse(strings.TrimSpace(pa.value)); err == nil && (pu.Scheme == "http" || pu.Scheme == "https" || pu.Scheme == "gopher" || pu.Scheme == "file") && internalHost(pu) {
				c.add("ssrf-internal-target", pa.name, pa.name+"="+clip(pa.value, 200))
			}
		}
	}

	// Mass assignment: the client sets privilege fields (admin screens legitimately do).
	if m := c.ex.Request.Method; (m == "POST" || m == "PUT" || m == "PATCH") && strings.Contains(mediaType(c.reqHeader("Content-Type")), "json") &&
		!strings.Contains(strings.ToLower(c.u.Path), "admin") {
		var body map[string]any
		if json.Unmarshal([]byte(c.reqBody), &body) == nil {
			for k, v := range body {
				if privilegeKeys.MatchString(k) {
					c.add("mass-assignment-candidate", k, c.ex.Request.Method+" "+c.u.Path+" sets "+k+"="+clip(jsonText(v), 60))
				}
			}
		}
	}
}

// internalHost reports loopback, private, link-local (cloud metadata) and well-known internal names.
func internalHost(u *url.URL) bool {
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") || h == "metadata" || h == "0.0.0.0" {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
}

// ---------- response side (headers and cookies) ----------

var loginPath = regexp.MustCompile(`(?i)/(?:login|log-in|signin|sign-in|authenticate|session|sessions|auth)(?:[/?.]|$)`)

func (c *checker) responseOWASP() {
	for _, h := range []string{"Allow", "Access-Control-Allow-Methods"} {
		if v := strings.ToUpper(c.respHeader(h)); strings.Contains(v, "TRACE") || strings.Contains(v, "TRACK") {
			c.add("trace-method-allowed", "", h+": "+c.respHeader(h))
		}
	}

	// Session fixation: a successful login that keeps the pre-login session cookie.
	status := c.ex.Response.Status
	if c.ex.Request.Method == "POST" && loginPath.MatchString(c.u.Path) && status >= 200 && status < 400 {
		set := map[string]bool{}
		for _, h := range c.ex.Response.Headers {
			if strings.EqualFold(h.Name, "Set-Cookie") {
				if ck, err := http.ParseSetCookie(h.Value); err == nil {
					set[ck.Name] = true
				}
			}
		}
		// A login that set some cookie or redirected succeeded; one that did neither may simply have failed.
		if len(set) > 0 || (status >= 300 && status < 400) {
			for _, ck := range parseCookies(c.reqHeader("Cookie")) {
				if sessionCookieRe.MatchString(ck.Name) && !set[ck.Name] && !jwtRe.MatchString(ck.Value) {
					c.add("session-not-rotated", ck.Name, "POST "+c.u.Path+" → "+http.StatusText(status)+" kept cookie "+ck.Name+" (no new Set-Cookie for it)")
				}
			}
		}
	}
}

// cookieOWASP checks one Set-Cookie of the response.
func (c *checker) cookieOWASP(ck *http.Cookie, ev string) {
	session := sessionCookieRe.MatchString(ck.Name)
	host := strings.ToLower(c.u.Hostname())
	if d := strings.ToLower(strings.TrimPrefix(ck.Domain, ".")); session && d != "" && d != host && strings.HasSuffix(host, "."+d) {
		c.add("cookie-broad-domain", ck.Name, ev)
	}
	month := 30 * 24 * time.Hour
	if session && (ck.MaxAge > int(month.Seconds()) || (!ck.Expires.IsZero() && time.Until(ck.Expires) > month)) {
		c.add("cookie-long-lived", ck.Name, ev)
	}
	c.clientRole(ck.Value, "cookie "+ck.Name)
}

// ---------- response bodies ----------

var (
	hashRes = []pattern{
		{"bcrypt", regexp.MustCompile(`\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}`), []string{"$2a$", "$2b$", "$2y$"}},
		{"argon2", regexp.MustCompile(`\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+`), []string{"$argon2"}},
		{"sha512-crypt", regexp.MustCompile(`\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}`), []string{"$6$"}},
		{"md5-crypt", regexp.MustCompile(`\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}`), []string{"$1$"}},
		{"PBKDF2", regexp.MustCompile(`pbkdf2_sha(?:1|256|512)\$\d+\$[^$\s"]+\$[A-Za-z0-9+/=]{20,}`), []string{"pbkdf2_"}},
		{"hex digest", regexp.MustCompile(`(?i)"(?:password|passwd|pwd|password_?hash|pass_?hash|hashed_?password)"\s*:\s*"[a-f0-9]{32,128}"`), []string{"password", "passwd", "pwd", "pass_hash", "passhash"}},
	}
	injectionRes = []pattern{
		{"LDAP", regexp.MustCompile(`javax\.naming\.(?:NameNotFoundException|InvalidNameException|directory\.InvalidSearchFilterException)|LDAPException|Bad search filter|ldap_search\(\)`), []string{"javax.naming", "ldapexception", "bad search filter", "ldap_search"}},
		{"XPath", regexp.MustCompile(`XPathException|XPathEvalError|SimpleXMLElement::xpath|xmlXPathEval|Invalid predicate|XPATH syntax error`), []string{"xpath", "invalid predicate"}},
		{"XML parser", regexp.MustCompile(`SAXParseException|XMLSyntaxError|DOCTYPE is (?:not allowed|disallowed)|XML parsing error|xmlParseEntityRef|External entity`), []string{"saxparseexception", "xmlsyntaxerror", "doctype is", "xml parsing error", "xmlparseentityref", "external entity"}},
		{"NoSQL", regexp.MustCompile(`MongoServerError|MongoError|MongoParseError|BSONTypeError|CastError: Cast to ObjectId failed|unknown operator: \$`), []string{"mongoservererror", "mongoerror", "mongoparseerror", "bsontypeerror", "casterror", "unknown operator"}},
	}
	filePathRes = []pattern{
		{"Unix path", regexp.MustCompile(`(?:^|[\s"'(=:])(/(?:var/www|home/[a-z_][\w.-]*|usr/(?:local/)?(?:lib|share|src)|srv|opt|app|www)/[\w.\-/]+\.(?:php|py|rb|java|go|cs|jsp|aspx?|pl|js|ts))\b`), []string{"/var/www/", "/home/", "/usr/", "/srv/", "/opt/", "/app/", "/www/"}},
		{"Windows path", regexp.MustCompile(`(?i)\b[A-Z]:\\(?:inetpub|Users|Program Files(?: \(x86\))?|xampp|wamp\d*|www|projects|src)\\[^\s"'<>|]{3,}`), []string{`:\inetpub\`, `:\users\`, `:\program files`, `:\xampp\`, `:\wamp`, `:\www\`, `:\projects\`, `:\src\`}},
	}
	metadataRes = []pattern{
		{"AWS instance credentials", regexp.MustCompile(`"AccessKeyId"\s*:\s*"(?:ASIA|AKIA)[A-Z0-9]{16}"[\s\S]{0,400}"SecretAccessKey"`), []string{"secretaccesskey"}},
		{"AWS instance metadata", regexp.MustCompile(`(?m)^ami-id\s*$[\s\S]{0,400}^instance-id\s*$`), []string{"ami-id"}},
		{"GCP metadata", regexp.MustCompile(`"serviceAccounts"\s*:\s*\{[\s\S]{0,400}"email"|computeMetadata/v1`), []string{"serviceaccounts", "computemetadata"}},
		{"Azure IMDS", regexp.MustCompile(`"compute"\s*:\s*\{[\s\S]{0,400}"subscriptionId"`), []string{"subscriptionid"}},
	}
	domSinkRe = pattern{"DOM sink", regexp.MustCompile(`(?:\.innerHTML\s*[+]?=|\.outerHTML\s*[+]?=|document\.write(?:ln)?\(|\.insertAdjacentHTML\(|\beval\(|\bsetTimeout\(|\bsetInterval\(|new Function\(|\$\([^)]{0,20}\)\.html\()[^;\n]{0,160}?(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name)`),
		[]string{"location.hash", "location.search", "location.href", "document.url", "document.documenturi", "document.referrer", "window.name"}}
	sensitiveFieldRe = pattern{"field", regexp.MustCompile(`(?i)"(password|passwd|pwd|client_?secret|ssn|social_?security_?number|credit_?card(?:_?number)?|card_?number|cvv|cvc|iban|pin)"\s*:\s*(?:"([^"*]{2,})"|(\d{3,}))`),
		[]string{"password", "passwd", "pwd", "secret", "ssn", "social", "card", "cvv", "cvc", "iban", "pin"}}
	logLineRe = regexp.MustCompile(`(?m)^\[?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}[^\n]{0,60}?\b(?:ERROR|WARN(?:ING)?|INFO|DEBUG|CRITICAL|FATAL|NOTICE|TRACE)\b`)
)

// bodyOWASP runs the body rules added for wider OWASP coverage. lower is the lower-cased body.
func (c *checker) bodyOWASP(lower string) {
	b := c.body
	for _, p := range hashRes {
		if m := p.find(b, lower); m != "" {
			c.add("password-hash-in-response", p.name, m)
			break
		}
	}
	for _, p := range injectionRes {
		if m := p.find(b, lower); m != "" {
			c.add("injection-error", p.name, m)
			break
		}
	}
	for _, p := range metadataRes {
		if m := p.find(b, lower); m != "" {
			c.add("cloud-metadata-exposed", p.name, m)
			break
		}
	}
	if !c.js { // bundles carry build-machine paths in module ids; that's a build setting, not an error page
		for _, p := range filePathRes {
			if m := p.find(b, lower); m != "" {
				c.add("file-path-disclosure", p.name, strings.TrimLeft(m, " \t\"'(=:"))
				break
			}
		}
	}
	if c.js || c.html {
		if m := domSinkRe.find(b, lower); m != "" {
			c.add("dom-xss-sink", "", m)
		}
	}
	if strings.Contains(c.ctype, "json") && sensitiveFieldRe.find(b, lower) != "" {
		seen := map[string]bool{}
		for _, m := range sensitiveFieldRe.re.FindAllStringSubmatch(b, 50) {
			if k := strings.ToLower(m[1]); !seen[k] && !strings.EqualFold(m[2], "null") {
				seen[k] = true
				c.add("sensitive-field-in-response", k, clip(m[0], 120))
			}
		}
	}
	if !c.html && (strings.Contains(lower, "error") || strings.Contains(lower, "info") || strings.Contains(lower, "warn") || strings.Contains(lower, "debug")) {
		if lines := logLineRe.FindAllString(b, 3); len(lines) == 3 {
			c.add("log-content-exposed", "", strings.Join(lines, "\n"))
		}
	}
}

// passwordFormGet reports forms with a password field that submit by GET (or have no method).
func (c *checker) passwordFormGet(attrs, inner string) {
	if passwordInRe.MatchString(inner) && !methodPostRe.MatchString(attrs) {
		action := ""
		if a := actionRe.FindStringSubmatch(attrs); a != nil {
			action = a[1]
		}
		c.add("password-form-get", "form "+action, "<form"+clip(attrs, 160)+"> with a password field")
	}
}
