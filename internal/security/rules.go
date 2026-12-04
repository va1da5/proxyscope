// Package security finds security issues in captured traffic. Passive rules look
// at exchanges that were already captured and send nothing. Findings are grouped
// so one issue seen on many requests is reported once.
package security

import (
	"fmt"
	"strings"
)

// RulesVersion changes whenever rules are added or their logic changes, so saved
// findings made by older rules can be marked stale.
const RulesVersion = 6

// Severity is the risk of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity reads a severity name (case-insensitive).
func ParseSeverity(v string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", v)
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// Rule describes one check.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	CWE         int      `json:"cwe"`
	OWASP       string   `json:"owasp"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
	// PerHost groups findings by host instead of by endpoint (for site-wide settings such as headers).
	PerHost bool `json:"perHost"`
}

// OWASP Top 10 (2021) categories.
const (
	a01 = "A01:2021 Broken Access Control"
	a02 = "A02:2021 Cryptographic Failures"
	a03 = "A03:2021 Injection"
	a04 = "A04:2021 Insecure Design"
	a05 = "A05:2021 Security Misconfiguration"
	a07 = "A07:2021 Identification and Authentication Failures"
	a06 = "A06:2021 Vulnerable and Outdated Components"
	a08 = "A08:2021 Software and Data Integrity Failures"
	a09 = "A09:2021 Security Logging and Monitoring Failures"
	a10 = "A10:2021 Server-Side Request Forgery"
)

// Rules is the passive rule catalog.
var Rules = []Rule{
	// Components (matched against public vulnerability data after the scan; severity comes from the advisories)
	{ID: "vulnerable-component", Title: "Component with known vulnerabilities", Severity: High, CWE: 1395, OWASP: a06, PerHost: true,
		Description: "A library, server or framework version seen in the traffic has published vulnerabilities (retire.js, NVD). Exploited ones (CISA KEV) are rated critical.",
		Fix:         "Upgrade to a version that fixes the listed vulnerabilities. For distribution builds, check the vendor's security tracker first."},
	{ID: "eol-component", Title: "Component past end of life", Severity: Medium, CWE: 1104, OWASP: a06, PerHost: true,
		Description: "This version no longer receives security fixes (endoflife.date), so new vulnerabilities in it will never be patched.",
		Fix:         "Upgrade to a supported release."},

	// Active probes (sent only by an explicitly started active scan, to configured targets)
	{ID: "active-auth-bypass", Title: "Endpoint answers without credentials", Severity: High, CWE: 306, OWASP: a01,
		Description: "A request captured with a cookie or Authorization header returned the same response when replayed without them. Ignore this if the endpoint is meant to be public.",
		Fix:         "Require authentication on this endpoint on the server side, or suppress the finding if it is public by design."},
	{ID: "active-access-control", Title: "Another user gets the same response (broken access control / IDOR)", Severity: High, CWE: 639, OWASP: a01,
		Description: "Replaying the request as another configured user returned the same data, while an anonymous request was refused. That user can likely read or change the first user's resources.",
		Fix:         "Check on the server that the authenticated user owns or may access the requested object, on every request."},
	{ID: "active-jwt-none", Title: "Server accepts unsigned JWTs (alg: none)", Severity: Critical, CWE: 347, OWASP: a02,
		Description: "The request succeeded with the JWT re-written to alg none and no signature, so anyone can forge tokens for any user.",
		Fix:         "Verify JWT signatures with a fixed algorithm and reject alg none."},
	{ID: "active-jwt-unverified", Title: "Server accepts JWTs with a broken signature", Severity: Critical, CWE: 347, OWASP: a02,
		Description: "The request succeeded with the JWT signature corrupted, so signatures are not checked and tokens can be forged.",
		Fix:         "Verify the signature of every JWT before trusting its claims."},
	{ID: "active-xss", Title: "Reflected cross-site scripting (confirmed)", Severity: High, CWE: 79, OWASP: a03,
		Description: "A probe value containing HTML characters was returned unencoded in an HTML response.",
		Fix:         "Encode output for its HTML context, or use a template engine that does it automatically. Add a strict CSP as a second line of defence."},
	{ID: "active-sqli", Title: "SQL injection (database error on a quote)", Severity: High, CWE: 89, OWASP: a03,
		Description: "Adding a quote to the parameter made the response show a database error that the normal request didn't, so the value reaches an SQL query unescaped.",
		Fix:         "Use parameterized queries (prepared statements) for every database access."},
	{ID: "active-ssti", Title: "Server-side template injection", Severity: Critical, CWE: 1336, OWASP: a03,
		Description: "A template expression in the parameter was evaluated by the server (1337*1337 came back as 1787569). This usually allows running code on the server.",
		Fix:         "Never build templates from user input; pass input to templates as data only."},
	{ID: "active-path-traversal", Title: "Path traversal (file read)", Severity: Critical, CWE: 22, OWASP: a01,
		Description: "A ../ path in the parameter returned the contents of a system file.",
		Fix:         "Map user input to an allow-list of files, or resolve the path and check it stays inside the intended directory."},
	{ID: "active-command-injection", Title: "OS command injection", Severity: Critical, CWE: 78, OWASP: a03,
		Description: "A shell command appended to the parameter was executed (its computed output appeared in the response).",
		Fix:         "Don't pass user input to a shell. Call programs with an argument list, and validate input against an allow-list."},
	{ID: "active-open-redirect", Title: "Open redirect (confirmed)", Severity: Medium, CWE: 601, OWASP: a01,
		Description: "Setting the parameter to an external URL made the server redirect there.",
		Fix:         "Redirect only to relative paths or to an allow-list of hosts."},
	{ID: "active-crlf", Title: "HTTP response header injection (CRLF)", Severity: High, CWE: 113, OWASP: a03,
		Description: "Line breaks in the parameter let the probe add its own response header, which enables response splitting, cache poisoning and XSS.",
		Fix:         "Strip or reject CR and LF in values written to response headers."},
	{ID: "active-discovered-page", Title: "Page found that the capture never reached", Severity: Info, CWE: 425, OWASP: a01,
		Description: "Discovery found this page through a link, a JavaScript route, robots.txt or the sitemap, or by guessing a common name. Nobody visited it while capturing, so it was easy to miss in testing. The passive rules and active probes have checked it.",
		Fix:         "Check that the page should exist and is protected as intended. Add it to your tests, or remove it if it is forgotten."},
	{ID: "active-cors", Title: "CORS trusts any origin with credentials", Severity: High, CWE: 942, OWASP: a05,
		Description: "The server echoed an arbitrary Origin in Access-Control-Allow-Origin together with Allow-Credentials: true, so any website can read authenticated responses.",
		Fix:         "Compare the Origin against an exact allow-list before echoing it."},
	{ID: "active-host-header", Title: "Forwarded host is trusted (host header injection)", Severity: Medium, CWE: 644, OWASP: a05,
		Description: "A value sent in X-Forwarded-Host appeared in the response (links or redirects). This enables password-reset poisoning and cache poisoning.",
		Fix:         "Build absolute URLs from a configured base URL, and only trust forwarding headers set by your own proxy."},

	// API schemas (checked when an active scan loads OpenAPI documents)
	{ID: "schema-operation-no-auth", Title: "API operation without authentication", Severity: Low, CWE: 306, OWASP: a01,
		Description: "The OpenAPI document declares no security requirement for this operation, although the API defines security schemes. Either it is public by design or authentication was forgotten.",
		Fix:         "Add the operation's security requirement, or confirm it is meant to be public and suppress the finding."},
	{ID: "schema-cleartext-server", Title: "API server URL uses plain HTTP", Severity: Medium, CWE: 319, OWASP: a02, PerHost: true,
		Description: "The API document lists an http:// server, so clients generated from it send data, tokens included, unencrypted.",
		Fix:         "List only https:// servers."},
	{ID: "schema-sensitive-field", Title: "API response contains a sensitive field", Severity: Medium, CWE: 213, OWASP: a01,
		Description: "A successful response schema includes a field such as password, secret, SSN or card number, so the API may expose it to clients.",
		Fix:         "Remove the field from response models (use separate input and output models), or mask it."},

	// Access control and data exposure
	{ID: "client-side-role", Title: "Role or admin flag stored in an unsigned cookie", Severity: Medium, CWE: 565, OWASP: a01, PerHost: true,
		Description: "A cookie holds readable data with a role, admin flag or permissions. If the server trusts it, a user can edit the cookie and promote themselves.",
		Fix:         "Keep authorization data on the server (session store), or sign and verify the cookie (signed JWT, HMAC)."},
	{ID: "token-in-referer", Title: "Secret leaked to another site in the Referer header", Severity: Medium, CWE: 598, OWASP: a01,
		Description: "A request to another site carried a Referer whose URL contains a token, password or session ID, so that third party now has it.",
		Fix:         "Move secrets out of URLs and send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."},
	{ID: "sensitive-field-in-response", Title: "Password, card or ID number returned in a response", Severity: Medium, CWE: 213, OWASP: a01,
		Description: "A JSON response contains a field such as password, ssn, card_number, cvv, iban or pin with a real value. Clients rarely need these, and every log, cache or browser extension along the way can read them.",
		Fix:         "Return only the fields the client needs (separate output models); mask or drop secrets and personal numbers."},
	{ID: "password-hash-in-response", Title: "Password hash returned in a response", Severity: High, CWE: 916, OWASP: a02,
		Description: "A response contains a password hash (bcrypt, argon2, crypt, PBKDF2 or a hex digest in a password field). Hashes can be cracked offline, fast for MD5/SHA-1.",
		Fix:         "Never serialize password hashes; exclude them from API models and templates."},
	{ID: "jwt-weak-secret", Title: "JWT signed with a guessable secret", Severity: Critical, CWE: 1391, OWASP: a02, PerHost: true,
		Description: "The JWT's HMAC signature verifies with a common secret (checked offline against a list of well-known defaults), so anyone can forge tokens for any user.",
		Fix:         "Rotate to a long random secret (at least 256 bits) from a secret store, or switch to asymmetric signing (RS256/ES256)."},
	{ID: "basic-auth-used", Title: "HTTP Basic authentication in use", Severity: Low, CWE: 522, OWASP: a07, PerHost: true,
		Description: "The password itself is sent, base64-encoded, with every request. There is no logout, no expiry and no room for multi-factor authentication.",
		Fix:         "Use a session or token login flow; keep Basic auth to internal service-to-service calls over TLS."},

	// Injection
	{ID: "sql-in-parameter", Title: "Raw SQL sent in a request parameter", Severity: Medium, CWE: 89, OWASP: a03,
		Description: "A request parameter contains an SQL statement. If the server runs SQL it receives from the client, anyone can run their own queries.",
		Fix:         "Never accept SQL from clients. Expose specific filters and build queries on the server with parameters."},
	{ID: "injection-error", Title: "LDAP, XPath, XML or NoSQL error in response", Severity: Medium, CWE: 209, OWASP: a03,
		Description: "A query-language or parser error reached the client. It leaks internals and often means input reaches an LDAP filter, XPath query, XML parser or NoSQL query unescaped.",
		Fix:         "Escape or parameterize input for the query language, disable XML external entities, and return generic errors."},
	{ID: "dom-xss-sink", Title: "URL data flows into a dangerous JavaScript sink (DOM XSS)", Severity: Low, CWE: 79, OWASP: a03,
		Description: "Script passes location, document.URL, referrer or window.name into innerHTML, document.write, eval or similar. An attacker controls those values through the link they send.",
		Fix:         "Use textContent or safe DOM APIs, never eval URL data, and add a strict CSP with Trusted Types."},

	// Authentication and sessions
	{ID: "session-not-rotated", Title: "Session ID not changed at login (session fixation)", Severity: Medium, CWE: 384, OWASP: a07, PerHost: true,
		Description: "A login request carried a session cookie and the successful response didn't issue a new one, so a session ID planted before login stays valid after it.",
		Fix:         "Issue a new session ID on every login and privilege change (e.g. session.regenerate)."},
	{ID: "password-form-get", Title: "Login form sends the password in the URL (GET)", Severity: Medium, CWE: 598, OWASP: a07,
		Description: "A form with a password field submits by GET, so the password lands in the URL, browser history, server logs and Referer headers.",
		Fix:         "Use method=\"post\" for every form with a password field."},
	{ID: "cookie-broad-domain", Title: "Session cookie shared with every subdomain", Severity: Low, CWE: 1275, OWASP: a05, PerHost: true,
		Description: "The cookie's Domain attribute covers the parent domain, so every subdomain (including a forgotten or compromised one) receives the session.",
		Fix:         "Omit Domain (host-only cookie) or use the __Host- prefix for session cookies."},
	{ID: "cookie-long-lived", Title: "Session cookie lives for months", Severity: Low, CWE: 613, OWASP: a07, PerHost: true,
		Description: "A session-like cookie expires more than 30 days from now, so a stolen or forgotten session stays usable for a long time.",
		Fix:         "Use session cookies (no Expires) or short lifetimes, with a separate, revocable remember-me token if needed."},
	{ID: "mass-assignment-candidate", Title: "Client sends privilege fields (mass assignment)", Severity: Low, CWE: 915, OWASP: a08,
		Description: "A request body sets fields like isAdmin, role, permissions or balance. If the server copies request fields onto its records, users can grant themselves rights.",
		Fix:         "Bind only an allow-list of fields from requests; set privilege fields server-side only."},

	// Misconfiguration, logging, SSRF
	{ID: "file-path-disclosure", Title: "Server file path disclosed", Severity: Low, CWE: 209, OWASP: a05,
		Description: "A response shows an absolute path on the server (/var/www/…, C:\\inetpub\\…), which reveals the layout and software for further attacks.",
		Fix:         "Show generic error pages and keep paths in server logs only."},
	{ID: "permissive-crossdomain-policy", Title: "Cross-domain policy allows every site", Severity: Medium, CWE: 942, OWASP: a05, PerHost: true,
		Description: "crossdomain.xml or clientaccesspolicy.xml allows any domain, so Flash/Silverlight-style clients from any site can read authenticated responses.",
		Fix:         "Remove the file, or list only the exact domains that need access."},
	{ID: "trace-method-allowed", Title: "TRACE method allowed", Severity: Low, CWE: 693, OWASP: a05, PerHost: true,
		Description: "The server advertises TRACE, which echoes requests back (including cookies) and has been used to bypass HttpOnly (cross-site tracing).",
		Fix:         "Disable TRACE and TRACK in the web server or proxy."},
	{ID: "log-content-exposed", Title: "Application log content served to clients", Severity: Medium, CWE: 532, OWASP: a09,
		Description: "A response contains several timestamped log lines (ERROR, WARN, INFO…). Logs often hold tokens, personal data and internal details, and exposing them also tells attackers what is monitored.",
		Fix:         "Keep log files out of the web root and log viewers behind authentication; send logs to a central, protected system."},
	{ID: "ssrf-internal-target", Title: "Parameter points at an internal address (SSRF)", Severity: Medium, CWE: 918, OWASP: a10,
		Description: "A request parameter carries a URL to localhost, a private network or the cloud metadata service (169.254.169.254). The server seems to fetch URLs from clients, and internal targets are accepted.",
		Fix:         "Fetch only allow-listed hosts, resolve and block internal and link-local ranges, and require IMDSv2 on cloud instances."},
	{ID: "cloud-metadata-exposed", Title: "Cloud metadata or instance credentials in response", Severity: High, CWE: 918, OWASP: a10,
		Description: "A response contains cloud instance metadata or temporary credentials (AccessKeyId and SecretAccessKey, service-account tokens). This is the classic result of a successful SSRF.",
		Fix:         "Fix the SSRF, rotate the instance role's credentials, and enforce IMDSv2 / metadata-concealment."},

	// Transport
	{ID: "cleartext-credentials", Title: "Credentials sent over unencrypted HTTP", Severity: High, CWE: 319, OWASP: a02,
		Description: "A password, Authorization header or session cookie travels over plain HTTP, so anyone on the network path can read it.",
		Fix:         "Serve the site only over HTTPS and redirect HTTP to HTTPS."},
	{ID: "insecure-websocket", Title: "WebSocket over unencrypted ws://", Severity: Medium, CWE: 319, OWASP: a02, PerHost: true,
		Description: "WebSocket messages are sent without TLS and can be read or changed in transit.",
		Fix:         "Use wss:// for WebSocket connections."},
	{ID: "mixed-content", Title: "HTTPS page loads content over HTTP", Severity: Medium, CWE: 319, OWASP: a02, PerHost: true,
		Description: "An HTTPS page includes scripts, frames, media or form targets over plain HTTP. An attacker on the network can change them.",
		Fix:         "Load every resource over HTTPS, or add the CSP directive upgrade-insecure-requests."},
	{ID: "hsts-missing", Title: "Strict-Transport-Security header missing", Severity: Low, CWE: 319, OWASP: a05, PerHost: true,
		Description: "Without HSTS the browser may still try plain HTTP first, which allows SSL-stripping attacks.",
		Fix:         "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses."},
	{ID: "hsts-weak", Title: "Strict-Transport-Security max-age is short", Severity: Low, CWE: 319, OWASP: a05, PerHost: true,
		Description: "HSTS max-age is below 180 days, so protection lapses quickly between visits.",
		Fix:         "Use max-age=31536000 (one year) or more."},

	// Security headers
	{ID: "csp-missing", Title: "Content-Security-Policy header missing", Severity: Medium, CWE: 693, OWASP: a05, PerHost: true,
		Description: "Without a CSP the browser has no second line of defence when an XSS bug lets an attacker inject script.",
		Fix:         "Add a Content-Security-Policy, starting with default-src 'self'; object-src 'none'; base-uri 'self'."},
	{ID: "csp-report-only", Title: "Content-Security-Policy is only in report-only mode", Severity: Low, CWE: 693, OWASP: a05, PerHost: true,
		Description: "Content-Security-Policy-Report-Only reports violations but blocks nothing.",
		Fix:         "Once the reports are clean, send the policy as Content-Security-Policy."},
	{ID: "csp-unsafe-inline", Title: "CSP allows inline scripts ('unsafe-inline')", Severity: Medium, CWE: 693, OWASP: a05, PerHost: true,
		Description: "'unsafe-inline' in script-src lets injected inline script run, which removes most of the protection a CSP gives against XSS.",
		Fix:         "Use nonces or hashes for inline scripts and remove 'unsafe-inline'."},
	{ID: "csp-unsafe-eval", Title: "CSP allows eval ('unsafe-eval')", Severity: Low, CWE: 693, OWASP: a05, PerHost: true,
		Description: "'unsafe-eval' lets strings be run as code with eval() and similar functions.",
		Fix:         "Remove 'unsafe-eval' and replace eval-style code."},
	{ID: "csp-permissive-source", Title: "CSP script sources are too broad", Severity: Medium, CWE: 693, OWASP: a05, PerHost: true,
		Description: "script-src (or default-src) allows *, http:, https: or data:, or doesn't restrict scripts at all, so scripts can be loaded from almost anywhere.",
		Fix:         "List only the exact origins that serve your scripts, or use nonces with 'strict-dynamic'."},
	{ID: "clickjacking", Title: "Page can be framed by other sites (clickjacking)", Severity: Medium, CWE: 1021, OWASP: a05, PerHost: true,
		Description: "Neither X-Frame-Options nor CSP frame-ancestors is set, so another site can load this page in a hidden frame and trick users into clicking.",
		Fix:         "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY)."},
	{ID: "nosniff-missing", Title: "X-Content-Type-Options: nosniff missing", Severity: Low, CWE: 693, OWASP: a05, PerHost: true,
		Description: "Browsers may guess (sniff) the content type and run a response as script or HTML.",
		Fix:         "Send X-Content-Type-Options: nosniff on all responses."},
	{ID: "referrer-policy-missing", Title: "Referrer-Policy header missing", Severity: Info, CWE: 200, OWASP: a05, PerHost: true,
		Description: "Without a Referrer-Policy, full URLs (including any tokens in them) can leak to other sites in the Referer header.",
		Fix:         "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."},
	{ID: "content-type-missing", Title: "Response has no Content-Type", Severity: Info, CWE: 345, OWASP: a05, PerHost: true,
		Description: "A response body without a Content-Type makes the browser guess how to handle it.",
		Fix:         "Always send an accurate Content-Type."},
	{ID: "version-disclosure", Title: "Server software version disclosed", Severity: Low, CWE: 200, OWASP: a05, PerHost: true,
		Description: "A response header reveals the exact software version, which helps attackers pick known exploits.",
		Fix:         "Remove version numbers from Server, X-Powered-By and similar headers."},

	// Cookies
	{ID: "cookie-no-secure", Title: "Cookie without the Secure flag", Severity: Medium, CWE: 614, OWASP: a05, PerHost: true,
		Description: "The cookie can also be sent over plain HTTP, where it can be read in transit.",
		Fix:         "Set the Secure flag on every cookie of an HTTPS site."},
	{ID: "cookie-no-httponly", Title: "Session cookie readable by JavaScript (no HttpOnly)", Severity: Medium, CWE: 1004, OWASP: a05, PerHost: true,
		Description: "A session-like cookie lacks HttpOnly, so any XSS can steal it.",
		Fix:         "Set HttpOnly on session and authentication cookies."},
	{ID: "cookie-no-samesite", Title: "Cookie without SameSite", Severity: Low, CWE: 1275, OWASP: a01, PerHost: true,
		Description: "Without SameSite the cookie relies on browser defaults for cross-site requests, which weakens CSRF protection.",
		Fix:         "Set SameSite=Lax (or Strict) explicitly."},

	// CORS
	{ID: "cors-null-origin", Title: "CORS trusts the null origin", Severity: Medium, CWE: 942, OWASP: a05,
		Description: "Access-Control-Allow-Origin: null is sent. Sandboxed iframes and local files have the null origin, so any site can get one and read the response.",
		Fix:         "Never allow the null origin. Allow-list exact origins."},
	{ID: "cors-wildcard-credentials", Title: "CORS wildcard on a credentialed endpoint", Severity: Low, CWE: 942, OWASP: a05,
		Description: "Access-Control-Allow-Origin: * is sent on a request that carried cookies or an Authorization header, or together with Allow-Credentials: true. The endpoint likely serves private data with a public CORS policy.",
		Fix:         "Return CORS headers only for allow-listed origins on authenticated endpoints."},

	// Tokens and sessions
	{ID: "sensitive-data-in-url", Title: "Secret or session token in the URL", Severity: Medium, CWE: 598, OWASP: a04,
		Description: "Passwords, tokens or session IDs in the URL end up in browser history, server logs, proxies and Referer headers.",
		Fix:         "Send secrets in headers or the request body, never in the query string or path."},
	{ID: "jwt-alg-none", Title: "Unsigned JWT (alg: none)", Severity: High, CWE: 347, OWASP: a02, PerHost: true,
		Description: "A JWT with alg none has no signature. If the server accepts it, anyone can forge tokens.",
		Fix:         "Reject alg none and verify signatures with a fixed, expected algorithm."},
	{ID: "jwt-no-exp", Title: "JWT never expires (no exp claim)", Severity: Low, CWE: 613, OWASP: a07, PerHost: true,
		Description: "A token without exp stays valid forever if it is stolen.",
		Fix:         "Add a short exp to access tokens and refresh them."},
	{ID: "jwt-long-lived", Title: "JWT is valid for more than 7 days", Severity: Low, CWE: 613, OWASP: a07, PerHost: true,
		Description: "A long-lived token gives an attacker a long window if it is stolen.",
		Fix:         "Keep access tokens short-lived (minutes to hours) and use refresh tokens."},
	{ID: "jwt-sensitive-claims", Title: "JWT payload contains sensitive data", Severity: Medium, CWE: 312, OWASP: a02, PerHost: true,
		Description: "JWT payloads are only base64-encoded, not encrypted. Anyone holding the token can read claims such as passwords or secrets.",
		Fix:         "Keep secrets and personal data out of JWT claims, or use an encrypted token (JWE)."},
	{ID: "csrf-token-missing", Title: "POST form without an anti-CSRF token", Severity: Medium, CWE: 352, OWASP: a01, PerHost: true,
		Description: "A form that changes state has no hidden token, so another site may be able to submit it on the user's behalf.",
		Fix:         "Add a per-session anti-CSRF token to state-changing forms, and use SameSite cookies."},

	// Injection and input handling
	{ID: "reflected-input", Title: "Input with HTML characters reflected unencoded", Severity: High, CWE: 79, OWASP: a03,
		Description: "A query parameter containing < > \" or ' appears unchanged in the HTML response. This is a strong sign of reflected XSS.",
		Fix:         "HTML-encode output for its context (body, attribute, JavaScript), or use a template engine that does it for you."},
	{ID: "sql-error", Title: "Database error message in response", Severity: Medium, CWE: 209, OWASP: a03,
		Description: "A database error reached the client. This leaks internals and often means input reaches the query unescaped (SQL injection).",
		Fix:         "Use parameterized queries and return generic error messages."},
	{ID: "open-redirect", Title: "Open redirect", Severity: Medium, CWE: 601, OWASP: a01,
		Description: "The response redirects to another site taken from a request parameter. Attackers use this to make phishing links look trustworthy.",
		Fix:         "Redirect only to relative paths or to an allow-list of hosts."},
	{ID: "jsonp-endpoint", Title: "JSONP endpoint", Severity: Low, CWE: 346, OWASP: a05,
		Description: "The response wraps data in a caller-chosen function. Any site can include it with a script tag and read the data, which bypasses the same-origin policy.",
		Fix:         "Replace JSONP with CORS for allow-listed origins."},
	{ID: "serialized-object", Title: "Serialized object in traffic", Severity: Medium, CWE: 502, OWASP: a08,
		Description: "A Java or PHP serialized object is sent or received. If the server deserializes data it receives, this can allow remote code execution.",
		Fix:         "Use a data-only format such as JSON, and never deserialize untrusted input with native serializers."},
	{ID: "ssrf-candidate", Title: "Parameter takes a URL (possible SSRF)", Severity: Info, CWE: 918, OWASP: a10,
		Description: "A request parameter carries a full URL. If the server fetches it, attackers may reach internal systems.",
		Fix:         "Validate fetched URLs against an allow-list, and block internal address ranges."},
	{ID: "postmessage-wildcard", Title: "postMessage sent to any origin ('*')", Severity: Low, CWE: 345, OWASP: a08,
		Description: "Script posts messages with target origin *, so any page that frames or opens this one can read them.",
		Fix:         "Pass the exact target origin to postMessage, and check event.origin when receiving."},
	{ID: "sri-missing", Title: "Third-party script without Subresource Integrity", Severity: Low, CWE: 353, OWASP: a08, PerHost: true,
		Description: "A script from another host is loaded without an integrity attribute. If that host is compromised, so is this page.",
		Fix:         "Add integrity=\"sha384-…\" and crossorigin to third-party script tags, or host the script yourself."},

	// Information disclosure
	{ID: "stack-trace", Title: "Stack trace in response", Severity: Medium, CWE: 209, OWASP: a05,
		Description: "An error response shows a stack trace, revealing code paths, libraries and sometimes file paths.",
		Fix:         "Turn off debug error pages in deployed environments and log details on the server only."},
	{ID: "secret-in-response", Title: "Secret key in response", Severity: High, CWE: 200, OWASP: a05,
		Description: "A response contains what looks like a live credential (cloud key, private key, API token).",
		Fix:         "Revoke the key now, move it to server-side configuration, and check how it got into the response."},
	{ID: "private-ip-disclosure", Title: "Internal IP address disclosed", Severity: Low, CWE: 200, OWASP: a05, PerHost: true,
		Description: "A response reveals private network addresses, which helps attackers map the internal network.",
		Fix:         "Remove internal addresses from responses and headers."},
	{ID: "directory-listing", Title: "Directory listing enabled", Severity: Medium, CWE: 548, OWASP: a05,
		Description: "The server lists files in a directory, which may expose backups, configuration or source files.",
		Fix:         "Turn off directory listing in the web server configuration."},
	{ID: "source-map-exposed", Title: "JavaScript source map exposed", Severity: Low, CWE: 540, OWASP: a05, PerHost: true,
		Description: "Source maps let anyone rebuild your original front-end source, including comments.",
		Fix:         "Don't deploy source maps publicly, or restrict them to internal users."},
	{ID: "sensitive-html-comment", Title: "Sensitive words in HTML comment", Severity: Low, CWE: 615, OWASP: a05, PerHost: true,
		Description: "An HTML comment mentions passwords, keys, tokens or credentials.",
		Fix:         "Strip comments from production HTML."},
	{ID: "exposed-sensitive-file", Title: "Sensitive file is publicly readable", Severity: High, CWE: 538, OWASP: a05,
		Description: "A file such as .env, .git metadata or .htpasswd is served to anyone.",
		Fix:         "Block these paths in the web server and keep them out of the web root. Rotate any secrets they contain."},
	{ID: "exposed-debug-endpoint", Title: "Debug or admin endpoint exposed", Severity: Medium, CWE: 489, OWASP: a05,
		Description: "A diagnostic page (phpinfo, Spring Actuator, server-status, error logs) is reachable and reveals internals.",
		Fix:         "Disable debug endpoints in deployed environments, or put them behind authentication."},
	{ID: "api-spec-exposed", Title: "API specification is public", Severity: Info, CWE: 200, OWASP: a05,
		Description: "An OpenAPI/Swagger document is served. This is often fine, but it maps every endpoint for an attacker.",
		Fix:         "Publish it only if the API is meant to be public."},
	{ID: "graphql-introspection", Title: "GraphQL introspection enabled", Severity: Medium, CWE: 200, OWASP: a05,
		Description: "Anyone can download the full GraphQL schema, including internal types and mutations.",
		Fix:         "Disable introspection in production."},
	{ID: "graphql-suggestions", Title: "GraphQL field suggestions enabled", Severity: Low, CWE: 200, OWASP: a05,
		Description: "Error messages suggest field names (\"Did you mean …\"), which reveals the schema even with introspection off.",
		Fix:         "Turn off field suggestions in production."},
	{ID: "cache-sensitive", Title: "Authenticated response may be cached", Severity: Low, CWE: 525, OWASP: a04, PerHost: true,
		Description: "A response to an authenticated request is public or has no Cache-Control, so shared caches or the browser may keep private data.",
		Fix:         "Send Cache-Control: no-store (or private) on authenticated responses."},
}

var ruleByID = func() map[string]*Rule {
	m := make(map[string]*Rule, len(Rules))
	for i := range Rules {
		m[Rules[i].ID] = &Rules[i]
	}
	return m
}()

// RuleByID returns a rule, or nil.
func RuleByID(id string) *Rule { return ruleByID[id] }
