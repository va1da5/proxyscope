package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"proxyscope/internal/capture"
)

type ex struct {
	method, url string
	reqH        []string // "Name: value"
	reqBody     string
	status      int
	respH       []string
	body        string
	ws          bool
}

func (e ex) build() *capture.Exchange {
	hs := func(l []string) []capture.Header {
		var out []capture.Header
		for _, h := range l {
			k, v, _ := strings.Cut(h, ": ")
			out = append(out, capture.Header{Name: k, Value: v})
		}
		return out
	}
	x := &capture.Exchange{ID: 1, Kind: capture.KindHTTP}
	if e.ws {
		x.Kind = capture.KindWebSocket
	}
	x.Request.Method = cmpOr(e.method, "GET")
	x.Request.URL = e.url
	x.Request.Headers = hs(e.reqH)
	x.Request.Body = []byte(e.reqBody)
	x.Request.BodySize = int64(len(e.reqBody))
	if e.status > 0 {
		x.HasResponse = true
		x.Response.Status = e.status
		x.Response.Headers = hs(e.respH)
		x.Response.Body = []byte(e.body)
		x.Response.BodySize = int64(len(e.body))
	}
	return x
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// goodHTML has every page header a well-configured site sends.
var goodHTML = []string{
	"Content-Type: text/html; charset=utf-8",
	"Strict-Transport-Security: max-age=31536000; includeSubDomains",
	"Content-Security-Policy: default-src 'self'; frame-ancestors 'self'",
	"X-Content-Type-Options: nosniff",
	"Referrer-Policy: strict-origin-when-cross-origin",
}

func html(extra ...string) []string { return append(slices.Clone(goodHTML), extra...) }

func without(hs []string, name string) []string {
	return slices.DeleteFunc(slices.Clone(hs), func(h string) bool { return strings.HasPrefix(h, name+":") })
}

// jwt(alg, payload) builds an unsigned test token.
const (
	jwtNone    = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIiwiZXhwIjo5OTk5OTk5OTk5fQ." // {"alg":"none"} {"sub":"1","exp":9999999999}
	jwtNoExp   = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"                    // {"alg":"HS256"} {"sub":"1"}
	jwtLong    = "eyJhbGciOiJIUzI1NiJ9.eyJpYXQiOjAsImV4cCI6OTk5OTk5OX0.sig"    // iat 0, exp ~115 days
	jwtSecret  = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEsInBhc3N3b3JkIjoieCJ9.sig"   // exp 1, password claim
	jwtHealthy = "eyJhbGciOiJIUzI1NiJ9.eyJpYXQiOjAsImV4cCI6MzYwMH0.sig"        // iat 0, exp 3600
)

type ruleCase struct {
	name string
	ex   ex
	want []string // rules that must fire
	not  []string // rules that must not fire
}

var ruleCases = []ruleCase{
	{"clean page", ex{url: "https://a.example/", status: 200, respH: html(), body: "<html>hi</html>"},
		nil, []string{"hsts-missing", "csp-missing", "clickjacking", "nosniff-missing", "referrer-policy-missing"}},
	{"bare page", ex{url: "https://a.example/", status: 200, respH: []string{"Content-Type: text/html"}, body: "<p>"},
		[]string{"hsts-missing", "csp-missing", "clickjacking", "nosniff-missing", "referrer-policy-missing"}, nil},
	{"weak hsts", ex{url: "https://a.example/", status: 200, respH: html("Strict-Transport-Security: max-age=600"), body: "x"},
		nil, nil}, // first header wins: goodHTML's HSTS comes first, so this must not fire
	{"weak hsts only", ex{url: "https://a.example/", status: 200, respH: append(without(goodHTML, "Strict-Transport-Security"), "Strict-Transport-Security: max-age=600"), body: "x"},
		[]string{"hsts-weak"}, []string{"hsts-missing"}},
	{"csp report-only", ex{url: "https://a.example/", status: 200, respH: append(without(goodHTML, "Content-Security-Policy"), "Content-Security-Policy-Report-Only: default-src 'self'", "X-Frame-Options: DENY"), body: "x"},
		[]string{"csp-report-only"}, []string{"csp-missing", "clickjacking"}},
	{"csp weak", ex{url: "https://a.example/", status: 200, respH: append(without(goodHTML, "Content-Security-Policy"), "Content-Security-Policy: script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; frame-ancestors 'none'"), body: "x"},
		[]string{"csp-unsafe-inline", "csp-unsafe-eval", "csp-permissive-source"}, nil},
	{"csp nonce makes unsafe-inline inert", ex{url: "https://a.example/", status: 200, respH: append(without(goodHTML, "Content-Security-Policy"), "Content-Security-Policy: script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'"), body: "x"},
		nil, []string{"csp-unsafe-inline", "csp-permissive-source"}},
	{"csp without script control", ex{url: "https://a.example/", status: 200, respH: append(without(goodHTML, "Content-Security-Policy"), "Content-Security-Policy: frame-ancestors 'none'"), body: "x"},
		[]string{"csp-permissive-source"}, []string{"clickjacking"}},
	{"version headers", ex{url: "https://a.example/api", status: 200, respH: []string{"Server: nginx/1.18.0", "X-Powered-By: Express", "Content-Type: application/json", "X-Content-Type-Options: nosniff"}, body: "{}"},
		[]string{"version-disclosure"}, nil},
	{"no content type", ex{url: "https://a.example/x", status: 200, respH: []string{"X-Content-Type-Options: nosniff"}, body: "data"},
		[]string{"content-type-missing"}, nil},
	{"cookies", ex{url: "https://a.example/login", status: 200, respH: []string{"Set-Cookie: sessionid=abc; Path=/", "Content-Type: application/json"}},
		[]string{"cookie-no-secure", "cookie-no-httponly", "cookie-no-samesite"}, nil},
	{"good cookie", ex{url: "https://a.example/login", status: 200, respH: []string{"Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"}},
		nil, []string{"cookie-no-secure", "cookie-no-httponly", "cookie-no-samesite"}},
	{"cookie deletion ignored", ex{url: "https://a.example/logout", status: 200, respH: []string{"Set-Cookie: sessionid=; Max-Age=0"}},
		nil, []string{"cookie-no-secure", "cookie-no-samesite"}},
	{"non-session cookie may be readable by JS", ex{url: "https://a.example/", status: 200, respH: []string{"Set-Cookie: theme=dark; Secure; SameSite=Lax"}},
		nil, []string{"cookie-no-httponly"}},
	{"cors null", ex{url: "https://a.example/api", status: 200, respH: []string{"Access-Control-Allow-Origin: null"}},
		[]string{"cors-null-origin"}, nil},
	{"cors wildcard with cookie", ex{url: "https://a.example/api", reqH: []string{"Cookie: s=1"}, status: 200, respH: []string{"Access-Control-Allow-Origin: *"}},
		[]string{"cors-wildcard-credentials"}, nil},
	{"cors wildcard public", ex{url: "https://a.example/api", status: 200, respH: []string{"Access-Control-Allow-Origin: *"}},
		nil, []string{"cors-wildcard-credentials"}},
	{"secrets in url", ex{url: "https://a.example/cb;jsessionid=ABC?access_token=xyz&q=1", status: 200},
		[]string{"sensitive-data-in-url"}, nil},
	{"cleartext auth", ex{url: "http://api.example/x", reqH: []string{"Authorization: Basic dTpw"}, status: 200},
		[]string{"cleartext-credentials"}, nil},
	{"cleartext password body", ex{method: "POST", url: "http://api.example/login", reqBody: "user=a&password=b", status: 200},
		[]string{"cleartext-credentials"}, nil},
	{"localhost http is fine", ex{method: "POST", url: "http://localhost:3000/login", reqH: []string{"Authorization: Bearer x"}, reqBody: "password=b", status: 200, respH: []string{"Set-Cookie: sid=1"}},
		nil, []string{"cleartext-credentials"}},
	{"ws cleartext", ex{url: "http://chat.example/ws", ws: true, status: 101},
		[]string{"insecure-websocket"}, nil},
	{"jwt none", ex{url: "https://a.example/api", reqH: []string{"Authorization: Bearer " + jwtNone}, status: 200},
		[]string{"jwt-alg-none"}, []string{"jwt-no-exp", "jwt-long-lived"}},
	{"jwt no exp in cookie", ex{url: "https://a.example/api", reqH: []string{"Cookie: token=" + jwtNoExp}, status: 200},
		[]string{"jwt-no-exp"}, nil},
	{"jwt long", ex{url: "https://a.example/api", reqH: []string{"Authorization: Bearer " + jwtLong}, status: 200},
		[]string{"jwt-long-lived"}, nil},
	{"jwt secret claim", ex{url: "https://a.example/api", reqH: []string{"Authorization: Bearer " + jwtSecret}, status: 200},
		[]string{"jwt-sensitive-claims"}, nil},
	{"jwt healthy", ex{url: "https://a.example/api", reqH: []string{"Authorization: Bearer " + jwtHealthy}, status: 200},
		nil, []string{"jwt-alg-none", "jwt-no-exp", "jwt-long-lived", "jwt-sensitive-claims"}},
	{"csrf", ex{url: "https://a.example/", status: 200, respH: html(), body: `<form method="post" action="/transfer"><input name="amount"></form>`},
		[]string{"csrf-token-missing"}, nil},
	{"csrf ok", ex{url: "https://a.example/", status: 200, respH: html(), body: `<form method=POST action=/t><input type=hidden name="_csrf_token" value=1></form><form method=get></form>`},
		nil, []string{"csrf-token-missing"}},
	{"reflected", ex{url: "https://a.example/search?q=%3Cscript%3Ex%3C/script%3E", status: 200, respH: html(), body: `<p>Results for <script>x</script></p>`},
		[]string{"reflected-input"}, nil},
	{"reflected but encoded", ex{url: "https://a.example/search?q=%3Cb%3E", status: 200, respH: html(), body: `<p>Results for &lt;b&gt;</p>`},
		nil, []string{"reflected-input"}},
	{"sql error", ex{url: "https://a.example/item?id=1'", status: 500, respH: []string{"Content-Type: text/html"}, body: "You have an error in your SQL syntax; check the manual"},
		[]string{"sql-error"}, nil},
	{"stack trace", ex{url: "https://a.example/x", status: 500, respH: []string{"Content-Type: text/plain"}, body: "java.lang.NullPointerException\n\tat com.acme.Foo.bar(Foo.java:42)"},
		[]string{"stack-trace"}, nil},
	{"open redirect", ex{url: "https://a.example/go?next=https://evil.example/x", status: 302, respH: []string{"Location: https://evil.example/x"}},
		[]string{"open-redirect"}, nil},
	{"same-site redirect", ex{url: "https://a.example/go?next=/home", status: 302, respH: []string{"Location: https://a.example/home"}},
		nil, []string{"open-redirect"}},
	{"jsonp", ex{url: "https://a.example/data?callback=cb_1", status: 200, respH: []string{"Content-Type: application/javascript"}, body: `/**/cb_1({"a":1})`},
		[]string{"jsonp-endpoint"}, nil},
	{"java serialized cookie", ex{url: "https://a.example/", reqH: []string{"Cookie: state=rO0ABXNyABFqYXZh"}, status: 200},
		[]string{"serialized-object"}, nil},
	{"php serialized param", ex{url: `https://a.example/?d=O%3A4%3A%22User%22%3A1%3A%7B`, status: 200},
		[]string{"serialized-object"}, nil},
	{"ssrf candidate", ex{url: "https://a.example/fetch?url=https://other.example/img.png", status: 200},
		[]string{"ssrf-candidate"}, nil},
	{"postMessage *", ex{url: "https://a.example/app.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: `parent.postMessage(data, "*");`},
		[]string{"postmessage-wildcard"}, nil},
	{"sri", ex{url: "https://a.example/", status: 200, respH: html(), body: `<script src="https://cdn.other.com/lib.js"></script><script src="https://static.example/a.js"></script><script src="/own.js"></script>`},
		[]string{"sri-missing"}, nil},
	{"sri ok", ex{url: "https://www.a.example/", status: 200, respH: html(), body: `<script src="https://cdn.other.com/lib.js" integrity="sha384-x" crossorigin></script><script src="https://static.a.example/b.js"></script>`},
		nil, []string{"sri-missing"}},
	{"secret", ex{url: "https://a.example/config.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: `var k="AKIAIOSFODNN7EXAMPLE";`},
		[]string{"secret-in-response"}, nil},
	{"private ip", ex{url: "https://a.example/api", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"upstream":"10.1.2.3"}`},
		[]string{"private-ip-disclosure"}, nil},
	{"private ip on local dev is normal", ex{url: "http://192.168.1.5:8080/api", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"upstream":"10.1.2.3"}`},
		nil, []string{"private-ip-disclosure"}},
	{"dir listing", ex{url: "https://a.example/files/", status: 200, respH: html(), body: `<html><title>Index of /files</title>`},
		[]string{"directory-listing"}, nil},
	{"source map", ex{url: "https://a.example/app.js", status: 200, respH: []string{"Content-Type: text/javascript"}, body: "x()\n//# sourceMappingURL=app.js.map"},
		[]string{"source-map-exposed"}, nil},
	{"html comment", ex{url: "https://a.example/", status: 200, respH: html(), body: `<!-- admin password is hunter2 -->`},
		[]string{"sensitive-html-comment"}, nil},
	{"mixed content", ex{url: "https://a.example/", status: 200, respH: html(), body: `<script src="http://cdn.example/x.js"></script>`},
		[]string{"mixed-content"}, nil},
	{"http login form", ex{url: "http://shop.example/login", status: 200, respH: []string{"Content-Type: text/html"}, body: `<input type="password" name=p>`},
		[]string{"cleartext-credentials"}, nil},
	{".env", ex{url: "https://a.example/.env", status: 200, respH: []string{"Content-Type: text/plain"}, body: "DB_PASSWORD=x\n"},
		[]string{"exposed-sensitive-file"}, nil},
	{"SPA fallback is not .env", ex{url: "https://a.example/.env", status: 200, respH: html(), body: "<!doctype html><div id=root>"},
		nil, []string{"exposed-sensitive-file"}},
	{"actuator", ex{url: "https://a.example/actuator", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"_links":{}}`},
		[]string{"exposed-debug-endpoint"}, nil},
	{"django debug 500", ex{url: "https://a.example/x", status: 500, respH: []string{"Content-Type: text/html"}, body: `You're seeing this error because you have <code>DEBUG = True</code>`},
		[]string{"exposed-debug-endpoint"}, nil},
	{"openapi", ex{url: "https://a.example/openapi.json", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"openapi":"3.0.0","paths":{}}`},
		[]string{"api-spec-exposed"}, nil},
	{"graphql introspection", ex{method: "POST", url: "https://a.example/graphql", reqBody: `{"query":"{__schema{types{name}}}"}`, status: 200, respH: []string{"Content-Type: application/json"}, body: `{"data":{"__schema":{}}}`},
		[]string{"graphql-introspection"}, nil},
	{"graphql suggestions", ex{method: "POST", url: "https://a.example/graphql", status: 400, respH: []string{"Content-Type: application/json"}, body: `{"errors":[{"message":"Cannot query field \"usr\". Did you mean \"user\"?"}]}`},
		[]string{"graphql-suggestions"}, nil},
	{"cache", ex{url: "https://a.example/me", reqH: []string{"Authorization: Bearer x"}, status: 200, respH: []string{"Content-Type: application/json"}, body: "{}"},
		[]string{"cache-sensitive"}, nil},
	{"cache ok", ex{url: "https://a.example/me", reqH: []string{"Authorization: Bearer x"}, status: 200, respH: []string{"Content-Type: application/json", "Cache-Control: no-store"}, body: "{}"},
		nil, []string{"cache-sensitive"}},
	// --- wider OWASP coverage
	{"role in base64 cookie", ex{url: "https://a.example/", reqH: []string{"Cookie: user=" + b64(`{"name":"bob","role":"admin"}`)}, status: 200},
		[]string{"client-side-role"}, nil},
	{"role in set-cookie json", ex{url: "https://a.example/login", status: 200, respH: []string{`Set-Cookie: prefs=%7B%22isAdmin%22%3Afalse%7D; Secure; SameSite=Lax`}},
		[]string{"client-side-role"}, nil},
	{"signed or harmless cookies", ex{url: "https://a.example/", reqH: []string{"Cookie: session=eyJyb2xlIjoiYWRtaW4ifQ.ZXk.c2ln; ui=" + b64(`{"theme":"dark"}`)}, status: 200},
		nil, []string{"client-side-role"}},
	{"token leaks to third party", ex{url: "https://cdn.other.com/lib.js", reqH: []string{"Referer: https://a.example/reset?token=abc123"}, status: 200},
		[]string{"token-in-referer"}, nil},
	{"same-site referer", ex{url: "https://a.example/api", reqH: []string{"Referer: https://a.example/reset?token=abc123"}, status: 200},
		nil, []string{"token-in-referer"}},
	{"sensitive fields", ex{url: "https://a.example/api/me", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"user":"bob","password":"hunter2","ssn":"123-45-6789"}`},
		[]string{"sensitive-field-in-response"}, []string{"password-hash-in-response"}},
	{"masked or empty fields", ex{url: "https://a.example/api/me", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"password":"********","pin":"","cvv":null,"pin_hint":"birthday"}`},
		nil, []string{"sensitive-field-in-response"}},
	{"bcrypt hash", ex{url: "https://a.example/api/users", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"hash":"$2b$12$` + strings.Repeat("a", 53) + `"}`},
		[]string{"password-hash-in-response"}, nil},
	{"md5 password hash", ex{url: "https://a.example/api/users", status: 200, respH: []string{"Content-Type: application/json"}, body: `{"password_hash":"5f4dcc3b5aa765d61d8327deb882cf99"}`},
		[]string{"password-hash-in-response"}, nil},
	{"jwt weak secret", ex{url: "https://a.example/api", reqH: []string{"Authorization: Bearer " + signedJWT("your-256-bit-secret")}, status: 200},
		[]string{"jwt-weak-secret"}, nil},
	{"jwt strong secret", ex{url: "https://a.example/api", reqH: []string{"Authorization: Bearer " + signedJWT("k8#Qz!v2Lr9@pW4$tY7^nB1&mC5*xF3")}, status: 200},
		nil, []string{"jwt-weak-secret"}},
	{"basic auth over tls", ex{url: "https://a.example/api", reqH: []string{"Authorization: Basic dTpw"}, status: 200},
		[]string{"basic-auth-used"}, []string{"cleartext-credentials"}},
	{"raw sql parameter", ex{url: "https://a.example/report?query=SELECT+name+FROM+users+WHERE+id%3D1", status: 200},
		[]string{"sql-in-parameter"}, nil},
	{"sql in json body", ex{method: "POST", url: "https://a.example/api/run", reqH: []string{"Content-Type: application/json"}, reqBody: `{"q":"DELETE FROM orders WHERE id = 3"}`, status: 200},
		[]string{"sql-in-parameter"}, nil},
	{"english, not sql", ex{url: "https://a.example/search?q=select+a+nice+shoe+from+the+list", status: 200},
		nil, []string{"sql-in-parameter"}},
	{"ldap error", ex{url: "https://a.example/users?name=*", status: 500, respH: []string{"Content-Type: text/plain"}, body: "javax.naming.NameNotFoundException: [LDAP: error code 32]"},
		[]string{"injection-error"}, nil},
	{"mongo error", ex{url: "https://a.example/api/item?id=x", status: 500, respH: []string{"Content-Type: application/json"}, body: `{"error":"CastError: Cast to ObjectId failed for value \"x\""}`},
		[]string{"injection-error"}, nil},
	{"dom xss sink", ex{url: "https://a.example/app.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: `el.innerHTML = decodeURIComponent(location.hash.slice(1));`},
		[]string{"dom-xss-sink"}, nil},
	{"sink and source apart", ex{url: "https://a.example/app.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: "el.innerHTML = \"<b>hi</b>\";\nvar h = location.hash;"},
		nil, []string{"dom-xss-sink"}},
	{"session not rotated", ex{method: "POST", url: "https://a.example/login", reqH: []string{"Cookie: sessionid=pre"}, reqBody: "u=a&p=b", status: 302, respH: []string{"Location: /home"}},
		[]string{"session-not-rotated"}, nil},
	{"session rotated", ex{method: "POST", url: "https://a.example/login", reqH: []string{"Cookie: sessionid=pre"}, status: 302, respH: []string{"Set-Cookie: sessionid=new; Secure; HttpOnly; SameSite=Lax"}},
		nil, []string{"session-not-rotated"}},
	{"failed login", ex{method: "POST", url: "https://a.example/login", reqH: []string{"Cookie: sessionid=pre"}, status: 200, respH: []string{"Content-Type: text/html"}, body: "<p>Wrong password</p>"},
		nil, []string{"session-not-rotated"}},
	{"password form by GET", ex{url: "https://a.example/", status: 200, respH: html(), body: `<form action="/login"><input name=u><input type="password" name=p></form>`},
		[]string{"password-form-get"}, nil},
	{"password form by POST", ex{url: "https://a.example/", status: 200, respH: html(), body: `<form method="post" action="/login"><input type=hidden name=csrf_token><input type="password" name=p></form>`},
		nil, []string{"password-form-get"}},
	{"broad cookie domain", ex{url: "https://app.example.com/login", status: 200, respH: []string{"Set-Cookie: sessionid=a; Domain=.example.com; Secure; HttpOnly; SameSite=Lax"}},
		[]string{"cookie-broad-domain"}, nil},
	{"host cookie domain", ex{url: "https://app.example.com/login", status: 200, respH: []string{"Set-Cookie: sessionid=a; Domain=app.example.com; Secure; HttpOnly; SameSite=Lax"}},
		nil, []string{"cookie-broad-domain"}},
	{"long-lived session", ex{url: "https://a.example/login", status: 200, respH: []string{"Set-Cookie: sessionid=a; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax"}},
		[]string{"cookie-long-lived"}, nil},
	{"short session and long theme", ex{url: "https://a.example/login", status: 200, respH: []string{"Set-Cookie: sessionid=a; Max-Age=3600; Secure; HttpOnly; SameSite=Lax", "Set-Cookie: theme=dark; Max-Age=31536000; Secure; SameSite=Lax"}},
		nil, []string{"cookie-long-lived"}},
	{"mass assignment", ex{method: "PUT", url: "https://a.example/api/users/7", reqH: []string{"Content-Type: application/json"}, reqBody: `{"name":"bob","isAdmin":true}`, status: 200},
		[]string{"mass-assignment-candidate"}, nil},
	{"admin screen sets role", ex{method: "PUT", url: "https://a.example/api/admin/users/7", reqH: []string{"Content-Type: application/json"}, reqBody: `{"role":"editor"}`, status: 200},
		nil, []string{"mass-assignment-candidate"}},
	{"file path in error", ex{url: "https://a.example/x", status: 500, respH: []string{"Content-Type: text/plain"}, body: "Error in /var/www/html/app/index.php near line 3"},
		[]string{"file-path-disclosure"}, nil},
	{"windows path in error", ex{url: "https://a.example/x", status: 500, respH: []string{"Content-Type: text/html"}, body: `<p>Could not open C:\inetpub\wwwroot\web.config</p>`},
		[]string{"file-path-disclosure"}, nil},
	{"build path in bundle", ex{url: "https://a.example/app.js", status: 200, respH: []string{"Content-Type: application/javascript"}, body: `"/home/user/project/src/main.js"`},
		nil, []string{"file-path-disclosure"}},
	{"crossdomain any", ex{url: "https://a.example/crossdomain.xml", status: 200, respH: []string{"Content-Type: text/xml"}, body: `<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>`},
		[]string{"permissive-crossdomain-policy"}, nil},
	{"crossdomain own", ex{url: "https://a.example/crossdomain.xml", status: 200, respH: []string{"Content-Type: text/xml"}, body: `<cross-domain-policy><allow-access-from domain="*.a.example"/></cross-domain-policy>`},
		nil, []string{"permissive-crossdomain-policy"}},
	{"trace allowed", ex{method: "OPTIONS", url: "https://a.example/", status: 204, respH: []string{"Allow: GET, POST, TRACE"}},
		[]string{"trace-method-allowed"}, nil},
	{"log lines", ex{url: "https://a.example/logs/app.log", status: 200, respH: []string{"Content-Type: text/plain"},
		body: "2026-01-01 10:00:00 ERROR db down\n2026-01-01 10:00:01 INFO retrying\n[2026-01-01T10:00:02] app.WARN slow query\n"},
		[]string{"log-content-exposed"}, nil},
	{"two log lines", ex{url: "https://a.example/status", status: 200, respH: []string{"Content-Type: text/plain"}, body: "2026-01-01 10:00:00 INFO up\n2026-01-01 10:00:01 INFO ok\n"},
		nil, []string{"log-content-exposed"}},
	{"ssrf to metadata", ex{url: "https://a.example/fetch?url=http://169.254.169.254/latest/meta-data/", status: 200},
		[]string{"ssrf-internal-target"}, nil},
	{"public url param", ex{url: "https://a.example/fetch?url=https://images.example.com/x.png", status: 200},
		nil, []string{"ssrf-internal-target"}},
	{"local app callback", ex{url: "http://localhost:3000/auth?redirect=http://localhost:3000/home", status: 200},
		nil, []string{"ssrf-internal-target"}},
	{"instance credentials", ex{url: "https://a.example/fetch", status: 200, respH: []string{"Content-Type: application/json"},
		body: `{"Code":"Success","AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalr","Token":"x"}`},
		[]string{"cloud-metadata-exposed"}, nil},
	{"tunnel ignored", ex{url: "a.example:443"}, nil, nil},
}

func allTestExchanges() []*capture.Exchange {
	var out []*capture.Exchange
	for _, c := range ruleCases {
		out = append(out, c.ex.build())
	}
	return out
}

func TestRules(t *testing.T) {
	for _, c := range ruleCases {
		got := map[string]bool{}
		for _, f := range Check(c.ex.build()) {
			if RuleByID(f.Rule) == nil {
				t.Errorf("%s: unknown rule %q", c.name, f.Rule)
			}
			got[f.Rule] = true
		}
		for _, r := range c.want {
			if !got[r] {
				t.Errorf("%s: %s did not fire (got %v)", c.name, r, got)
			}
		}
		for _, r := range c.not {
			if got[r] {
				t.Errorf("%s: %s fired but should not", c.name, r)
			}
		}
	}
}

// Every rule in the catalog must have a test case above that makes it fire.
func TestEveryRuleIsTested(t *testing.T) {
	// The table is the source of truth; re-run it to collect what fires.
	fired := map[string]bool{}
	for _, e := range allTestExchanges() {
		for _, f := range Check(e) {
			fired[f.Rule] = true
		}
	}
	for _, r := range Rules {
		if !fired[r.ID] && r.ID != "vulnerable-component" && r.ID != "eol-component" && !isActiveRule(r.ID) && !strings.HasPrefix(r.ID, "schema-") { // see TestComponentMatching, TestActiveProbes, TestSchema*
			t.Errorf("rule %s has no firing test case", r.ID)
		}
		if r.Title == "" || r.Description == "" || r.Fix == "" || r.CWE == 0 || r.OWASP == "" {
			t.Errorf("rule %s is missing metadata", r.ID)
		}
	}
}

func TestGroupingAndReport(t *testing.T) {
	r := NewResult()
	for i, u := range []string{"https://a.example/users/1", "https://a.example/users/2", "https://a.example/users/3f2504e0-4f89-11d3-9a0c-0305e82c3301"} {
		x := ex{url: u + "?token=t", status: 200, respH: []string{"Content-Type: text/html"}, body: "x"}.build()
		x.ID = uint64(i + 1)
		r.Add(x, Check(x))
	}
	rep := r.Report(Settings{})
	var url, csp *Issue
	for i := range rep.Issues {
		switch rep.Issues[i].Rule {
		case "sensitive-data-in-url":
			url = &rep.Issues[i]
		case "csp-missing":
			csp = &rep.Issues[i]
		}
	}
	if url == nil || url.Count != 3 || url.Path != "/users/{id}" || len(url.Examples) != 3 {
		t.Fatalf("endpoint grouping: %+v", url)
	}
	if csp == nil || csp.Count != 3 || csp.Path != "" {
		t.Fatalf("per-host grouping: %+v", csp)
	}

	// Settings: disable, override, suppress.
	set := Settings{Disabled: []string{"nosniff-missing"}, Severity: map[string]Severity{"csp-missing": Critical},
		Suppress: []Suppression{{Rule: "sensitive-data-in-url", Host: "A.EXAMPLE"}}}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	rep = r.Report(set)
	for _, is := range rep.Issues {
		if is.Rule == "nosniff-missing" {
			t.Error("disabled rule reported")
		}
		if is.Rule == "csp-missing" && is.Severity != Critical {
			t.Error("severity override ignored")
		}
		if is.Rule == "sensitive-data-in-url" && !is.Suppressed {
			t.Error("suppression ignored")
		}
	}
	if rep.Issues[0].Rule != "csp-missing" {
		t.Errorf("not sorted by severity: first is %s", rep.Issues[0].Rule)
	}
	if got := rep.Failing(Critical); len(got) != 1 || got[0].Rule != "csp-missing" {
		t.Errorf("gate: %+v", got)
	}
	base := rep
	rep.ApplyBaseline(base)
	if got := rep.Failing(Info); len(got) != 0 {
		t.Errorf("baseline issues still fail: %+v", got)
	}

	if (Settings{Disabled: []string{"no-such-rule"}}).Validate() == nil {
		t.Error("unknown rule accepted")
	}
	if (Settings{FailOn: "severe"}).Validate() == nil {
		t.Error("bad failOn accepted")
	}
	if g, on := (Settings{}).Gate(); !on || g != High {
		t.Error("default gate should be high")
	}
	if _, on := (Settings{FailOn: "none"}).Gate(); on {
		t.Error("failOn none should never fail")
	}
}

func TestPathPattern(t *testing.T) {
	for in, want := range map[string]string{
		"":                                     "/",
		"/users/42/orders":                     "/users/{id}/orders",
		"/files/0123456789abcdef":              "/files/{id}",
		"/a/very-long-readable-slug-name-here": "/a/very-long-readable-slug-name-here",
	} {
		if got := pathPattern(in); got != want {
			t.Errorf("pathPattern(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every expensive pattern has keywords, and they never hide a real match.
func TestPatternKeywords(t *testing.T) {
	samples := map[string][]string{
		"Java": {"at com.acme.Foo.bar(Foo.java:42)"}, ".NET": {`at App.Run() in C:\src\a.cs:line 10`},
		"Python": {"Traceback (most recent call last)"}, "Node.js": {"at f (/srv/app.js:10:5)", "at g (file:///x/y.mjs:1:2)"},
		"PHP": {"<b>Fatal error</b>: boom on line <b>3</b>", "Warning: x in /a.php on line 9"}, "Go": {"goroutine 7 [running]"},
		"Ruby":       {"app.rb:10:in `foo'"},
		"MySQL":      {"You have an error in your SQL syntax", "Warning: mysqli_query()", "MySqlException", "com.mysql.jdbc.X"},
		"PostgreSQL": {"PG::SyntaxError", "org.postgresql.util.PSQLException", "pg_query()", "ERROR:  syntax error at or near \"x\""},
		"Oracle":     {"ORA-00933"}, "SQL Server": {"Unclosed quotation mark after the character string", "Microsoft OLE DB Provider for SQL Server", "System.Data.SqlClient.SqlException", "SqlException (0x80131904)"},
		"SQLite":         {"SQLITE_ERROR", "SQLite3::SQLException", "sqlite3.OperationalError", `near "x": syntax error`},
		"generic":        {"SQLSTATE[42000]", "unterminated quoted string", "quoted string not properly terminated"},
		"AWS access key": {"AKIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE"}, "private key": {"-----BEGIN RSA PRIVATE KEY"},
		"GitHub token":      {"ghp_" + strings.Repeat("a", 36), "github_pat_" + strings.Repeat("a", 60)},
		"Stripe secret key": {"sk_live_" + strings.Repeat("a", 24), "rk_live_" + strings.Repeat("b", 24)},
		"Slack token":       {"xoxb-1234567890-abc"}, "Slack webhook": {"https://hooks.slack.com/services/T1/B2/abc"},
		"SendGrid key":        {"SG." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 43)},
		"Google OAuth secret": {"GOCSPX-" + strings.Repeat("a", 28)}, "npm token": {"npm_" + strings.Repeat("a", 36)},
		"OpenAI key":                 {"sk-proj-" + strings.Repeat("a", 20) + "T3BlbkFJ" + strings.Repeat("b", 20)},
		"Anthropic key":              {"sk-ant-api03-" + strings.Repeat("a", 90)},
		"database URL with password": {"postgres://u:p@db.local", "mysql://u:p@db", "mongodb+srv://u:p@c.example", "redis://u:p@r", "amqp://u:p@q"},
	}
	for k, v := range map[string][]string{
		"bcrypt": {"$2y$10$" + strings.Repeat("b", 53)}, "argon2": {"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"},
		"sha512-crypt": {"$6$salt$" + strings.Repeat("c", 86)}, "md5-crypt": {"$1$salt$" + strings.Repeat("d", 22)},
		"PBKDF2":                   {"pbkdf2_sha256$260000$salt$" + strings.Repeat("e", 30)},
		"hex digest":               {`"password":"5f4dcc3b5aa765d61d8327deb882cf99"`, `"pwd": "` + strings.Repeat("a", 64) + `"`, `"passHash":"` + strings.Repeat("f", 40) + `"`},
		"LDAP":                     {"javax.naming.InvalidNameException", "LDAPException", "Bad search filter", "ldap_search()"},
		"XPath":                    {"XPathException", "lxml.etree.XPathEvalError", "SimpleXMLElement::xpath()", "Invalid predicate"},
		"XML parser":               {"org.xml.sax.SAXParseException", "lxml.etree.XMLSyntaxError", "DOCTYPE is disallowed", "XML parsing error", "External entity"},
		"NoSQL":                    {"MongoServerError", "MongoError", "CastError: Cast to ObjectId failed", "unknown operator: $foo"},
		"Unix path":                {" /var/www/html/index.php", "(/home/deploy/app/models.py", "=/srv/api/main.go", " /usr/local/lib/x.rb"},
		"Windows path":             {`C:\inetpub\wwwroot\a.aspx`, `D:\Projects\shop\Web.config`, `c:\Program Files (x86)\App\x.dll`},
		"AWS instance credentials": {`"AccessKeyId": "ASIAIOSFODNN7EXAMPLE", "SecretAccessKey": "x"`},
		"AWS instance metadata":    {"ami-id\nami-launch-index\ninstance-id\n"},
		"GCP metadata":             {`"serviceAccounts": {"default": {"email": "a@b"}}`, "/computeMetadata/v1/instance"},
		"Azure IMDS":               {`"compute": {"location": "x", "subscriptionId": "y"}`},
		"DOM sink":                 {"x.innerHTML = location.hash", "document.write(document.URL)", "eval(window.name)", "$('#a').html(location.search)", "el.insertAdjacentHTML('beforeend', document.referrer)"},
		"field":                    {`"password":"x1"`, `"SSN": "123"`, `"cardNumber":"4111"`, `"cvv":123`, `"iban":"DE89"`, `"pin":"1234"`, `"client_secret":"abc"`},
	} {
		samples[k] = v
	}
	for _, tbl := range [][]pattern{stackRes, sqlRes, secretRes, hashRes, injectionRes, filePathRes, metadataRes, {domSinkRe, sensitiveFieldRe}} {
		for _, p := range tbl {
			if len(p.hints) == 0 {
				t.Errorf("%s has no keywords", p.name)
			}
			ss, ok := samples[p.name]
			if !ok {
				t.Errorf("%s has no sample", p.name)
			}
			for _, s := range ss {
				if p.re.FindString(s) == "" {
					t.Errorf("%s: sample %q doesn't match the regex", p.name, s)
				} else if p.find(s, strings.ToLower(s)) == "" {
					t.Errorf("%s: keywords hide the match in %q", p.name, s)
				}
			}
		}
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// signedJWT makes an HS256 token signed with secret.
func signedJWT(secret string) string {
	enc := base64.RawURLEncoding.EncodeToString
	signing := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"1","exp":9999999999}`))
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(signing))
	return signing + "." + enc(m.Sum(nil))
}
