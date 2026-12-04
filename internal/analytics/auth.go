package analytics

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"proxyscope/internal/capture"
)

// authPathRe picks requests scanned first for auth (login, token, oauth…).
var authPathRe = regexp.MustCompile(`(?i)/(?:login|logout|signin|sign-in|signup|auth|oauth2?|token|authorize|sso|saml2?|openid|oidc|session|jwks|\.well-known|cas|connect|identity|account)(?:[/?.]|$)`)

var (
	jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)
	jweRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
)

// idps maps a host (exact or as a suffix after a dot) to an identity provider.
var idps = []struct{ host, name string }{
	{"auth0.com", "Auth0"}, {"okta.com", "Okta"}, {"oktapreview.com", "Okta"}, {"okta-emea.com", "Okta"},
	{"login.microsoftonline.com", "Microsoft Entra ID"}, {"sts.windows.net", "Microsoft Entra ID"},
	{"login.live.com", "Microsoft account"}, {"b2clogin.com", "Azure AD B2C"},
	{"amazoncognito.com", "AWS Cognito"},
	{"identitytoolkit.googleapis.com", "Firebase Auth"}, {"securetoken.googleapis.com", "Firebase Auth"},
	{"securetoken.google.com", "Firebase Auth"}, {"accounts.google.com", "Google Sign-In"},
	{"appleid.apple.com", "Sign in with Apple"}, {"github.com/login/oauth", "GitHub OAuth"},
	{"clerk.accounts.dev", "Clerk"}, {"clerk.com", "Clerk"}, {"onelogin.com", "OneLogin"},
	{"pingidentity.com", "Ping Identity"}, {"pingone.com", "Ping Identity"}, {"duosecurity.com", "Duo"},
	{"frontegg.com", "Frontegg"}, {"stytch.com", "Stytch"}, {"workos.com", "WorkOS"},
	{"kinde.com", "Kinde"}, {"fusionauth.io", "FusionAuth"}, {"descope.com", "Descope"},
	{"cloudflareaccess.com", "Cloudflare Access"}, {"login.salesforce.com", "Salesforce"},
}

// idpOf names the identity provider behind a host, or an issuer URL's host and path.
func idpOf(hostPath string) string {
	hostPath = strings.ToLower(hostPath)
	h, _, _ := strings.Cut(hostPath, "/")
	if strings.HasPrefix(h, "cognito-idp.") && strings.HasSuffix(h, ".amazonaws.com") {
		return "AWS Cognito"
	}
	for _, p := range idps {
		if strings.Contains(p.host, "/") {
			if strings.HasPrefix(hostPath, p.host) {
				return p.name
			}
			continue
		}
		if h == p.host || strings.HasSuffix(h, "."+p.host) {
			return p.name
		}
	}
	if strings.Contains(hostPath, "/realms/") {
		return "Keycloak"
	}
	return ""
}

// authCookies maps a cookie-name pattern to the auth product that sets it.
var authCookies = []struct {
	re        *regexp.Regexp
	cat, name string
}{
	{regexp.MustCompile(`^(?:KEYCLOAK_SESSION|KEYCLOAK_IDENTITY|KC_RESTART|AUTH_SESSION_ID)(?:_LEGACY)?$`), "Identity provider", "Keycloak"},
	{regexp.MustCompile(`^(?:__Secure-|__Host-)?(?:next-auth|authjs)\.session-token`), "Auth", "Auth.js / NextAuth"},
	{regexp.MustCompile(`^sb-.+-auth-token`), "Identity provider", "Supabase Auth"},
	{regexp.MustCompile(`^__client_uat|^__clerk_db_jwt`), "Identity provider", "Clerk"},
	{regexp.MustCompile(`^auth0[._]|^_legacy_auth0`), "Identity provider", "Auth0"},
	{regexp.MustCompile(`^(?:ESTSAUTH|ESTSAUTHPERSISTENT)$`), "Identity provider", "Microsoft Entra ID"},
	{regexp.MustCompile(`^MSISAuth`), "Identity provider", "AD FS"},
	{regexp.MustCompile(`^_shibsession_|^_shibstate_`), "Identity provider", "Shibboleth"},
	{regexp.MustCompile(`^SimpleSAML`), "Identity provider", "SimpleSAMLphp"},
	{regexp.MustCompile(`^ory_kratos_session$|^ory_session_`), "Identity provider", "Ory"},
	{regexp.MustCompile(`^authelia_session$`), "Auth", "Authelia"},
	{regexp.MustCompile(`^_pomerium`), "Auth", "Pomerium"},
	{regexp.MustCompile(`^_oauth2_proxy`), "Auth", "OAuth2 Proxy"},
	{regexp.MustCompile(`^CF_Authorization$`), "Auth", "Cloudflare Access"},
	{regexp.MustCompile(`^AWSELBAuthSessionCookie`), "Auth", "AWS ALB OIDC auth"},
	{regexp.MustCompile(`^TGC$|^CASTGC$`), "Identity provider", "Apereo CAS"},
	{regexp.MustCompile(`^(?:XSRF-TOKEN|csrftoken|_csrf|csrf_token|__Host-csrf)`), "Auth", "CSRF token"},
	{regexp.MustCompile(`^\.AspNetCore\.(?:Identity\.Application|Cookies)$`), "Auth", "ASP.NET Core Identity"},
	{regexp.MustCompile(`^\.ASPXAUTH$`), "Auth", "ASP.NET Forms auth"},
	{regexp.MustCompile(`^remember_(?:web|user)_|^remember_token$`), "Auth", "Remember-me cookie"},
}

// Credentials in query strings end up in logs, history and Referer headers.
var urlSecretRe = regexp.MustCompile(`(?i)^(?:access_token|id_token|api_?key|apikey|token|password|passwd|secret|client_secret|auth)$`)

// auth records authentication/authorization technologies seen in a request/response pair.
// It returns the identity provider the request went to, if any.
func (f *fingerprinter) auth(ex *capture.Exchange, rec func(cat, name, ver, evidence string, implies []string)) (idp string) {
	req := ex.Request
	u, _ := url.Parse(req.URL)
	if u == nil {
		u = &url.URL{}
	}
	plainHTTP := u.Scheme == "http"

	if idp = idpOf(u.Host + u.Path); idp != "" {
		rec("Identity provider", idp, "", "request to "+u.Host, nil)
	}

	for _, h := range req.Headers {
		v := strings.TrimSpace(h.Value)
		switch strings.ToLower(h.Name) {
		case "authorization", "proxy-authorization":
			scheme, cred, _ := strings.Cut(v, " ")
			ev := h.Name + ": " + scheme + " " + mask(cred)
			switch strings.ToLower(scheme) {
			case "bearer":
				if !f.jwt(cred, h.Name+": Bearer", rec) {
					rec("Auth", "Bearer token (opaque)", "", ev, nil)
				}
				rec("Auth", "Bearer auth", "", ev, nil)
			case "basic":
				rec("Auth", "HTTP Basic", "", ev, nil)
				if plainHTTP {
					rec("Auth warning", "Basic auth over plain HTTP", "", ev+" to "+u.Host, nil)
				}
			case "digest":
				rec("Auth", "HTTP Digest", "", ev, nil)
			case "negotiate":
				if strings.HasPrefix(cred, "TlRMTVNT") { // base64 "NTLMSSP"
					rec("Auth", "NTLM", "", ev, []string{"OS:Windows"})
				} else {
					rec("Auth", "Kerberos (SPNEGO)", "", ev, nil)
				}
			case "ntlm":
				rec("Auth", "NTLM", "", ev, []string{"OS:Windows"})
			case "aws4-hmac-sha256":
				rec("Auth", "AWS Signature v4", "", ev, nil)
			case "hawk":
				rec("Auth", "Hawk", "", ev, nil)
			case "oauth":
				rec("Auth", "OAuth 1.0a", "", ev, nil)
			case "dpop":
				rec("Auth", "OAuth 2.0 DPoP", "", ev, nil)
				f.jwt(cred, h.Name+": DPoP", rec)
			case "sharedkey", "sharedkeylite":
				rec("Auth", "Azure Shared Key", "", ev, nil)
			case "token", "apikey", "api-key", "key":
				rec("Auth", "API key header", "", ev, nil)
			default:
				if !f.jwt(v, h.Name, rec) {
					rec("Auth", "Authorization: "+scheme, "", ev, nil)
				}
			}
		case "x-api-key", "api-key", "apikey", "x-api-token", "x-auth-token", "x-access-token", "ocp-apim-subscription-key":
			if !f.jwt(v, h.Name, rec) {
				rec("Auth", "API key header", "", h.Name+": "+mask(v), nil)
			}
		case "x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token":
			rec("Auth", "CSRF token", "", h.Name+": "+mask(v), nil)
		case "x-amz-security-token":
			rec("Auth", "AWS temporary credentials", "", h.Name+": "+mask(v), nil)
		case "dpop":
			rec("Auth", "OAuth 2.0 DPoP", "", "DPoP: "+mask(v), nil)
		case "cookie":
			for _, c := range strings.Split(v, ";") {
				name, val, _ := strings.Cut(strings.TrimSpace(c), "=")
				f.jwt(val, "Cookie "+name, rec)
				authCookie(name, "Cookie: "+name, rec)
			}
		}
	}

	q := u.Query()
	for k, vs := range q {
		for _, v := range vs {
			f.jwt(v, "query "+k, rec)
		}
		if urlSecretRe.MatchString(k) {
			rec("Auth warning", "Credentials in URL", "", "query parameter "+k+"="+mask(q.Get(k)), nil)
		}
	}
	switch {
	case q.Has("SAMLRequest") || q.Has("SAMLResponse"):
		rec("Auth", "SAML 2.0", "", "query has SAMLRequest/SAMLResponse", nil)
	case q.Has("response_type") && q.Has("client_id"):
		ev := "authorization request: response_type=" + q.Get("response_type")
		if strings.Contains(" "+q.Get("scope")+" ", " openid ") {
			rec("Auth", "OpenID Connect", "", ev+", scope has openid", []string{"Auth:OAuth 2.0"})
		} else {
			rec("Auth", "OAuth 2.0", "", ev, nil)
		}
		if q.Has("code_challenge") {
			rec("Auth", "OAuth 2.0 PKCE", q.Get("code_challenge_method"), "code_challenge in authorization request", nil)
		}
	case q.Has("code") && q.Has("state"):
		rec("Auth", "OAuth 2.0", "", "callback with code and state", nil)
	}
	p := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(p, "/.well-known/openid-configuration"):
		rec("Auth", "OpenID Connect", "", "discovery document "+u.Path, []string{"Auth:OAuth 2.0"})
	case strings.HasSuffix(p, "/.well-known/oauth-authorization-server"):
		rec("Auth", "OAuth 2.0", "", "metadata "+u.Path, nil)
	case strings.HasSuffix(p, "/jwks.json") || strings.HasSuffix(p, "/jwks") || strings.HasSuffix(p, "/certs") && strings.Contains(p, "openid-connect"):
		rec("Auth", "JWKS", "", "key set "+u.Path, nil)
	case strings.Contains(p, "/protocol/openid-connect/"):
		rec("Identity provider", "Keycloak", "", "path "+u.Path, []string{"Auth:OpenID Connect"})
	case strings.Contains(p, "/saml"):
		rec("Auth", "SAML 2.0", "", "path "+u.Path, nil)
	case strings.HasPrefix(p, "/cas/login") || strings.HasPrefix(p, "/cas/servicevalidate"):
		rec("Identity provider", "Apereo CAS", "", "path "+u.Path, nil)
	}
	if strings.HasPrefix(p, "/auth/v1/") && strings.HasSuffix(u.Hostname(), ".supabase.co") {
		rec("Identity provider", "Supabase Auth", "", "request to "+u.Host+u.Path, nil)
	}

	if body := decoded(&req.Message, 64<<10); body != "" {
		form, _ := url.ParseQuery(body)
		if gt := form.Get("grant_type"); gt != "" {
			rec("Auth", "OAuth 2.0", gt, "token request grant_type="+gt, nil)
		}
		if form.Has("SAMLResponse") || form.Has("SAMLRequest") {
			rec("Auth", "SAML 2.0", "", "form posts SAMLResponse/SAMLRequest", nil)
		}
		f.jwtIn(body, "request body", rec)
	}

	if !ex.HasResponse {
		return idp
	}
	for _, h := range ex.Response.Headers {
		switch strings.ToLower(h.Name) {
		case "www-authenticate", "proxy-authenticate":
			scheme, _, _ := strings.Cut(strings.TrimSpace(h.Value), " ")
			ev := h.Name + ": " + short(h.Value)
			switch strings.ToLower(scheme) {
			case "basic":
				rec("Auth", "HTTP Basic", "", ev, nil)
			case "digest":
				rec("Auth", "HTTP Digest", "", ev, nil)
			case "bearer":
				rec("Auth", "Bearer auth", "", ev, nil)
			case "negotiate":
				rec("Auth", "Kerberos (SPNEGO)", "", ev, nil)
			case "ntlm":
				rec("Auth", "NTLM", "", ev, []string{"OS:Windows"})
			case "dpop":
				rec("Auth", "OAuth 2.0 DPoP", "", ev, nil)
			default:
				rec("Auth", "WWW-Authenticate: "+scheme, "", ev, nil)
			}
		case "set-cookie":
			name, rest, _ := strings.Cut(h.Value, "=")
			name = strings.TrimSpace(name)
			val, _, _ := strings.Cut(rest, ";")
			f.jwt(val, "Set-Cookie "+name, rec)
			authCookie(name, "Set-Cookie: "+name, rec)
		}
	}
	ct := strings.ToLower(capture.Get(ex.Response.Headers, "Content-Type"))
	if !strings.Contains(ct, "json") && !strings.Contains(ct, "html") && !strings.Contains(ct, "x-www-form-urlencoded") {
		return idp
	}
	body := decoded(&ex.Response.Message, maxHTMLScan)
	if body == "" {
		return idp
	}
	if strings.Contains(ct, "json") {
		var m map[string]any
		if json.Unmarshal([]byte(body), &m) == nil {
			switch {
			case m["access_token"] != nil || m["id_token"] != nil:
				tt, _ := m["token_type"].(string)
				rec("Auth", "OAuth 2.0", "", "token response with access_token, token_type="+tt, nil)
				if m["id_token"] != nil {
					rec("Auth", "OpenID Connect", "", "token response with id_token", nil)
				}
			case m["issuer"] != nil && m["jwks_uri"] != nil:
				iss, _ := m["issuer"].(string)
				rec("Auth", "OpenID Connect", "", "discovery issuer="+short(iss), []string{"Auth:OAuth 2.0"})
				if idp := idpOf(strings.TrimPrefix(strings.TrimPrefix(iss, "https://"), "http://")); idp != "" {
					rec("Identity provider", idp, "", "issuer "+short(iss), nil)
				}
			case isJWKS(m):
				rec("Auth", "JWKS", "", "response is a JSON Web Key Set", nil)
			}
		}
	}
	if strings.Contains(ct, "html") {
		switch {
		case strings.Contains(body, `name="SAMLResponse"`) || strings.Contains(body, `name="SAMLRequest"`):
			rec("Auth", "SAML 2.0", "", "body: auto-post form with SAMLResponse", nil)
		case strings.Contains(body, "accounts.google.com/gsi/client"):
			rec("Identity provider", "Google Sign-In", "", "body: loads accounts.google.com/gsi/client", nil)
		case strings.Contains(body, "appleid.auth.js"):
			rec("Identity provider", "Sign in with Apple", "", "body: loads appleid.auth.js", nil)
		}
	}
	f.jwtIn(body, "response body", rec)
	return idp
}

func authCookie(name, ev string, rec func(cat, name, ver, evidence string, implies []string)) {
	for _, c := range authCookies {
		if c.re.MatchString(name) {
			rec(c.cat, c.name, "", ev, nil)
		}
	}
}

// jwtIn looks for the first JWT or JWE inside a larger text.
func (f *fingerprinter) jwtIn(s, where string, rec func(cat, name, ver, evidence string, implies []string)) {
	if m := jweRe.FindString(s); m != "" && f.jwt(m, where, rec) {
		return
	}
	if m := jwtRe.FindString(s); m != "" {
		f.jwt(m, where, rec)
	}
}

// jwt records v when it is a JWT (or JWE), with its algorithm and issuer. It reports whether v was one.
func (f *fingerprinter) jwt(v, where string, rec func(cat, name, ver, evidence string, implies []string)) bool {
	v = strings.TrimSpace(strings.Trim(v, `"`))
	if dec, err := url.QueryUnescape(v); err == nil {
		v = dec
	}
	parts := strings.Split(v, ".")
	if (len(parts) != 3 && len(parts) != 5) || !strings.HasPrefix(v, "eyJ") {
		return false
	}
	var hdr struct {
		Alg, Enc, Kid, Typ, Jku, X5u string
	}
	if json.Unmarshal(b64url(parts[0]), &hdr) != nil || hdr.Alg == "" {
		return false
	}
	ev := where + ": " + v[:min(len(v), 16)] + "…"
	if len(parts) == 5 {
		rec("Auth", "JWE (encrypted JWT)", hdr.Alg+"/"+hdr.Enc, ev, nil)
		return true
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	json.Unmarshal(b64url(parts[1]), &claims)
	detail := []string{"alg " + hdr.Alg}
	if claims.Iss != "" {
		detail = append(detail, "iss "+claims.Iss)
	}
	if hdr.Kid != "" {
		detail = append(detail, "kid "+hdr.Kid)
	}
	rec("Auth", "JWT", hdr.Alg, short(ev+" ("+strings.Join(detail, ", ")+")"), nil)
	if strings.EqualFold(hdr.Alg, "none") {
		rec("Auth warning", "Unsigned JWT (alg none)", "", ev, nil)
	}
	if hdr.Jku != "" || hdr.X5u != "" {
		rec("Auth warning", "JWT with jku/x5u key URL", "", short(ev+" jku="+hdr.Jku+hdr.X5u), nil)
	}
	if claims.Iss != "" {
		iss := strings.TrimPrefix(strings.TrimPrefix(claims.Iss, "https://"), "http://")
		if idp := idpOf(iss); idp != "" {
			rec("Identity provider", idp, "", "JWT issuer "+short(claims.Iss), nil)
		}
	}
	return true
}

func isJWKS(m map[string]any) bool {
	keys, ok := m["keys"].([]any)
	if !ok || len(keys) == 0 {
		return false
	}
	k, ok := keys[0].(map[string]any)
	return ok && k["kty"] != nil
}

func b64url(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}

// decoded returns up to limit bytes of a message body as text, or "" when it can't be decoded.
func decoded(m *capture.Message, limit int) string {
	if len(m.Body) == 0 {
		return ""
	}
	body, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding"))
	if err != nil {
		return ""
	}
	return string(body[:min(len(body), limit)])
}

// mask hides a secret, keeping a short prefix so related values can be told apart.
func mask(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "…(" + strconv.Itoa(len(s)) + " chars)"
}
