package ai

import "regexp"

// Masked stands for a credential that the AI provider must not see.
const Masked = "[masked]"

// refEnd matches a value that only refers to an artifact, e.g. password={{artifact:12}}: nothing to mask.
var refEnd = regexp.MustCompile(`[=:>"'\s]\{\{artifact:\d+\}\}$`)

func mask(re *regexp.Regexp, s, repl string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		if refEnd.MatchString(m) {
			return m
		}
		return re.ReplaceAllString(m, repl)
	})
}

// secretName matches a field name that holds a credential: telling words anywhere in it (newPassword,
// user[password], X-Api-Token), and short words only as a whole part (user_pin, but not shipping).
const secretName = `(?:[\w.%\[\]-]*(?:password|passwd|passphrase|passcode|secret|token|api_?-?key|access_?-?key|private_?-?key|credential)[\w.%\[\]-]*|` +
	`(?:[\w.%\[-]*(?:[_.\[-]|%5b))?(?:pass|pwd|authorization|auth|session_?id|sessid|sid|jwt|otp|pin|cvv|cvc|card_?number|assertion|samlresponse|signature|code_verifier)(?:\]|%5d)?)`

var (
	// The whole value of these header lines is secret.
	headerRe = regexp.MustCompile(`(?im)^((?:proxy-)?authorization|[a-z0-9-]*(?:token|secret|password|api-?key|session-?id)|ocp-apim-subscription-key|dpop)(:[ \t]*).+$`)
	// Cookie headers keep the cookie names.
	cookieLineRe = regexp.MustCompile(`(?im)^(?:set-)?cookie:.*$`)
	cookieRe     = regexp.MustCompile(`((?:^(?:[Ss][Ee][Tt]-)?[Cc][Oo][Oo][Kk][Ii][Ee]:|;)[ \t]*)([^=;\s]+)=("[^"]*"|[^;\r\n]*)`)
	cookieAttr   = regexp.MustCompile(`(?i)^(?:path|domain|expires|max-age|samesite)$`)
	jwtRe        = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*)*`)
	// "password": "x" in JSON, and headers in settings; then the same inside a JSON string, where every
	// quote and backslash is escaped once more.
	jsonRe       = regexp.MustCompile(`(?is)("(?:` + secretName + `|cookie|set-cookie)"\s*:\s*")(?:[^"\\]|\\.)*`)
	jsonNestedRe = regexp.MustCompile(`(?is)(\\"(?:` + secretName + `|cookie|set-cookie)\\"\s*:\s*\\")(?:[^"\\]|\\[^"\\]|\\\\(?:\\.|[^\\]))*`)
	jsonNumRe    = regexp.MustCompile(`(?i)("(?:[a-z0-9_.-]*[_.-])?(?:pin|otp|cvv|cvc|card_?number|pass(?:word|code)?)"\s*:\s*)-?\d[\d.]*`)
	// password=x in URLs, forms and text.
	pairRe = regexp.MustCompile(`(?i)((?:^|[?&;\s"'(,])` + secretName + `=)([^&\s"'<>;,)]+)`)
	xmlRe  = regexp.MustCompile(`(?i)(<(?:[\w-]+:)?` + secretName + `(?:\s[^<>]*)?>)(?:<!\[CDATA\[)?[^<]+`)
	// A field of a multipart form: its headers, an empty line, the value up to the next boundary.
	multipartRe = regexp.MustCompile(`(?is)(content-disposition:[^\r\n]*\bname="?` + secretName + `"?(?:;[^\r\n]*)?\r?\n(?:[^\r\n]+\r?\n)*\r?\n).*?(\r?\n--|\z)`)
	schemeRe    = regexp.MustCompile(`(?i)\b(bearer|basic)[ \t]+[A-Za-z0-9+/=_.~-]{8,}`)
	urlUserRe   = regexp.MustCompile(`(://[^/\s:@"']+:)[^/\s@"']+@`)
	keyRe       = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bAKIA[A-Z0-9]{16}\b|\bAIza[A-Za-z0-9_-]{30,}|\bxox[a-z]-[A-Za-z0-9-]{10,}`)
)

// Redact masks credentials in text that is about to be sent to the AI provider. It recognizes them by
// name and shape, so it is a safety net, not a guarantee; other personal data is left alone.
func Redact(s string) string {
	s = keyRe.ReplaceAllString(s, Masked)
	s = multipartRe.ReplaceAllString(s, "${1}"+Masked+"${2}")
	s = mask(headerRe, s, "${1}${2}"+Masked)
	s = cookieLineRe.ReplaceAllStringFunc(s, func(line string) string {
		return cookieRe.ReplaceAllStringFunc(line, func(c string) string {
			m := cookieRe.FindStringSubmatch(c)
			if cookieAttr.MatchString(m[2]) || refEnd.MatchString(c) {
				return c
			}
			return m[1] + m[2] + "=" + Masked
		})
	})
	s = jwtRe.ReplaceAllString(s, Masked)
	s = mask(jsonRe, s, "${1}"+Masked)
	s = mask(jsonNestedRe, s, "${1}"+Masked)
	s = jsonNumRe.ReplaceAllString(s, `${1}"`+Masked+`"`)
	s = mask(pairRe, s, "${1}"+Masked)
	s = mask(xmlRe, s, "${1}"+Masked)
	s = schemeRe.ReplaceAllString(s, "${1} "+Masked)
	return urlUserRe.ReplaceAllString(s, "${1}"+Masked+"@")
}
