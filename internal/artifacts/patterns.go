// Package artifacts collects values from captured traffic that are worth reusing in tests: usernames,
// passwords, emails, IDs, tokens, personal data and whatever the user's or the assistant's own patterns find.
package artifacts

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"proxyscope/internal/ai"
	"proxyscope/internal/analytics"
	"proxyscope/internal/capture"
)

const (
	maxValue  = 8 << 10 // longer matches are ignored
	maxName   = 80
	maxText   = 1 << 20 // of a body that has no fields, e.g. HTML
	maxHits   = 100     // per pattern and exchange
	maxCustom = 50
	maxRegex  = 1000
)

// Pattern finds one kind of artifact. It is matched against the text that text returns; the value is
// the group "value", else the first group, else the whole match. The group "name" is optional.
type Pattern struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind"`
	Regex   string            `json:"regex"`
	Off     bool              `json:"off,omitempty"`
	AI      bool              `json:"ai,omitempty"`
	BuiltIn bool              `json:"builtIn,omitempty"`
	fields  bool              // not for bodies without fields: code is full of lines like "x.id=y"
	valid   func(string) bool // checks what a regex can't, e.g. a checksum; nil accepts all
}

var builtIn = []Pattern{
	{Name: "Username field", Kind: "username", fields: true, Regex: `(?im)^(?<name>(?:[^=:\n]*[ .\[_-])?(?:user_?-?name|user|uname|login|login_?-?id|account_?-?name|nick_?-?name)\]?)=(?<value>.+)$`},
	{Name: "Password field", Kind: "password", fields: true, Regex: `(?im)^(?<name>[^=:\n]*(?:password|passwd|passphrase|passcode)[^=:\n]*|(?:[^=:\n]*[ .\[_-])?(?:pwd|pass|pin)\]?)=(?<value>.+)$`},
	{Name: "Email address", Kind: "email", Regex: `(?i)\b[a-z0-9][a-z0-9._%+-]*@(?:[a-z0-9-]+\.)+[a-z]{2,}\b`},
	{Name: "Authorization header", Kind: "token", fields: true, Regex: `(?im)^(?<name>(?:proxy-)?authorization(?:: *(?:bearer|basic|token))?)(?:: *| +)(?<value>\S.*)$`},
	{Name: "JWT", Kind: "token", Regex: `\beyJ[\w-]{8,}\.eyJ[\w-]+\.[\w-]*`},
	{Name: "Token field or header", Kind: "token", fields: true, Regex: `(?im)^(?<name>[^=:\n]*(?:token|secret|csrf|xsrf|api_?-?key|access_?-?key)[^=:\n]*)(?:=|: *)(?<value>\S{8,})$`},
	{Name: "Token in HTML", Kind: "token", Regex: `(?i)<(?:input|meta)\b[^>]*\bname="(?<name>[^"]*(?:csrf|xsrf|token|nonce)[^"]*)"[^>]*\b(?:value|content)="(?<value>[^"]{8,})"`},
	{Name: "Session cookie", Kind: "session", fields: true, Regex: `(?im)^(?<name>cookie [^=\n]*(?:sess|sid|auth|jwt|remember)[^=\n]*)=(?<value>.{8,})$`},
	{Name: "API key", Kind: "key", Regex: `\b(?:[spr]k[-_][A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}\b|AIza[A-Za-z0-9_-]{30,}|xox[a-z]-[A-Za-z0-9-]{10,})`},
	{Name: "ID field", Kind: "id", fields: true, Regex: `(?m)^(?<name>(?:[^=:\n]*[ .\[_-])?(?:id|ID|Id|uid|guid|uuid)\]?|[^=:\n]*[a-z](?:Id|ID))=(?<value>[\w-]{1,64})$`},
	{Name: "ID in URL path", Kind: "id", fields: true, Regex: `(?m)^(?<name>path [^=\n]+)=(?<value>\d+|[0-9a-f]{24})$`},
	{Name: "UUID", Kind: "id", Regex: `(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b`},
	{Name: "Phone field", Kind: "phone", fields: true, valid: phone, Regex: `(?im)^(?<name>(?:[^=:\n]*phone|(?:[^=:\n]*[ .\[_-])?(?:mobile|cell|tel|fax|msisdn))(?:_?-?(?:number|num|no))?\]?)=(?<value>\+?[\d(][\d ().-]{5,20}\d)$`},
	{Name: "Phone number", Kind: "phone", valid: phone, Regex: `(?m)(?:^|[^\w+/\n])(?<value>\+[1-9]\d{0,2}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{1,4}(?:[ .-]?\d{2,4}){1,4}|\(\d{3}\) ?\d{3}-\d{4})\b`},
	{Name: "Card number", Kind: "card", valid: luhn, Regex: `(?m)(?:^|[^\w.\n])(?<value>(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011|65\d{2})(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})\b`},
	{Name: "IBAN", Kind: "iban", valid: iban, Regex: `\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b`},
	{Name: "Identity number field", Kind: "identity", fields: true, Regex: `(?im)^(?<name>(?:[^=:\n]*[ .\[_-])?(?:ssn|(?:social_?-?security|passport|national_?-?insurance)(?:_?-?(?:number|num|no))?|personal_?-?code|tax_?-?number)\]?)=(?<value>[a-z0-9][a-z0-9 -]{4,24})$`},
	{Name: "Birth date field", Kind: "birth date", fields: true, Regex: `(?im)^(?<name>(?:[^=:\n]*[ .\[_-])?(?:dob|birth_?-?da(?:te|y)|date_?-?of_?-?birth)\]?)=(?<value>.*\d.*)$`},
	{Name: "Address field", Kind: "location", fields: true, Regex: `(?im)^(?<name>(?:[^=:\n]*[ .\[_-])?(?:street(?:_?-?(?:address|name))?|city|town|zip(?:_?-?code)?|post(?:al)?_?-?code)\]?|(?:[^=:\n]*[ .\[])?(?:(?:billing|shipping|delivery|home|postal|mailing)_?-?)?address(?:_?-?line)?_?-?\d?\]?)=(?<value>[^@\n]+)$`},
	{Name: "Coordinate field", Kind: "location", fields: true, Regex: `(?im)^(?<name>[^=:\n]*(?:latitude|longitude)\]?|(?:[^=:\n]*[ .\[_-])?(?:lat|lng|lon|long)\]?|[^=:\n]*coordinates(?:\[\])+)=(?<value>-?\d{1,3}\.\d+)$`},
	{Name: "Coordinates", Kind: "location", fields: true, Regex: `(?m)(?:^|[^\w.\n])(?<value>-?\d{1,2}\.\d{3,}, ?-?\d{1,3}\.\d{3,})\b`},
	{Name: "IP address", Kind: "ip", Regex: `(?m)(?:^|[^\w.\n])(?<value>(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b`},
}

func phone(s string) bool {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n >= 7 && n <= 15
}

// luhn checks the checksum of a card number.
func luhn(s string) bool {
	sum, double := 0, false
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		d := int(s[i] - '0')
		if double {
			d = d*2/10 + d*2%10
		}
		sum, double = sum+d, !double
	}
	return sum%10 == 0
}

// iban checks the length and checksum (ISO 7064 mod 97) of an IBAN in upper case.
func iban(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rem := 0
	for _, r := range s[4:] + s[:4] {
		if r >= 'A' {
			rem = (rem*100 + int(r-'A') + 10) % 97
		} else {
			rem = (rem*10 + int(r-'0')) % 97
		}
	}
	return rem == 1
}

// secretKinds are hidden from the AI provider unless the user shares secrets.
var secretKinds = []string{"password", "token", "session", "key", "secret", "card", "iban", "identity"}

var kindRe = regexp.MustCompile(`^[a-z][a-z0-9 _-]{0,29}$`)

// Settings are the user's own patterns and the names of the predefined ones that are off.
type Settings struct {
	Off    []string  `json:"off,omitempty"`
	Custom []Pattern `json:"custom,omitempty"`
}

// Parse reads saved settings; nil means the defaults.
func Parse(raw json.RawMessage) (set Settings, err error) {
	if len(raw) > 0 {
		err = json.Unmarshal(raw, &set)
	}
	return set, err
}

// All returns every pattern, the predefined ones first.
func (set Settings) All() []Pattern {
	out := slices.Clone(builtIn)
	for i := range out {
		out[i].BuiltIn, out[i].Off = true, slices.Contains(set.Off, out[i].Name)
	}
	return append(out, set.Custom...)
}

// Set adds or replaces the pattern with p's name. Predefined ones can only be turned on and off.
func (set *Settings) Set(p Pattern) error {
	p.Name, p.Kind = strings.TrimSpace(p.Name), strings.ToLower(strings.TrimSpace(p.Kind))
	if slices.ContainsFunc(builtIn, func(b Pattern) bool { return b.Name == p.Name }) {
		if p.AI {
			return fmt.Errorf("%q is a predefined pattern; choose another name", p.Name)
		}
		set.Off = slices.DeleteFunc(set.Off, func(n string) bool { return n == p.Name })
		if p.Off {
			set.Off = append(set.Off, p.Name)
		}
		return nil
	}
	p.BuiltIn = false
	if p.Name == "" || utf8.RuneCountInString(p.Name) > maxName {
		return fmt.Errorf("the name must have 1 to %d characters", maxName)
	}
	if !kindRe.MatchString(p.Kind) {
		return errBadKind
	}
	if p.Regex == "" || len(p.Regex) > maxRegex {
		return fmt.Errorf("the pattern must have 1 to %d characters", maxRegex)
	}
	re, err := regexp.Compile(p.Regex)
	if err != nil {
		return err
	}
	if re.MatchString("") {
		return errors.New("the pattern matches empty text")
	}
	i := slices.IndexFunc(set.Custom, func(c Pattern) bool { return c.Name == p.Name })
	switch {
	case i >= 0 && p.AI && !set.Custom[i].AI:
		return fmt.Errorf("the user made the pattern %q; choose another name", p.Name)
	case i >= 0:
		set.Custom[i] = p
	case len(set.Custom) >= maxCustom:
		return fmt.Errorf("there are already %d own patterns", maxCustom)
	default:
		set.Custom = append(set.Custom, p)
	}
	return nil
}

// Remove deletes one of the user's patterns.
func (set *Settings) Remove(name string) {
	set.Custom = slices.DeleteFunc(set.Custom, func(p Pattern) bool { return p.Name == name })
}

var errBadKind = errors.New("the kind must be a short lower-case word, like token or email")

// noisyHeader names headers that are different in every message or only repeat other parts of it.
var noisyHeader = regexp.MustCompile(`(?i)^(?:cookie|set-cookie|referer|user-agent|etag|if-none-match|nel|cf-ray|sec-.*|.*(?:request-?id|trace|correlation|report|policy).*)$`)

// text is what patterns search: one line for each header ("Name: value"), cookie ("cookie name=value"),
// URL parameter, form field and JSON value ("name=value", decoded; "user.id=5") and pair of path segments
// ("path users=5"). free has the bodies without fields as they are.
// shortcut: WebSocket messages are not searched, add them when an application sends its values there.
func text(ex *capture.Exchange) (fields, free string) {
	if slices.Contains(ex.Tags, "probe") { // attack payloads of the active scan
		return "", ""
	}
	var b, rest strings.Builder
	field := func(name, value string) {
		value, _, _ = strings.Cut(value, "\n")
		b.WriteString(strings.ReplaceAll(name, "\n", " ") + "=" + strings.TrimRight(value, "\r") + "\n")
	}
	message := func(m *capture.Message) {
		for _, h := range m.Headers {
			switch cookies := strings.Split(h.Value, ";"); {
			case strings.EqualFold(h.Name, "Set-Cookie"):
				cookies = cookies[:1] // the rest are attributes
				fallthrough
			case strings.EqualFold(h.Name, "Cookie"):
				for _, c := range cookies {
					name, value, _ := strings.Cut(strings.TrimSpace(c), "=")
					field("cookie "+name, value)
				}
			case !noisyHeader.MatchString(h.Name):
				b.WriteString(h.Name + ": " + h.Value + "\n")
			}
		}
		found := false
		analytics.BodyParams(m, func(k, v string) { found = true; field(k, v) })
		if found || !textual(capture.Get(m.Headers, "Content-Type")) {
			return
		}
		if body, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding")); err == nil {
			rest.Write(body[:min(len(body), maxText)])
			rest.WriteByte('\n')
		}
	}
	if !slices.Contains(ex.Tags, "ai") { // the assistant's own test values are not discoveries
		if u, err := url.Parse(ex.Request.URL); err == nil {
			parts := strings.Split(strings.Trim(u.Path, "/"), "/")
			for i := 1; i < len(parts); i++ {
				field("path "+parts[i-1], parts[i])
			}
			for k, vs := range u.Query() {
				for _, v := range vs {
					field(k, v)
				}
			}
		}
		message(&ex.Request.Message)
	}
	message(&ex.Response.Message)
	return b.String(), rest.String()
}

func textual(contentType string) bool {
	mt, _, _ := mime.ParseMediaType(contentType)
	return strings.HasPrefix(mt, "text/") && mt != "text/css" || strings.Contains(mt, "json") || strings.Contains(mt, "xml") && mt != "image/svg+xml" ||
		strings.Contains(mt, "javascript") || mt == "application/x-www-form-urlencoded"
}

type compiled struct {
	Pattern
	re          *regexp.Regexp
	value, name int // groups; name is 0 without one
}

func compile(patterns []Pattern) []compiled {
	var out []compiled
	for _, p := range patterns {
		re, err := regexp.Compile(p.Regex)
		if p.Off || err != nil {
			continue
		}
		c := compiled{p, re, re.SubexpIndex("value"), max(re.SubexpIndex("name"), 0)}
		if c.value < 0 {
			c.value = min(re.NumSubexp(), 1)
			if c.value == c.name {
				c.value = 0
			}
		}
		out = append(out, c)
	}
	return out
}

type hit struct {
	kind, value, name, by string
	secret                bool
}

var assetName = regexp.MustCompile(`(?i)@[\dx.]*\.?(?:png|jpe?g|gif|svg|webp|avif|css|js)$`) // logo@2x.png

func find(ex *capture.Exchange, patterns []compiled) []hit {
	fields, free := text(ex)
	return append(search(fields, patterns, false), search(free, patterns, true)...)
}

func search(text string, patterns []compiled, free bool) []hit {
	var out []hit
	whole := "" // the redacted text, when needed
	for _, p := range patterns {
		if p.fields && free {
			continue
		}
		for _, m := range p.re.FindAllStringSubmatchIndex(text, maxHits) {
			from, to := m[2*p.value], m[2*p.value+1]
			if from < 0 || to-from > maxValue {
				continue
			}
			v := strings.TrimSpace(text[from:to])
			if !usable(v) || p.valid != nil && !p.valid(v) || p.Kind == "email" && assetName.MatchString(v) {
				continue
			}
			// The AI may see the value only if it would when reading the exchange itself.
			lineStart := strings.LastIndexByte(text[:m[0]], '\n') + 1
			end := min(m[1]+300, len(text))
			if i := strings.IndexByte(text[m[1]:end], '\n'); i >= 0 {
				end = m[1] + i
			}
			near := text[max(lineStart, m[0]-300):end]
			secretField := !free && secretLine(text[lineStart:end])
			hidden := func(v string) bool {
				if secretField || masks(near, ai.Redact(near), v) {
					return true
				}
				if p.BuiltIn { // shortcut: only the 300 characters around it count, use the whole text if a predefined pattern shows parts of long secrets
					return false
				}
				if whole == "" {
					whole = ai.Redact(text)
				}
				return masks(text, whole, v)
			}
			// Cloned: a substring would keep the whole text in memory.
			h := hit{kind: p.Kind, value: strings.Clone(v), by: p.Name, secret: slices.Contains(secretKinds, p.Kind) || hidden(v)}
			if p.name > 0 && m[2*p.name] >= 0 {
				if n := text[m[2*p.name]:m[2*p.name+1]]; p.BuiltIn || !hidden(n) {
					h.name = strings.Clone(cut(n))
				}
			}
			out = append(out, h)
		}
	}
	return out
}

// secretLine reports whether a decoded line holds a credential. Its value may contain & or spaces, where
// masking would stop, so the name decides.
func secretLine(line string) bool {
	name, _, ok := strings.Cut(line, "=")
	return strings.HasPrefix(line, "cookie ") || ok && ai.Redact(name+"=x") != name+"=x"
}

// masks reports whether v occurs less often in the redacted text. A short value can also be part of an
// unrelated secret; it is then hidden too, but still usable.
func masks(text, redacted, v string) bool {
	return strings.Count(strings.ReplaceAll(redacted, ai.Masked, ""), v) < strings.Count(text, v)
}

func usable(v string) bool {
	switch strings.ToLower(v) {
	case "", "null", "true", "false", "undefined":
		return false
	}
	return utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl) && !strings.HasPrefix(v, "<file: ")
}

func cut(name string) string {
	name = strings.TrimSpace(name)
	if r := []rune(name); len(r) > maxName {
		return string(r[:maxName])
	}
	return name
}
