package vulndb

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// Retire is the compiled retire.js repository: how to recognise JavaScript libraries and
// which of their versions are vulnerable.
type Retire struct {
	comps []retireComp
}

type retireComp struct {
	name                    string
	uri, filename, contents []*regexp.Regexp
	vulns                   []RetireVuln
}

// RetireVuln is one advisory for a version range [AtOrAbove, Below).
type RetireVuln struct {
	AtOrAbove string   `json:"atOrAbove"`
	Below     string   `json:"below"`
	Severity  string   `json:"severity"`
	CWE       []string `json:"cwe"`
	Info      []string `json:"info"`
	IDs       struct {
		Summary string   `json:"summary"`
		CVE     []string `json:"CVE"`
		GHSA    string   `json:"githubID"`
	} `json:"identifiers"`
}

// Detection is one library found in a script.
type Detection struct {
	Name, Version, How string
}

// versionRe is what retire.js substitutes for §§version§§. It is greedy, so build
// suffixes it swallows (jquery-1.8.3.min.js) are stripped with buildSuffix.
const versionRe = `[0-9][0-9.a-z_\-]+`

var buildSuffix = regexp.MustCompile(`(?:[.-](?:min|slim|prod|production|umd|esm|bundle|dist|js|full|core))+[.-]?$|[.-]$`)

// Retire loads the retire.js repository. Patterns Go's regexp engine can't compile
// (lookarounds, backreferences) are skipped.
func (d *DB) Retire(ctx context.Context) (*Retire, string, error) {
	b, warn, err := d.fetch(ctx, "retire.json", d.RetireURL)
	if err != nil {
		return nil, warn, err
	}
	r, err := ParseRetire(b)
	return r, warn, err
}

// ParseRetire compiles a retire.js jsrepository (v4) document.
func ParseRetire(b []byte) (*Retire, error) {
	var raw map[string]struct {
		Vulnerabilities []RetireVuln `json:"vulnerabilities"`
		Extractors      struct {
			URI         []string `json:"uri"`
			Filename    []string `json:"filename"`
			FileContent []string `json:"filecontent"`
		} `json:"extractors"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("retire.js repository: %w", err)
	}
	compile := func(pats []string) []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, p := range pats {
			if re, err := regexp.Compile(strings.ReplaceAll(p, "§§version§§", versionRe)); err == nil {
				out = append(out, re)
			}
		}
		return out
	}
	r := &Retire{}
	for name, c := range raw {
		if name == "retire-example" {
			continue
		}
		r.comps = append(r.comps, retireComp{
			name: name, vulns: c.Vulnerabilities,
			uri: compile(c.Extractors.URI), filename: compile(c.Extractors.Filename), contents: compile(c.Extractors.FileContent),
		})
	}
	return r, nil
}

// Detect finds libraries in a script by its URL and contents.
func (r *Retire) Detect(scriptURL, body string) []Detection {
	file := path.Base(strings.SplitN(scriptURL, "?", 2)[0])
	var out []Detection
	for _, c := range r.comps {
		try := func(res []*regexp.Regexp, s, how string) bool {
			for _, re := range res {
				if m := re.FindStringSubmatch(s); len(m) > 1 && m[1] != "" {
					out = append(out, Detection{Name: c.name, Version: buildSuffix.ReplaceAllString(m[1], ""), How: how + ": " + clip(m[0], 120)})
					return true
				}
			}
			return false
		}
		_ = try(c.filename, file, "file name") || try(c.uri, scriptURL, "URL") || (body != "" && try(c.contents, body, "file content"))
	}
	return out
}

// Vulns returns the advisories of a library version.
func (r *Retire) Vulns(name, version string) []RetireVuln {
	var out []RetireVuln
	for _, c := range r.comps {
		if c.name != name {
			continue
		}
		for _, v := range c.vulns {
			if (v.AtOrAbove == "" || Compare(version, v.AtOrAbove) >= 0) && (v.Below == "" || Compare(version, v.Below) < 0) {
				out = append(out, v)
			}
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Compare orders versions: numeric parts numerically, and a letter part after the common
// prefix marks a pre-release (1.9.0b1 < 1.9.0 < 1.9.1 < 1.10).
func Compare(a, b string) int {
	x, y := tokens(a), tokens(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		switch { // a missing part counts as 0, so 1.9 == 1.9.0 > 1.9.0b1
		case i >= len(x):
			if t := tail(y[i]); t != 0 {
				return -t
			}
			continue
		case i >= len(y):
			if t := tail(x[i]); t != 0 {
				return t
			}
			continue
		}
		p, q := x[i], y[i]
		pn, qn := isNum(p), isNum(q)
		switch {
		case pn && qn:
			p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
			if len(p) != len(q) {
				return sign(len(p) - len(q))
			}
			if c := strings.Compare(p, q); c != 0 {
				return c
			}
		case pn != qn:
			if pn { // a release number beats a pre-release label
				return 1
			}
			return -1
		default:
			if c := strings.Compare(strings.ToLower(p), strings.ToLower(q)); c != 0 {
				return c
			}
		}
	}
	return 0
}

// tail is the sign a leftover token gives the longer version: a non-zero number = newer,
// zero = same, a label = pre-release.
func tail(t string) int {
	switch {
	case !isNum(t):
		return -1
	case strings.TrimLeft(t, "0") == "":
		return 0
	}
	return 1
}

func tokens(v string) []string {
	var out []string
	cur := []rune{}
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			if len(cur) > 0 && !unicode.IsDigit(cur[0]) {
				flush()
			}
			cur = append(cur, r)
		case unicode.IsLetter(r):
			if len(cur) > 0 && unicode.IsDigit(cur[0]) {
				flush()
			}
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return out
}

func isNum(s string) bool { return s != "" && unicode.IsDigit(rune(s[0])) }

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
