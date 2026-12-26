//go:build wasip1

// json-charset adds charset=utf-8 to application/json Content-Type headers that
// declare no charset, on both requests and responses.
package main

import (
	"regexp"
	"strings"

	"proxyscope/sdk"
)

var (
	jsonType = regexp.MustCompile(`(?i)^\s*application/json\s*(;|$)`)
	charset  = regexp.MustCompile(`(?i);\s*charset\s*=`)
)

// addCharset updates h in place and reports whether anything changed.
func addCharset(h sdk.Headers) bool {
	changed := false
	for i, x := range h {
		if strings.EqualFold(x.Name, "Content-Type") && jsonType.MatchString(x.Value) && !charset.MatchString(x.Value) {
			h[i].Value = strings.TrimRight(x.Value, "; \t") + "; charset=utf-8"
			changed = true
		}
	}
	return changed
}

func init() {
	sdk.Register(sdk.Module{
		Name:        "json-charset",
		Version:     "1.0.0",
		Description: "Adds charset=utf-8 to application/json requests and responses that declare no charset",
		Priority:    100,
		OnRequest: func(r *sdk.Request) sdk.Action {
			if !addCharset(r.Headers) {
				return sdk.Continue()
			}
			return sdk.ModifyRequest(r)
		},
		OnResponse: func(r *sdk.Response) sdk.Action {
			if !addCharset(r.Headers) {
				return sdk.Continue()
			}
			return sdk.ModifyResponse(r)
		},
	})
}

func main() {}
