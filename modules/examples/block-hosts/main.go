//go:build wasip1

// block-hosts answers requests to well-known ad/tracking hosts with a mock
// 403 response instead of contacting them.
package main

import (
	"net/url"
	"strings"

	"proxyscope/sdk"
)

var blocked = []string{"doubleclick.net", "google-analytics.com", "blocked.example"}

func init() {
	sdk.Register(sdk.Module{
		Name:        "block-hosts",
		Version:     "1.0.0",
		Description: "Blocks requests to a list of hosts with a 403 mock response",
		Priority:    10,
		OnRequest: func(r *sdk.Request) sdk.Action {
			u, err := url.Parse(r.URL)
			if err != nil {
				return sdk.Continue()
			}
			host := strings.ToLower(u.Hostname())
			for _, b := range blocked {
				if host == b || strings.HasSuffix(host, "."+b) {
					return sdk.WithTags(sdk.Respond(403,
						sdk.Headers{{Name: "Content-Type", Value: "text/plain"}},
						[]byte("blocked by proxyscope block-hosts module\n")), "blocked")
				}
			}
			return sdk.Continue()
		},
	})
}

func main() {}
