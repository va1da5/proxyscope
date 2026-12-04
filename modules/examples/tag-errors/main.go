//go:build wasip1

// tag-errors tags failing responses and JSON error payloads so they are easy
// to find in the GUI. It inspects (decoded) JSON response bodies.
package main

import (
	"bytes"
	"strings"

	"proxyscope/sdk"
)

func init() {
	sdk.Register(sdk.Module{
		Name:             "tag-errors",
		Version:          "1.0.0",
		Description:      "Tags 4xx/5xx responses and JSON bodies containing an \"error\" field",
		Priority:         200,
		NeedResponseBody: true,
		DecodeBodies:     true,
		OnResponse: func(r *sdk.Response) sdk.Action {
			var tags []string
			switch {
			case r.Status >= 500:
				tags = append(tags, "server-error")
			case r.Status >= 400:
				tags = append(tags, "client-error")
			}
			if r.HasBody && strings.Contains(r.Headers.Get("Content-Type"), "json") &&
				bytes.Contains(r.Body, []byte(`"error"`)) {
				tags = append(tags, "json-error")
			}
			if len(tags) == 0 {
				return sdk.Continue()
			}
			return sdk.Tag(tags...)
		},
	})
}

func main() {}
