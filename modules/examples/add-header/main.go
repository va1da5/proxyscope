//go:build wasip1

// add-header adds an X-ProxyScope header to every outgoing request.
package main

import "proxyscope/sdk"

func init() {
	sdk.Register(sdk.Module{
		Name:        "add-header",
		Version:     "1.0.0",
		Description: "Adds X-ProxyScope: 1 to every request",
		Priority:    100,
		OnRequest: func(r *sdk.Request) sdk.Action {
			r.Headers.Set("X-ProxyScope", "1")
			return sdk.ModifyRequest(r)
		},
	})
}

func main() {}
