package config

import "testing"

func TestProxyURL(t *testing.T) {
	for listen, want := range map[string]string{
		":8080":            "http://127.0.0.1:8080",
		"0.0.0.0:8080":     "http://127.0.0.1:8080",
		"[::]:8080":        "http://127.0.0.1:8080",
		"192.168.1.5:8080": "http://192.168.1.5:8080",
		"[::1]:8080":       "http://[::1]:8080",
	} {
		if got := (&Config{Listen: listen}).ProxyURL(); got != want {
			t.Errorf("%s: %s, want %s", listen, got, want)
		}
	}
}
