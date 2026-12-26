// Package config holds runtime configuration for proxyscope.
package config

import (
	"flag"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrHelp is returned when -h/-help was requested.
var ErrHelp = flag.ErrHelp

// Config is the complete runtime configuration.
type Config struct {
	Listen            string
	UIListen          string
	DataDir           string
	ModulesDir        string
	MaxBody           int64
	MITM              bool
	MITMAllow         []string
	MITMDeny          []string
	UpstreamInsecure  bool
	ModuleTimeout     time.Duration
	WSStripExtensions bool
	QueueSize         int
	NewCapture        bool // start a new capture file instead of continuing the last one
	Scratchpad        bool // allow scripts that run on this machine

	// IgnoreMime / IgnoreMode override the persisted capture rules when
	// IgnoreSet is true (i.e. either flag was given on the command line).
	IgnoreMime []string
	IgnoreMode string
	IgnoreSet  bool

	// ScopeInclude / ScopeExclude override the persisted scope when ScopeSet
	// is true. Prefixes may not contain commas.
	ScopeInclude []string
	ScopeExclude []string
	ScopeSet     bool
}

// Parse parses command line flags into a Config.
func Parse(args []string) (*Config, error) {
	fs := flag.NewFlagSet("proxyscope", flag.ContinueOnError)
	c := &Config{}
	var maxBody, allow, deny, ignoreMime, scopeInc, scopeExc string
	fs.StringVar(&c.Listen, "listen", ":8080", "proxy listen address")
	fs.StringVar(&c.UIListen, "ui", "127.0.0.1:8081", "UI/API listen address")
	fs.StringVar(&c.DataDir, "data", "./data", "data directory (captures, CA, modules, cache)")
	fs.StringVar(&c.ModulesDir, "modules", "", "module directory (default <data>/modules)")
	fs.StringVar(&maxBody, "max-body", "10MiB", "per-body capture cap (e.g. 512KiB, 10MiB)")
	fs.BoolVar(&c.MITM, "mitm", true, "enable TLS interception")
	fs.StringVar(&allow, "mitm-allow", "", "comma-separated host globs to intercept (empty = all)")
	fs.StringVar(&deny, "mitm-deny", "", "comma-separated host globs never to intercept")
	fs.BoolVar(&c.UpstreamInsecure, "upstream-insecure", false, "skip upstream TLS certificate verification")
	fs.DurationVar(&c.ModuleTimeout, "module-timeout", 100*time.Millisecond, "per-hook module deadline")
	fs.BoolVar(&c.WSStripExtensions, "ws-strip-extensions", true, "strip WebSocket compression negotiation so frames are readable")
	fs.IntVar(&c.QueueSize, "queue", 4096, "recorder queue capacity")
	fs.BoolVar(&c.NewCapture, "new", false, "start a new capture file instead of continuing the last one")
	fs.BoolVar(&c.Scratchpad, "scratchpad", true, "allow scratchpad scripts, which run programs on this machine (never when -ui is reachable from other machines)")
	fs.StringVar(&ignoreMime, "ignore-mime", "", "comma-separated MIME patterns to ignore, e.g. image/*,font/* (overrides saved settings)")
	fs.StringVar(&scopeInc, "scope-include", "", "comma-separated URL prefixes to record, e.g. https://api.example.com/v1,*.example.org (overrides saved scope)")
	fs.StringVar(&scopeExc, "scope-exclude", "", "comma-separated URL prefixes never to record (overrides saved scope)")
	fs.StringVar(&c.IgnoreMode, "ignore-mode", "metadata", "for ignored MIME types: metadata (record without body) or drop (don't record)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil, ErrHelp
		}
		return nil, err
	}
	n, err := ParseSize(maxBody)
	if err != nil {
		return nil, fmt.Errorf("-max-body: %w", err)
	}
	c.MaxBody = n
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ignore-mime", "ignore-mode":
			c.IgnoreSet = true
		case "scope-include", "scope-exclude":
			c.ScopeSet = true
		}
	})
	c.IgnoreMime = splitList(ignoreMime)
	c.ScopeInclude = splitRaw(scopeInc)
	c.ScopeExclude = splitRaw(scopeExc)
	c.MITMAllow = splitList(allow)
	c.MITMDeny = splitList(deny)
	if c.ModulesDir == "" {
		c.ModulesDir = filepath.Join(c.DataDir, "modules")
	}
	if c.QueueSize < 16 {
		c.QueueSize = 16
	}
	return c, nil
}

// LocalUI reports whether only this machine can reach the UI, which has no authentication.
func (c *Config) LocalUI() bool {
	host, _, _ := net.SplitHostPort(c.UIListen)
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// ProxyURL is where programs on this machine reach the proxy.
func (c *Config) ProxyURL() string {
	host, port, _ := net.SplitHostPort(c.Listen)
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

// splitRaw splits a comma-separated list without changing case (URL paths
// are case-sensitive).
func splitRaw(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParseSize parses sizes like "1024", "512KiB", "10MB", "1GiB".
func ParseSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			mult = u.m
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n * mult, nil
}
