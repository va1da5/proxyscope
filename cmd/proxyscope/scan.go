package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"proxyscope/internal/har"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/security"
	"proxyscope/internal/store"
	"proxyscope/internal/vulndb"
)

const scanUsage = `usage: proxyscope scan [flags] <capture.pxc | traffic.har>

Runs the passive security rules on a capture and prints the findings.
Settings (failOn, disabled rules, severity overrides, suppressions) are read
from <data>/settings.json, "security" section.

Detected components (servers, frameworks, JavaScript libraries) are checked
against retire.js, NVD, CISA KEV and endoflife.date. If that data can't be
downloaded and isn't cached, the scan fails (exit 2) rather than pass silently.

With -active, requests are also sent to the hosts listed in security.active.targets
(only those; redirects are never followed), using only security.active.methods
(default GET, HEAD, OPTIONS), as the captured user and each security.active.profiles
identity. Only scan systems you are allowed to test.

Exit codes: 0 no failing findings, 1 findings at or above -fail-on, 2 error.

flags:
`

// runScan is the "proxyscope scan" subcommand. It returns the process exit code.
func runScan(args []string) int {
	fs := flag.NewFlagSet("proxyscope scan", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), scanUsage); fs.PrintDefaults() }
	dataDir := fs.String("data", "./data", "data directory holding settings.json")
	format := fs.String("format", "text", "output format: text, json or sarif")
	out := fs.String("out", "-", "output file (- for stdout)")
	failOn := fs.String("fail-on", "", "fail on findings of this severity or higher: info, low, medium, high, critical or none (default: settings failOn, else high)")
	baseline := fs.String("baseline", "", "previous -format json report; issues already in it don't fail the scan")
	vuln := fs.Bool("vuln", true, "check detected components against public vulnerability data (needs internet, cached for 24h)")
	vulnDir := fs.String("vulndb", "", "vulnerability data cache (default <data>/vulndb)")
	active := fs.Bool("active", false, "also send active probes to the targets in settings (security.active); only use against systems you may test")
	workers := fs.Int("workers", 0, "parallel workers for the passive scan (default: settings workers, else 1; CI machines can use the number of CPUs)")
	insecure := fs.Bool("insecure", false, "active probes: skip TLS certificate verification (self-signed staging servers)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	var db *vulndb.DB
	if *vuln {
		db = vulndb.New(cmp.Or(*vulnDir, filepath.Join(*dataDir, "vulndb")))
	}
	var send security.SendFunc
	if *active {
		snd := repeater.New(nil, 10<<20, *insecure)
		defer snd.Close()
		send = snd.Send
	}
	code, err := scan(fs.Arg(0), *dataDir, *format, *out, *failOn, *baseline, db, send, *workers)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		return 2
	}
	return code
}

func scan(in, dataDir, format, out, failOn, baseline string, db *vulndb.DB, send security.SendFunc, workers int) (int, error) {
	if format != "text" && format != "json" && format != "sarif" {
		return 0, fmt.Errorf("unknown -format %q (want text, json or sarif)", format)
	}
	st, err := rules.Load(filepath.Join(dataDir, "settings.json"), rules.LoadOptions{})
	if err != nil {
		return 0, err
	}
	set, err := security.ParseSettings(st.Security())
	if err != nil {
		return 0, err
	}
	if failOn != "" {
		set.FailOn = failOn
		if err := set.Validate(); err != nil {
			return 0, err
		}
	}

	sess, cleanup, err := openCapture(in)
	if err != nil {
		return 0, err
	}
	defer cleanup()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res := security.NewResult()
	if workers <= 0 {
		workers = set.Workers
	}
	if err := security.ScanAll(ctx, sess, res, db, workers); err != nil {
		return 0, err
	}
	if send != nil {
		if err := security.ActiveAll(ctx, sess, res, set.Active, send); err != nil {
			return 0, fmt.Errorf("active scan: %w", err)
		}
		fmt.Fprintf(os.Stderr, "scan: active probes sent: %d\n", res.ActiveSent)
	}
	rep := res.Report(set)
	rep.Session, rep.Total = filepath.Base(in), sess.Count()

	if baseline != "" {
		b, err := os.ReadFile(baseline)
		if err != nil {
			return 0, err
		}
		var base security.Report
		if err := json.Unmarshal(b, &base); err != nil {
			return 0, fmt.Errorf("baseline %s: %w", baseline, err)
		}
		rep.ApplyBaseline(base)
	}

	var w io.Writer = os.Stdout
	if out != "-" {
		f, err := os.Create(out)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		w = f
	}
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	case "sarif":
		err = rep.WriteSARIF(w, version)
	default:
		err = rep.WriteText(w)
	}
	if err != nil {
		return 0, err
	}

	if rep.VulnError != "" {
		// Fail closed: a gate that silently skipped the component checks would pass vulnerable builds.
		return 0, fmt.Errorf("vulnerability data unavailable, component checks incomplete: %s (retry, or pass -vuln=false to skip them)", rep.VulnError)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintln(os.Stderr, "scan: note:", w)
	}

	gate, on := set.Gate()
	if !on {
		return 0, nil
	}
	if failing := rep.Failing(gate); len(failing) > 0 {
		fmt.Fprintf(os.Stderr, "scan: %d new issue(s) at or above %s\n", len(failing), gate)
		return 1, nil
	}
	return 0, nil
}

// openCapture opens a .pxc file, or imports a .har file into a temporary capture.
func openCapture(path string) (*store.Session, func(), error) {
	if !strings.EqualFold(filepath.Ext(path), ".har") {
		sess, err := store.OpenSession(filepath.Base(path), path)
		if err != nil {
			return nil, nil, err
		}
		return sess, func() { sess.Close() }, nil
	}
	tmp, err := os.MkdirTemp("", "proxyscope-scan-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	f, err := os.Open(path)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	defer f.Close()
	mgr, err := store.NewManager(tmp)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	name, _, err := har.Import(f, mgr)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	sess, err := mgr.Get(name)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return sess, func() { mgr.Close(); cleanup() }, nil
}
