// Command proxyscope is an intercepting HTTP(S) proxy with traffic capture,
// WASM modules and an embedded web UI.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"proxyscope/internal/api"
	"proxyscope/internal/ca"
	"proxyscope/internal/config"
	"proxyscope/internal/intercept"
	"proxyscope/internal/module"
	"proxyscope/internal/proxy"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/scratch"
	"proxyscope/internal/scripts"
	"proxyscope/internal/security"
	"proxyscope/internal/store"
	"proxyscope/internal/vulndb"
	"proxyscope/internal/webui"
)

var version = "0.1.1"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		os.Exit(runScan(os.Args[2:]))
	}
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, config.ErrHelp) {
			return nil
		}
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	authority, err := ca.LoadOrCreate(filepath.Join(cfg.DataDir, "ca"))
	if err != nil {
		return fmt.Errorf("CA: %w", err)
	}
	mgr, err := store.NewManager(filepath.Join(cfg.DataDir, "captures"))
	if err != nil {
		return err
	}
	defer mgr.Close()
	hub := store.NewHub()
	last := mgr.Last()
	rec, err := store.NewRecorder(mgr, hub, cfg.QueueSize)
	if err != nil {
		return err
	}
	defer rec.Close()
	if last != "" && !cfg.NewCapture {
		if err := rec.Resume(last); err != nil {
			slog.Warn("starting a new capture: the last one can't be continued", "capture", last, "err", err)
		}
	}

	mods, err := module.NewManager(ctx, cfg.ModulesDir, filepath.Join(cfg.DataDir, "cache", "wazero"), cfg.ModuleTimeout)
	if err != nil {
		return fmt.Errorf("modules: %w", err)
	}
	defer mods.Close(context.Background())
	mods.OnChange(func() { hub.Publish(store.Event{Type: "modules", Data: nil}) })
	go mods.Run(ctx)

	var opts rules.LoadOptions
	if cfg.IgnoreSet {
		opts.Capture = &rules.CaptureRules{IgnoreMime: cfg.IgnoreMime, Mode: rules.Mode(cfg.IgnoreMode)}
	}
	if cfg.ScopeSet {
		opts.Scope = &rules.Scope{Include: cfg.ScopeInclude, Exclude: cfg.ScopeExclude}
	}
	captureRules, err := rules.Load(filepath.Join(cfg.DataDir, "settings.json"), opts)
	if err != nil {
		return fmt.Errorf("capture rules: %w", err)
	}

	scriptStore, err := scripts.New(filepath.Join(cfg.DataDir, "scripts"))
	if err != nil {
		return err
	}
	pad, err := scratch.New(filepath.Join(cfg.DataDir, "scratchpad"))
	if err != nil {
		return fmt.Errorf("scratchpad: %w", err)
	}
	defer pad.Close()
	if !cfg.Scratchpad {
		pad.Off = "the scratchpad is turned off (-scratchpad=false)"
	} else if !cfg.LocalUI() {
		pad.Off = "the scratchpad is off because other machines can reach this UI (-ui " + cfg.UIListen + "), and it has no login: anybody could run programs here"
	}
	pad.Changed = func() { hub.Publish(store.Event{Type: "scratchpad", Data: nil}) }
	caFile, err := filepath.Abs(filepath.Join(cfg.DataDir, "ca", "ca.pem"))
	if err != nil {
		return err
	}
	pad.Env = func() []string {
		return []string{"PROXYSCOPE_API=http://" + cfg.UIListen, "PROXYSCOPE_PROXY=" + cfg.ProxyURL(), "PROXYSCOPE_CA=" + caFile}
	}
	padEvents, unsubscribe := hub.Subscribe()
	defer unsubscribe()
	go pad.Watch(padEvents, func() string { return mgr.Live().ID })

	sender := repeater.New(rec, cfg.MaxBody, cfg.UpstreamInsecure)
	defer sender.Close()

	interceptor, err := intercept.New(filepath.Join(cfg.DataDir, "intercept.json"))
	if err != nil {
		return fmt.Errorf("intercept settings: %w", err)
	}
	interceptor.OnChange(func() { hub.Publish(store.Event{Type: "intercept", Data: api.InterceptSnapshot(interceptor)}) })

	px := proxy.New(cfg, authority, rec, mods, captureRules)
	px.SetInterceptor(interceptor)
	defer px.Close()

	pln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("proxy listen: %w", err)
	}
	uln, err := net.Listen("tcp", cfg.UIListen)
	if err != nil {
		return fmt.Errorf("ui listen: %w", err)
	}
	if !cfg.LocalUI() {
		slog.Warn("the UI/API has no authentication and is reachable from other machines", "addr", cfg.UIListen)
	}

	apiSrv := &api.Server{Cfg: cfg, CA: authority, Mgr: mgr, Rec: rec, Hub: hub, Modules: mods, Rules: captureRules, Repeater: sender, Intercept: interceptor, Scripts: scriptStore, Scratch: pad, Security: &security.Scanner{
		Vuln: vulndb.New(filepath.Join(cfg.DataDir, "vulndb")),
		Send: sender.Send,
		Settings: func() security.Settings {
			set, _ := security.ParseSettings(captureRules.Security())
			return set
		},
	}, Version: version, UI: webui.Handler()}
	uiServer := &http.Server{Handler: apiSrv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	ixCtx, stopIndex := context.WithCancel(context.Background())
	indexed := make(chan struct{})
	go func() { defer close(indexed); apiSrv.IndexLive(ixCtx) }()
	defer func() { stopIndex(); <-indexed }() // saves the analytics index before the captures close

	errc := make(chan error, 2)
	go func() { errc <- px.Serve(pln) }()
	go func() { errc <- uiServer.Serve(uln) }()

	slog.Info("proxyscope started",
		"proxy", pln.Addr().String(),
		"ui", "http://"+uln.Addr().String(),
		"ca", filepath.Join(cfg.DataDir, "ca", "ca.pem"),
		"modules", cfg.ModulesDir,
		"capture", mgr.Live().ID)

	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	pln.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	uiServer.Shutdown(sctx)
	return nil
}
