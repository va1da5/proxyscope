// Package module hosts WebAssembly modules that observe and modify traffic.
package module

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"proxyscope/internal/abi"
)

type ctxKey struct{}

// Module is a loaded WASM module with a pool of instances.
type Module struct {
	File     string
	Manifest abi.Manifest
	ModTime  time.Time
	enabled  atomic.Bool

	mgr      *Manager
	compiled wazero.CompiledModule
	pool     chan *instance
	max      int
	live     atomic.Int32
	retired  atomic.Bool
	createMu sync.Mutex

	calls  atomic.Uint64
	errors atomic.Uint64
	nanos  atomic.Uint64
}

type instance struct {
	mod    api.Module
	mem    api.Memory
	input  api.Function
	onReq  api.Function
	onResp api.Function
}

// Status is a module's externally visible state.
type Status struct {
	Name        string   `json:"name"`
	File        string   `json:"file"`
	Version     string   `json:"version"`
	Description string   `json:"description"`
	Priority    int32    `json:"priority"`
	Flags       []string `json:"flags"`
	Enabled     bool     `json:"enabled"`
	Error       string   `json:"error,omitempty"`
	Instances   int32    `json:"instances"`
	Calls       uint64   `json:"calls"`
	Errors      uint64   `json:"errors"`
	AvgMicros   float64  `json:"avgMicros"`
}

// Manager loads modules from a directory and hot-reloads them.
type Manager struct {
	rt       wazero.Runtime
	dir      string
	timeout  time.Duration
	onChange func()

	mods     atomic.Pointer[[]*Module] // enabled+disabled, sorted by priority
	mu       sync.Mutex
	files    map[string]fileState
	failures map[string]string
	disabled map[string]bool // by module name, survives reloads
}

type fileState struct {
	mod  time.Time
	size int64
}

// NewManager creates the wazero runtime. cacheDir enables the on-disk
// compilation cache (may be empty).
func NewManager(ctx context.Context, dir, cacheDir string, timeout time.Duration) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	cfg := wazero.NewRuntimeConfig().WithCloseOnContextDone(true)
	if cacheDir != "" {
		if cache, err := wazero.NewCompilationCacheWithDir(cacheDir); err == nil {
			cfg = cfg.WithCompilationCache(cache)
		}
	}
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	wasi_snapshot_preview1.MustInstantiate(ctx, rt)
	_, err := rt.NewHostModuleBuilder("proxyscope").
		NewFunctionBuilder().
		WithFunc(func(ctx context.Context, m api.Module, level, ptr, n uint32) {
			b, ok := m.Memory().Read(ptr, n)
			if !ok {
				return
			}
			name, _ := ctx.Value(ctxKey{}).(string)
			lvl := slog.LevelInfo
			switch level {
			case 0:
				lvl = slog.LevelDebug
			case 2:
				lvl = slog.LevelWarn
			case 3:
				lvl = slog.LevelError
			}
			slog.Log(ctx, lvl, string(b), "module", name)
		}).
		Export("log").
		Instantiate(ctx)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		rt: rt, dir: dir, timeout: timeout,
		files: map[string]fileState{}, failures: map[string]string{}, disabled: map[string]bool{},
	}
	empty := []*Module{}
	m.mods.Store(&empty)
	return m, nil
}

// OnChange registers a callback invoked after the module set changes.
func (m *Manager) OnChange(fn func()) { m.onChange = fn }

// Dir returns the module directory.
func (m *Manager) Dir() string { return m.dir }

// Run performs an initial scan and then polls for changes until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.Scan(ctx)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Scan(ctx)
		}
	}
}

// Scan reloads added, changed and removed module files.
func (m *Manager) Scan(ctx context.Context) {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	var changed []string
	m.mu.Lock()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".wasm") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		seen[e.Name()] = true
		st := fileState{info.ModTime(), info.Size()}
		if old, ok := m.files[e.Name()]; !ok || old != st {
			m.files[e.Name()] = st
			changed = append(changed, e.Name())
		}
	}
	var removed []string
	for f := range m.files {
		if !seen[f] {
			removed = append(removed, f)
			delete(m.files, f)
			delete(m.failures, f)
		}
	}
	m.mu.Unlock()

	if len(changed) == 0 && len(removed) == 0 {
		return
	}
	// Compile changed modules in parallel; compilation dominates load time.
	loaded := map[string]*Module{}
	var wg sync.WaitGroup
	for _, f := range changed {
		wg.Add(1)
		go func(f string) {
			defer wg.Done()
			mod, err := m.load(ctx, f)
			m.mu.Lock()
			defer m.mu.Unlock()
			if err != nil {
				m.failures[f] = err.Error()
				slog.Error("module load failed", "file", f, "err", err)
				return
			}
			delete(m.failures, f)
			loaded[f] = mod
			slog.Info("module loaded", "file", f, "name", mod.Manifest.Name, "version", mod.Manifest.Version)
		}(f)
	}
	wg.Wait()

	old := *m.mods.Load()
	next := make([]*Module, 0, len(old)+len(loaded))
	gone := map[string]bool{}
	for _, f := range removed {
		gone[f] = true
	}
	for _, f := range changed {
		gone[f] = true // replaced (or failed to reload: drop old version)
	}
	for _, mod := range old {
		if gone[mod.File] {
			mod.retire()
			continue
		}
		next = append(next, mod)
	}
	for _, mod := range loaded {
		next = append(next, mod)
	}
	sort.SliceStable(next, func(i, j int) bool {
		if next[i].Manifest.Priority != next[j].Manifest.Priority {
			return next[i].Manifest.Priority < next[j].Manifest.Priority
		}
		return next[i].Manifest.Name < next[j].Manifest.Name
	})
	m.mods.Store(&next)
	if m.onChange != nil {
		m.onChange()
	}
}

func (m *Manager) load(ctx context.Context, file string) (*Module, error) {
	code, err := os.ReadFile(filepath.Join(m.dir, file))
	if err != nil {
		return nil, err
	}
	compiled, err := m.rt.CompileModule(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}
	for _, name := range []string{"pxy_abi_version", "pxy_info", "pxy_input"} {
		if _, ok := compiled.ExportedFunctions()[name]; !ok {
			compiled.Close(ctx)
			return nil, fmt.Errorf("missing export %q", name)
		}
	}
	mod := &Module{
		File: file, mgr: m, compiled: compiled,
		max: max(2, runtime.GOMAXPROCS(0)*2),
	}
	mod.pool = make(chan *instance, mod.max)
	inst, err := mod.newInstance(ctx)
	if err != nil {
		compiled.Close(ctx)
		return nil, err
	}
	ver, err := inst.mod.ExportedFunction("pxy_abi_version").Call(ctx)
	if err != nil || len(ver) == 0 || ver[0] != abi.Version {
		mod.closeInstance(inst)
		compiled.Close(ctx)
		return nil, fmt.Errorf("unsupported ABI version")
	}
	res, err := inst.mod.ExportedFunction("pxy_info").Call(ctx)
	if err != nil {
		mod.closeInstance(inst)
		compiled.Close(ctx)
		return nil, fmt.Errorf("pxy_info: %w", err)
	}
	raw, ok := readPacked(inst.mem, res[0])
	if !ok {
		mod.closeInstance(inst)
		compiled.Close(ctx)
		return nil, errors.New("pxy_info returned invalid memory range")
	}
	mod.Manifest, err = abi.DecodeManifest(raw)
	if err != nil || mod.Manifest.Name == "" {
		mod.closeInstance(inst)
		compiled.Close(ctx)
		return nil, errors.New("invalid manifest")
	}
	if mod.Manifest.Flags&abi.HookRequest != 0 && inst.onReq == nil {
		mod.Manifest.Flags &^= abi.HookRequest
	}
	if mod.Manifest.Flags&abi.HookResponse != 0 && inst.onResp == nil {
		mod.Manifest.Flags &^= abi.HookResponse
	}
	m.mu.Lock()
	mod.enabled.Store(!m.disabled[mod.Manifest.Name])
	if st, ok := m.files[file]; ok {
		mod.ModTime = st.mod
	}
	m.mu.Unlock()
	mod.pool <- inst
	return mod, nil
}

func readPacked(mem api.Memory, packed uint64) ([]byte, bool) {
	ptr, n := uint32(packed>>32), uint32(packed)
	if n == 0 {
		return nil, true
	}
	b, ok := mem.Read(ptr, n)
	if !ok {
		return nil, false
	}
	return append([]byte(nil), b...), true
}

type logWriter struct{ name string }

func (w logWriter) Write(p []byte) (int, error) {
	slog.Info(strings.TrimRight(string(p), "\n"), "module", w.name)
	return len(p), nil
}

func (mod *Module) newInstance(ctx context.Context) (*instance, error) {
	name := mod.Manifest.Name
	if name == "" {
		name = mod.File
	}
	ctx = context.WithValue(ctx, ctxKey{}, name)
	cfg := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions("_initialize").
		WithStdout(logWriter{name}).
		WithStderr(logWriter{name}).
		WithSysWalltime().
		WithSysNanotime().
		WithRandSource(rand.Reader).
		WithStdin(eofReader{})
	m, err := mod.mgr.rt.InstantiateModule(ctx, mod.compiled, cfg)
	if err != nil {
		return nil, fmt.Errorf("instantiate: %w", err)
	}
	mod.live.Add(1)
	return &instance{
		mod:    m,
		mem:    m.Memory(),
		input:  m.ExportedFunction("pxy_input"),
		onReq:  m.ExportedFunction("pxy_on_request"),
		onResp: m.ExportedFunction("pxy_on_response"),
	}, nil
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

func (mod *Module) closeInstance(inst *instance) {
	inst.mod.Close(context.Background())
	if mod.live.Add(-1) == 0 && mod.retired.Load() {
		mod.compiled.Close(context.Background())
	}
}

func (mod *Module) retire() {
	mod.retired.Store(true)
	for {
		select {
		case inst := <-mod.pool:
			mod.closeInstance(inst)
		default:
			if mod.live.Load() == 0 {
				mod.compiled.Close(context.Background())
			}
			return
		}
	}
}

func (mod *Module) acquire(ctx context.Context) (*instance, error) {
	select {
	case inst := <-mod.pool:
		return inst, nil
	default:
	}
	mod.createMu.Lock()
	if int(mod.live.Load()) < mod.max {
		inst, err := mod.newInstance(ctx)
		mod.createMu.Unlock()
		return inst, err
	}
	mod.createMu.Unlock()
	select {
	case inst := <-mod.pool:
		return inst, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (mod *Module) release(inst *instance) {
	if mod.retired.Load() {
		mod.closeInstance(inst)
		return
	}
	select {
	case mod.pool <- inst:
	default:
		mod.closeInstance(inst)
	}
}

// call runs one hook with a deadline. A failed or timed-out instance is
// discarded so that guest state never leaks across failures.
func (mod *Module) call(ctx context.Context, hook func(*instance) api.Function, input []byte) ([]byte, error) {
	start := time.Now()
	mod.calls.Add(1)
	defer func() { mod.nanos.Add(uint64(time.Since(start))) }()

	ctx, cancel := context.WithTimeout(context.WithValue(ctx, ctxKey{}, mod.Manifest.Name), mod.mgr.timeout)
	defer cancel()
	inst, err := mod.acquire(ctx)
	if err != nil {
		mod.errors.Add(1)
		return nil, err
	}
	fn := hook(inst)
	if fn == nil {
		mod.release(inst)
		return nil, nil
	}
	out, err := func() ([]byte, error) {
		res, err := inst.input.Call(ctx, uint64(len(input)))
		if err != nil {
			return nil, err
		}
		if !inst.mem.Write(uint32(res[0]), input) {
			return nil, errors.New("guest input buffer out of range")
		}
		res, err = fn.Call(ctx, uint64(len(input)))
		if err != nil {
			return nil, err
		}
		out, ok := readPacked(inst.mem, res[0])
		if !ok {
			return nil, errors.New("guest result out of range")
		}
		return out, nil
	}()
	if err != nil {
		mod.errors.Add(1)
		mod.closeInstance(inst)
		return nil, err
	}
	mod.release(inst)
	return out, nil
}

// Chain is an ordered snapshot of enabled modules.
type Chain struct {
	mods  []*Module
	flags uint32
}

// Chain returns the enabled modules in priority order.
func (m *Manager) Chain() Chain {
	all := *m.mods.Load()
	c := Chain{mods: make([]*Module, 0, len(all))}
	for _, mod := range all {
		if mod.enabled.Load() {
			c.mods = append(c.mods, mod)
			c.flags |= mod.Manifest.Flags
		}
	}
	return c
}

// Has reports whether any module in the chain has all bits of f.
func (c Chain) Has(f uint32) bool {
	for _, mod := range c.mods {
		if mod.Manifest.Flags&f == f {
			return true
		}
	}
	return false
}

// Flags is the union of the chain's manifest flags.
func (c Chain) Flags() uint32 { return c.flags }

// RunRequest applies request hooks in order. If a module responds, the
// synthetic response is returned and remaining modules are skipped.
func (c Chain) RunRequest(ctx context.Context, req *abi.Request) (resp *abi.Action, modified bool, tags []string) {
	var buf []byte
	for _, mod := range c.mods {
		if mod.Manifest.Flags&abi.HookRequest == 0 {
			continue
		}
		in := *req
		if mod.Manifest.Flags&abi.NeedRequestBody == 0 {
			in.Body, in.HasBody = nil, false
		}
		buf = in.Encode(buf[:0])
		out, err := mod.call(ctx, func(i *instance) api.Function { return i.onReq }, buf)
		if err != nil {
			slog.Warn("module request hook failed", "module", mod.Manifest.Name, "err", err)
			tags = append(tags, "module-error:"+mod.Manifest.Name)
			continue
		}
		act, err := abi.DecodeAction(out)
		if err != nil {
			tags = append(tags, "module-error:"+mod.Manifest.Name)
			continue
		}
		tags = append(tags, act.Tags...)
		switch act.Kind {
		case abi.Respond:
			tags = append(tags, "responded-by:"+mod.Manifest.Name)
			return act, modified, tags
		case abi.Modify:
			if act.Fields&abi.FieldMethod != 0 && act.Method != "" {
				req.Method = act.Method
			}
			if act.Fields&abi.FieldURL != 0 && act.URL != "" {
				req.URL = act.URL
			}
			if act.Fields&abi.FieldHeaders != 0 {
				req.Headers = act.Headers
			}
			if act.Fields&abi.FieldBody != 0 {
				req.Body, req.HasBody = act.Body, true
			}
			modified = true
			tags = append(tags, "modified-by:"+mod.Manifest.Name)
		}
	}
	return nil, modified, tags
}

// RunResponse applies response hooks in order.
func (c Chain) RunResponse(ctx context.Context, resp *abi.Response) (modified, bodyModified bool, tags []string) {
	var buf []byte
	for _, mod := range c.mods {
		if mod.Manifest.Flags&abi.HookResponse == 0 {
			continue
		}
		in := *resp
		if mod.Manifest.Flags&abi.NeedResponseBody == 0 {
			in.Body, in.HasBody = nil, false
		}
		buf = in.Encode(buf[:0])
		out, err := mod.call(ctx, func(i *instance) api.Function { return i.onResp }, buf)
		if err != nil {
			slog.Warn("module response hook failed", "module", mod.Manifest.Name, "err", err)
			tags = append(tags, "module-error:"+mod.Manifest.Name)
			continue
		}
		act, err := abi.DecodeAction(out)
		if err != nil {
			tags = append(tags, "module-error:"+mod.Manifest.Name)
			continue
		}
		tags = append(tags, act.Tags...)
		if act.Kind == abi.Continue {
			continue
		}
		if act.Fields&abi.FieldStatus != 0 && act.Status > 0 {
			resp.Status = act.Status
		}
		if act.Fields&abi.FieldHeaders != 0 {
			resp.Headers = act.Headers
		}
		if act.Fields&abi.FieldBody != 0 {
			resp.Body, resp.HasBody = act.Body, true
			bodyModified = true
		}
		modified = true
		tags = append(tags, "modified-by:"+mod.Manifest.Name)
	}
	return modified, bodyModified, tags
}

// Statuses returns all modules plus files that failed to load.
func (m *Manager) Statuses() []Status {
	var out []Status
	for _, mod := range *m.mods.Load() {
		st := Status{
			Name: mod.Manifest.Name, File: mod.File, Version: mod.Manifest.Version,
			Description: mod.Manifest.Description, Priority: mod.Manifest.Priority,
			Flags: abi.FlagNames(mod.Manifest.Flags), Enabled: mod.enabled.Load(),
			Instances: mod.live.Load(), Calls: mod.calls.Load(), Errors: mod.errors.Load(),
		}
		if st.Calls > 0 {
			st.AvgMicros = float64(mod.nanos.Load()) / float64(st.Calls) / 1e3
		}
		out = append(out, st)
	}
	m.mu.Lock()
	for f, e := range m.failures {
		out = append(out, Status{Name: f, File: f, Error: e})
	}
	m.mu.Unlock()
	return out
}

// SetEnabled enables or disables a module by name.
func (m *Manager) SetEnabled(name string, on bool) bool {
	found := false
	for _, mod := range *m.mods.Load() {
		if mod.Manifest.Name == name {
			mod.enabled.Store(on)
			found = true
		}
	}
	if found {
		m.mu.Lock()
		if on {
			delete(m.disabled, name)
		} else {
			m.disabled[name] = true
		}
		m.mu.Unlock()
		if m.onChange != nil {
			m.onChange()
		}
	}
	return found
}

// Close shuts down the runtime.
func (m *Manager) Close(ctx context.Context) error { return m.rt.Close(ctx) }
