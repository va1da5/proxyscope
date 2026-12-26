package scratch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxOutput = 1 << 20 // bytes kept of a run, the latest ones

// Request says what a run is for.
type Request struct {
	By        string // You, AI, schedule or traffic
	Session   string // capture it is about
	Params    map[string]string
	Exchanges []string // IDs of the traffic that triggered it
}

// Run is one execution of a script.
type Run struct {
	ID      int               `json:"id"`
	Script  string            `json:"script"`
	By      string            `json:"by"`
	Params  map[string]string `json:"params,omitempty"`
	Status  string            `json:"status"` // running, done, failed, stopped or timed out
	Exit    int               `json:"exit"`
	Error   string            `json:"error,omitempty"` // why it didn't run to its end
	Started int64             `json:"started"`
	Ms      int64             `json:"ms"`
}

// job is a run with what is needed to follow it. run is guarded by the manager's mutex.
type job struct {
	run  Run
	out  tail
	stop context.CancelFunc
	done chan struct{}
}

// tail keeps the end of what is written to it.
type tail struct {
	mu   sync.Mutex
	b    []byte
	lost int
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if over := len(t.b) - maxOutput; over > maxOutput { // not on every write
		t.b, t.lost = slices.Clone(t.b[over:]), t.lost+over
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, lost := t.b, t.lost
	if over := len(b) - maxOutput; over > 0 {
		b, lost = b[over:], lost+over
	}
	s := strings.ToValidUTF8(string(b), "\uFFFD")
	if lost > 0 {
		s = fmt.Sprintf("[%d bytes before this are not kept]\n", lost) + s
	}
	return s
}

// running reports whether the script runs; m.mu must be held.
func (m *Manager) running(name string) bool {
	return slices.ContainsFunc(m.runs, func(j *job) bool { return j.run.Script == name && j.run.Status == "running" })
}

// Start runs exactly the given version of a script, until it ends, its time is up or ctx is done. A script
// runs once at a time, because its runs share the workspace.
func (m *Manager) Start(ctx context.Context, s Script, rq Request) (int, error) {
	if m.Off != "" {
		return 0, errors.New(m.Off)
	}
	env := []string{}
	for name := range rq.Params {
		if !slices.ContainsFunc(s.Params, func(p Param) bool { return p.Name == name }) {
			return 0, fmt.Errorf("%s has no parameter %q", s.Name, name)
		}
	}
	for _, p := range s.Params {
		v := rq.Params[p.Name]
		if p.Required && v == "" {
			return 0, fmt.Errorf("parameter %s is missing", p.Name)
		}
		if strings.ContainsRune(v, 0) {
			return 0, fmt.Errorf("parameter %s has a zero byte", p.Name)
		}
		env = append(env, "PARAM_"+strings.ToUpper(p.Name)+"="+v)
	}
	ws := m.Workspace(s.Name)
	env = append(env, "PWD="+ws, "PYTHONUNBUFFERED=1", "PROXYSCOPE_SCRIPT="+s.Name, "PROXYSCOPE_WORKSPACE="+ws,
		"PROXYSCOPE_SESSION="+rq.Session, "PROXYSCOPE_EXCHANGES="+strings.Join(rq.Exchanges, " "), "PROXYSCOPE_RUN_BY="+rq.By)
	env = slices.Concat(os.Environ(), m.Env(), env) // of duplicates the last one counts

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return 0, errors.New("ProxyScope is stopping")
	}
	if _, ok := m.scripts[s.Name]; !ok {
		return 0, ErrNotFound
	}
	if m.running(s.Name) {
		return 0, ErrRunning
	}
	// For each run, so that what runs is the version that was started and nothing else.
	if err := m.place(s); err != nil {
		return 0, err
	}
	limit := s.Timeout
	if limit == 0 {
		limit = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(limit)*time.Second)
	unlink := context.AfterFunc(m.ctx, cancel)
	m.seq++
	j := &job{stop: cancel, done: make(chan struct{}),
		run: Run{ID: m.seq, Script: s.Name, By: rq.By, Params: rq.Params, Status: "running", Started: time.Now().UnixMilli()}}
	// shortcut: runs are kept in memory only; write them to disk if users want them after a restart.
	m.runs = append(m.runs, j)
	if len(m.runs) > keptRuns {
		if i := slices.IndexFunc(m.runs, func(j *job) bool { return j.run.Status != "running" }); i >= 0 {
			m.runs = slices.Delete(m.runs, i, i+1)
		}
	}
	m.wg.Go(func() {
		start := time.Now()
		err := m.execute(ctx, s, ws, env, &j.out)
		m.mu.Lock()
		var exit *exec.ExitError
		switch {
		case err == nil:
			j.run.Status = "done"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			j.run.Status, j.run.Error, j.run.Exit = "timed out", fmt.Sprintf("stopped after its time limit of %d seconds", limit), -1
		case ctx.Err() != nil:
			j.run.Status, j.run.Exit = "stopped", -1
		case errors.As(err, &exit):
			j.run.Status, j.run.Exit, j.run.Error = "failed", exit.ExitCode(), err.Error()
		default:
			j.run.Status, j.run.Exit, j.run.Error = "failed", -1, err.Error()
		}
		j.run.Ms = time.Since(start).Milliseconds()
		m.mu.Unlock()
		unlink()
		cancel()
		close(j.done)
		m.Changed()
	})
	m.Changed()
	return j.run.ID, nil
}

// Runs returns the latest runs, newest first.
func (m *Manager) Runs() []Run {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Run{}
	for _, j := range slices.Backward(m.runs) {
		out = append(out, j.now())
	}
	return out
}

func (j *job) now() Run {
	r := j.run
	if r.Status == "running" {
		r.Ms = time.Now().UnixMilli() - r.Started
	}
	return r
}

func (m *Manager) job(id int) (*job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.runs, func(j *job) bool { return j.run.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("there is no run %d; the last %d are kept until ProxyScope stops", id, keptRuns)
	}
	return m.runs[i], nil
}

// Output returns a run and what it has written so far.
func (m *Manager) Output(id int) (Run, string, error) {
	j, err := m.job(id)
	if err != nil {
		return Run{}, "", err
	}
	m.mu.Lock()
	r := j.now()
	m.mu.Unlock()
	return r, j.out.String(), nil
}

// Wait returns once the run has ended.
func (m *Manager) Wait(id int) {
	if j, err := m.job(id); err == nil {
		<-j.done
	}
}

// Stop ends a run together with everything it started.
func (m *Manager) Stop(id int) error {
	j, err := m.job(id)
	if err == nil {
		j.stop()
	}
	return err
}

func (m *Manager) execute(ctx context.Context, s Script, ws string, env []string, out *tail) error {
	args, err := shebang(s.Code)
	if err != nil {
		return err
	}
	kind := program(args)
	exe, err := exec.LookPath(args[0])
	if err != nil { // such as /bin/bash on Windows, or a different place on another system
		if exe, err = exec.LookPath(kind); err != nil {
			return fmt.Errorf("%s, which the first line of the script asks for, is not installed: %w", kind, err)
		}
	}
	if strings.HasPrefix(kind, "python") {
		if exe, env, err = venv(ctx, exe, s.Code, ws, env, out); err != nil {
			return err
		}
	}
	return command(ctx, ws, env, out, exe, append(args[1:], filepath.Join(ws, scriptFile(s.Code)))...)
}

func program(args []string) string {
	return strings.TrimSuffix(path.Base(filepath.ToSlash(args[0])), ".exe")
}

// scriptFile is what the code is called in the workspace. Some interpreters insist on their extension.
func scriptFile(code string) string {
	args, err := shebang(code)
	if err != nil {
		return "script"
	}
	switch kind := program(args); {
	case strings.HasPrefix(kind, "python"), kind == "uv":
		return "script.py"
	case kind == "node":
		return "script.js"
	case kind == "deno", kind == "bun":
		return "script.ts"
	case kind == "pwsh", kind == "powershell":
		return "script.ps1"
	case kind == "sh", kind == "bash", kind == "zsh", kind == "dash":
		return "script.sh"
	}
	return "script"
}

func command(ctx context.Context, dir string, env []string, out *tail, exe string, args ...string) error {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, out, out
	cmd.WaitDelay = time.Second // what it started may hold the output open
	group(cmd)
	err := cmd.Run()
	if cmd.Process != nil {
		killGroup(cmd) // nothing outlives the run
	}
	if errors.Is(err, exec.ErrWaitDelay) { // it ended well, only something in its background didn't
		return nil
	}
	return err
}

// shebang splits the first line of a script into the program and its arguments.
func shebang(code string) ([]string, error) {
	line, _, _ := strings.Cut(code, "\n")
	line, ok := strings.CutPrefix(strings.TrimSpace(line), "#!")
	args := strings.Fields(line)
	if len(args) > 0 && path.Base(args[0]) == "env" {
		args = args[1:]
		if len(args) > 0 && args[0] == "-S" {
			args = args[1:]
		}
	}
	if !ok || len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return nil, errors.New("the first line must name the program that runs the script, such as #!/usr/bin/env bash or #!/usr/bin/env python3")
	}
	return args, nil
}

// venv gives a Python script an environment of its own in its workspace, with the packages it declares.
func venv(ctx context.Context, python, code, ws string, env []string, out *tail) (string, []string, error) {
	dir := filepath.Join(ws, ".venv")
	bin := filepath.Join(dir, "bin")
	exe := filepath.Join(bin, "python")
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "Scripts")
		exe = filepath.Join(bin, "python.exe")
	}
	installed := filepath.Join(dir, ".proxyscope-packages")
	uv, _ := exec.LookPath("uv")
	if _, err := os.Stat(exe); err != nil {
		os.Remove(installed)
		if uv != "" {
			err = command(ctx, ws, env, out, uv, "venv", "--quiet", "--allow-existing", "--python", python, dir)
		} else {
			err = command(ctx, ws, env, out, python, "-m", "venv", dir)
		}
		if err != nil {
			return "", nil, fmt.Errorf("the Python environment could not be created: %w", err)
		}
	}
	want := packages(code)
	list := strings.Join(want, "\n")
	if have, _ := os.ReadFile(installed); len(want) > 0 && string(have) != list {
		fmt.Fprintf(out, "[installing %s]\n", strings.Join(want, ", "))
		var err error
		if uv != "" {
			err = command(ctx, ws, env, out, uv, append([]string{"pip", "install", "--quiet", "--python", exe, "--"}, want...)...)
		} else {
			err = command(ctx, ws, env, out, exe, append([]string{"-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--"}, want...)...)
		}
		if err != nil {
			return "", nil, fmt.Errorf("the packages could not be installed: %w", err)
		}
		if err := os.WriteFile(installed, []byte(list), 0o600); err != nil {
			return "", nil, err
		}
	}
	return exe, append(env, "VIRTUAL_ENV="+dir, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), nil
}

var (
	inlineRE = regexp.MustCompile(`(?m)^# /// script\s*$((?:\n#.*)*?)\n# ///\s*$`)
	depsRE   = regexp.MustCompile(`(?m)^dependencies\s*=\s*\[((?:\s|,|#.*|"[^"\n]*"|'[^'\n]*')*)\]`)
	quotedRE = regexp.MustCompile(`#.*|"[^"\n]*"|'[^'\n]*'`)
)

// packages reads the dependencies from Python's inline script metadata (PEP 723).
func packages(code string) []string {
	block := inlineRE.FindStringSubmatch(strings.ReplaceAll(code, "\r\n", "\n"))
	if block == nil {
		return nil
	}
	toml := regexp.MustCompile(`(?m)^# ?`).ReplaceAllString(block[1], "")
	deps := depsRE.FindStringSubmatch(toml)
	if deps == nil {
		return nil
	}
	var out []string
	for _, q := range quotedRE.FindAllString(deps[1], -1) {
		if q[0] != '#' && len(q) > 2 {
			out = append(out, q[1:len(q)-1])
		}
	}
	return out
}
