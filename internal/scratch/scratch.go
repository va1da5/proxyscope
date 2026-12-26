// Package scratch keeps and runs the scratchpad: programs in any language, written by the user or the
// assistant, that run on this machine with the user's rights. Each has a workspace directory of its own.
package scratch

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

// Manual explains the scratchpad to users and to the assistant.
//
//go:embed MANUAL.md
var Manual string

const (
	MaxCode        = 1 << 20
	maxDescription = 300 // characters; the assistant gets it with every request
	maxParams      = 10
	defaultTimeout = 600 // seconds
	maxTimeout     = 24 * 3600
	minEvery       = 10 * time.Second
	keptRuns       = 50
	maxFiles       = 500
	MaxFile        = 64 << 20 // bytes of a file written by the user
)

var (
	ErrNotFound = errors.New("there is no such script")
	ErrConflict = errors.New("the script was changed or created by somebody else in the meantime")
	ErrRunning  = errors.New("this script is already running")
	ErrFile     = errors.New("the file was changed, created or deleted in the meantime")

	nameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,49}$`)
	paramRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
)

// Param is a value given at each run. The script reads it from the environment as PARAM_<NAME>.
type Param struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Match selects captured exchanges, like the filter of the Traffic view.
type Match struct {
	URL    string `json:"url,omitempty"` // regular expression
	Host   string `json:"host,omitempty"`
	Method string `json:"method,omitempty"`
	Status string `json:"status,omitempty"` // 2xx, 4xx, error…
	Type   string `json:"type,omitempty"`   // content type
}

func (m Match) filter() store.Filter {
	return store.Filter{Text: m.URL, Regex: true, Host: m.Host, Method: m.Method, Status: m.Status, Type: m.Type}
}

// Trigger starts a script without anybody asking: regularly, on matching traffic, or both.
type Trigger struct {
	On    bool   `json:"on"`
	Every string `json:"every,omitempty"` // such as 15m
	Match Match  `json:"match,omitzero"`
}

// Script is a program with what is needed to run it.
type Script struct {
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	Code        string  `json:"code"`
	Params      []Param `json:"params,omitempty"`
	Tool        bool    `json:"tool,omitempty"`    // offered to the assistant as a tool of its own
	Timeout     int     `json:"timeout,omitempty"` // seconds; 0 = the default
	Trigger     Trigger `json:"trigger,omitzero"`
	Modified    int64   `json:"modified"`
	AI          bool    `json:"ai,omitempty"` // last changed by the assistant
}

func (s Script) validate() error {
	if !nameRE.MatchString(s.Name) {
		return errors.New("a script name has 1 to 50 lower-case letters, digits, '-' or '_'")
	}
	if len(s.Code) > MaxCode {
		return errors.New("the script is larger than 1 MiB")
	}
	if _, err := shebang(s.Code); err != nil {
		return err
	}
	if utf8.RuneCountInString(s.Description) > maxDescription {
		return fmt.Errorf("the description is longer than %d characters", maxDescription)
	}
	if s.Tool && strings.TrimSpace(s.Description) == "" {
		return errors.New("a script offered to the AI as a tool needs a description")
	}
	if s.Timeout < 0 || s.Timeout > maxTimeout {
		return fmt.Errorf("the time limit must be at most %d seconds", maxTimeout)
	}
	if len(s.Params) > maxParams {
		return fmt.Errorf("a script has at most %d parameters", maxParams)
	}
	seen := map[string]bool{}
	for _, p := range s.Params {
		if !paramRE.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("parameter %q: a name has lower-case letters, digits or '_', starts with a letter and is used once", p.Name)
		}
		seen[p.Name] = true
		if utf8.RuneCountInString(p.Description) > maxDescription {
			return fmt.Errorf("the description of parameter %s is longer than %d characters", p.Name, maxDescription)
		}
		if p.Required && s.Trigger.On {
			return fmt.Errorf("parameter %s is required, but a trigger gives no parameters", p.Name)
		}
	}
	t := s.Trigger
	if t.Every != "" {
		if d, err := time.ParseDuration(t.Every); err != nil || d < minEvery {
			return fmt.Errorf("the interval must look like 30s, 15m or 2h and be at least %s", minEvery)
		}
	}
	f := t.Match.filter()
	if err := f.Compile(); err != nil {
		return fmt.Errorf("the URL pattern of the trigger: %w", err)
	}
	if !slices.Contains([]string{"", "1xx", "2xx", "3xx", "4xx", "5xx", "error"}, t.Match.Status) {
		return errors.New("the status of the trigger must be 1xx to 5xx or error")
	}
	if t.On && t.Every == "" && t.Match == (Match{}) {
		return errors.New("the trigger needs an interval or something to match")
	}
	return nil
}

// Manager holds the scripts and their runs. Set the exported fields before using it.
type Manager struct {
	Off     string          // why scripts can't be changed or run; "" = they can
	Env     func() []string // added to the environment of every run
	Changed func()          // scripts or runs changed; must not block

	dir     string
	ctx     context.Context // ends with Close
	stop    context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	scripts map[string]Script
	placed  map[string]string // the code last written into each workspace
	runs    []*job            // latest last
	seq     int
}

// New reads the scripts in dir. A damaged one is left alone and reported in the log.
func New(dir string) (*Manager, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, scripts: map[string]Script{}, placed: map[string]string{}, Env: func() []string { return nil }, Changed: func() {}}
	m.ctx, m.stop = context.WithCancel(context.Background())
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		var s Script
		b, err := os.ReadFile(m.file(e.Name()))
		if errors.Is(err, fs.ErrNotExist) || !e.IsDir() {
			continue
		}
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err == nil && s.Name != e.Name() {
			err = errors.New("its name is not that of its directory")
		}
		if err == nil {
			err = s.validate()
		}
		if err != nil {
			slog.Warn("scratchpad script can't be used", "file", m.file(e.Name()), "err", err)
			continue
		}
		m.scripts[s.Name], m.placed[s.Name] = s, s.Code
		if err := m.place(s); err != nil {
			slog.Warn("the workspace has no copy of a scratchpad script", "script", s.Name, "err", err)
		}
	}
	return m, nil
}

// Close stops everything that runs and waits for it.
func (m *Manager) Close() {
	m.stop()
	m.mu.Lock() // no run is being added now, and none can be later
	m.mu.Unlock()
	m.wg.Wait()
}

func (m *Manager) file(name string) string { return filepath.Join(m.dir, name, "script.json") }

// Workspace is the directory the script runs in.
func (m *Manager) Workspace(name string) string { return filepath.Join(m.dir, name, "workspace") }

// List returns all scripts by name.
func (m *Manager) List() []Script {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Script{}
	for _, name := range slices.Sorted(maps.Keys(m.scripts)) {
		out = append(out, m.scripts[name])
	}
	return out
}

func (m *Manager) Get(name string) (Script, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scripts[name]
	if !ok {
		return s, ErrNotFound
	}
	return s, nil
}

// Save creates or replaces a script. base is the Modified time of the version it replaces, 0 for a new
// one, so that nobody overwrites changes they haven't seen.
func (m *Manager) Save(s Script, base int64) (Script, error) {
	if m.Off != "" {
		return s, errors.New(m.Off)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old, exists := m.scripts[s.Name]
	if s.AI {
		// Only the user decides what runs unattended.
		s.Trigger = old.Trigger
		s.Trigger.On = old.Trigger.On && s.Code == old.Code
	}
	if err := s.validate(); err != nil {
		return s, err
	}
	if old.Modified != base {
		return s, ErrConflict
	}
	if _, err := os.Stat(m.file(s.Name)); err == nil && !exists {
		return s, fmt.Errorf("%s is damaged; repair or remove it first", m.file(s.Name))
	}
	s.Modified = max(time.Now().UnixMilli(), base+1)
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return s, err
	}
	if err := os.MkdirAll(m.Workspace(s.Name), 0o700); err != nil {
		return s, err
	}
	if err := store.WriteFileAtomic(m.file(s.Name), b); err != nil {
		return s, err
	}
	m.scripts[s.Name] = s
	if err := m.place(s); err != nil { // the script is saved, and the next run tries again
		slog.Warn("the workspace has an old copy of a scratchpad script", "script", s.Name, "err", err)
	}
	m.Changed()
	return s, nil
}

// place writes the code into the workspace, where it is run. script.json stays the original: a copy that
// somebody else changed is not used, but kept under another name. m.mu must be held.
func (m *Manager) place(s Script) error {
	if err := os.MkdirAll(m.Workspace(s.Name), 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(m.Workspace(s.Name))
	if err != nil {
		return err
	}
	defer root.Close()
	holds := func(name, code string) bool {
		fi, err := root.Lstat(name)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(code)) {
			return false
		}
		b, err := root.ReadFile(name)
		return err == nil && string(b) == code
	}
	name, old := scriptFile(s.Code), m.placed[s.Name]
	if !holds(name, s.Code) {
		if _, err := root.Lstat(name); err == nil && !holds(name, old) {
			ext := filepath.Ext(name)
			if err := root.Rename(name, fmt.Sprintf("script-changed-outside-%d%s", time.Now().UnixMilli(), ext)); err != nil {
				return err
			}
		}
		if err := replace(root, name, []byte(s.Code), 0o700); err != nil {
			return err
		}
	}
	if prev := scriptFile(old); old != "" && prev != name && holds(prev, old) {
		root.Remove(prev)
	}
	m.placed[s.Name] = s.Code
	return nil
}

// replace writes aside first, so that a full disk doesn't cost the old version, and a running script
// isn't changed under its interpreter.
func replace(root *os.Root, path string, data []byte, perm fs.FileMode) error {
	tmp := fmt.Sprintf("%s.%d.tmp", path, time.Now().UnixNano())
	defer root.Remove(tmp) // no-op after a successful rename
	if err := root.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return root.Rename(tmp, path)
}

// Delete removes a script and its workspace.
func (m *Manager) Delete(name string) error {
	if m.Off != "" {
		return errors.New(m.Off)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.scripts[name]; !ok {
		return ErrNotFound
	}
	if m.running(name) {
		return ErrRunning
	}
	if err := os.RemoveAll(filepath.Join(m.dir, name)); err != nil {
		return err
	}
	delete(m.scripts, name)
	delete(m.placed, name)
	m.Changed()
	return nil
}

// File is a file or directory in a workspace.
type File struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
	Dir      bool   `json:"dir,omitempty"`
	Main     bool   `json:"main,omitempty"` // the script itself, changed only by saving the script
}

// Files lists the workspace, without installed packages.
func (m *Manager) Files(name string) ([]File, error) {
	s, err := m.Get(name)
	if err != nil {
		return nil, err
	}
	// Always there, even if the list is cut off or nothing was run yet.
	main := scriptFile(s.Code)
	out, root := []File{{Path: main, Size: int64(len(s.Code)), Modified: s.Modified, Main: true}}, m.Workspace(name)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // removed meanwhile, or not readable
		}
		if d.IsDir() {
			if d.Name() == ".venv" || d.Name() == "node_modules" || d.Name() == ".git" {
				return fs.SkipDir
			}
		}
		rel, _ := filepath.Rel(root, p)
		if fi, err := d.Info(); err == nil && rel != "." && rel != main && (d.IsDir() || fi.Mode().IsRegular()) {
			f := File{Path: filepath.ToSlash(rel), Modified: fi.ModTime().UnixMilli(), Dir: d.IsDir()}
			if !f.Dir {
				f.Size = fi.Size()
			}
			out = append(out, f)
		}
		if len(out) >= maxFiles {
			return fs.SkipAll
		}
		return nil
	})
	return out, err
}

// Open opens a workspace file. Links that lead out of the workspace are refused.
func (m *Manager) Open(name, path string) (*os.File, error) {
	if _, err := m.Get(name); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(m.Workspace(name))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// A named pipe would block forever when opened.
	if fi, err := root.Stat(filepath.FromSlash(path)); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("there is no file %q in the workspace of %s", path, name)
	}
	return root.Open(filepath.FromSlash(path))
}

// WriteFile creates or replaces a workspace file. base is the Modified time of the version it replaces, 0
// for a new file, so that nobody overwrites what they haven't seen.
func (m *Manager) WriteFile(name, path string, data []byte, base int64) (File, error) {
	root, path, err := m.root(name, path)
	if err != nil {
		return File{}, err
	}
	defer root.Close()
	perm := fs.FileMode(0o600)
	old, err := root.Stat(path)
	switch {
	case err == nil && !old.Mode().IsRegular():
		return File{}, fmt.Errorf("%q is not a file", path)
	case err == nil && old.ModTime().UnixMilli() != base, errors.Is(err, fs.ErrNotExist) && base != 0:
		return File{}, ErrFile
	case err == nil:
		perm = old.Mode().Perm()
	case !errors.Is(err, fs.ErrNotExist):
		return File{}, err
	}
	if err := root.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return File{}, err
	}
	if err := replace(root, path, data, perm); err != nil {
		return File{}, err
	}
	fi, err := root.Stat(path)
	if err != nil {
		return File{}, err
	}
	m.Changed()
	return File{Path: filepath.ToSlash(path), Size: fi.Size(), Modified: fi.ModTime().UnixMilli()}, nil
}

// MakeDir creates a directory in the workspace.
func (m *Manager) MakeDir(name, path string) error {
	root, path, err := m.root(name, path)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := root.Lstat(path); err == nil {
		return fmt.Errorf("%q exists already", path)
	}
	if err := root.MkdirAll(path, 0o700); err != nil {
		return err
	}
	m.Changed()
	return nil
}

// Move renames a file or directory of the workspace. It replaces nothing.
func (m *Manager) Move(name, from, to string) error {
	root, from, err := m.root(name, from)
	if err != nil {
		return err
	}
	defer root.Close()
	other, to, err := m.root(name, to)
	if err != nil {
		return err
	}
	other.Close()
	old, err := root.Lstat(from)
	if err != nil {
		return fmt.Errorf("there is no %q in the workspace of %s", from, name)
	}
	if strings.HasPrefix(to, from+string(filepath.Separator)) {
		return errors.New("a folder can't be moved into itself")
	}
	// The same one when only upper and lower case differ and the file system ignores that.
	if fi, err := root.Lstat(to); err == nil && !os.SameFile(old, fi) {
		return fmt.Errorf("%q exists already", to)
	}
	if err := root.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	if err := root.Rename(from, to); err != nil {
		return err
	}
	m.Changed()
	return nil
}

// DeleteDir removes a directory of the workspace with everything in it.
func (m *Manager) DeleteDir(name, path string) error {
	root, path, err := m.root(name, path)
	if err != nil {
		return err
	}
	defer root.Close()
	if fi, err := root.Lstat(path); err != nil || !fi.IsDir() {
		return fmt.Errorf("there is no folder %q in the workspace of %s", path, name)
	}
	if err := root.RemoveAll(path); err != nil {
		return err
	}
	m.Changed()
	return nil
}

// DeleteFile removes one workspace file.
func (m *Manager) DeleteFile(name, path string) error {
	root, path, err := m.root(name, path)
	if err != nil {
		return err
	}
	defer root.Close()
	if fi, err := root.Lstat(path); err != nil || fi.IsDir() {
		return fmt.Errorf("there is no file %q in the workspace of %s", path, name)
	}
	if err := root.Remove(path); err != nil {
		return err
	}
	m.Changed()
	return nil
}

// root opens the workspace for a change. Nothing outside of it can be reached through it, not even by links.
func (m *Manager) root(name, path string) (*os.Root, string, error) {
	if m.Off != "" {
		return nil, "", errors.New(m.Off)
	}
	s, err := m.Get(name)
	if err != nil {
		return nil, "", err
	}
	path = filepath.Clean(filepath.FromSlash(path))
	if !filepath.IsLocal(path) || path == "." {
		return nil, "", errors.New("give a path inside the workspace, such as data/hosts.txt")
	}
	if path == scriptFile(s.Code) {
		return nil, "", fmt.Errorf("%s is the script itself: it is changed by saving the script", path)
	}
	root, err := os.OpenRoot(m.Workspace(name))
	return root, path, err
}

const (
	matchGap     = 5 * time.Second // between two runs for traffic, so a burst makes one run
	matchRecent  = time.Minute     // older exchanges are announced again when they are highlighted
	maxExchanges = 200             // IDs given to one run
	maxWaiting   = 50              // runs that wait for a slow script; what comes after them is skipped
)

type batch struct {
	session string
	ids     []string
}

// Watch starts scripts whose trigger is on, until Close. events come from the hub; session names the capture
// scheduled runs are about.
func (m *Manager) Watch(events <-chan store.Event, session func() string) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	waiting, last, seen := map[string][]batch{}, map[string]time.Time{}, map[string]time.Time{}
	for {
		select {
		case <-m.ctx.Done():
			return
		case e := <-events:
			if x, ok := e.Data.(store.ExchangesEvent); ok && e.Type == "exchanges" {
				m.collect(x, waiting, seen)
			}
		case now := <-tick.C:
			for id, t := range seen {
				if now.Sub(t) > 2*matchRecent {
					delete(seen, id)
				}
			}
			m.fire(now, waiting, last, session)
		}
	}
}

// collect remembers new exchanges for the scripts that want them.
func (m *Manager) collect(x store.ExchangesEvent, waiting map[string][]batch, seen map[string]time.Time) {
	scripts := slices.DeleteFunc(m.List(), func(s Script) bool { return !s.Trigger.On || s.Trigger.Match == (Match{}) })
	if len(scripts) == 0 {
		return
	}
	fresh := slices.DeleteFunc(slices.Clone(x.Items), func(su capture.Summary) bool {
		id := fmt.Sprint(x.Session, " ", su.ID)
		ended := time.UnixMilli(su.StartedAt).Add(time.Duration(su.DurationUs) * time.Microsecond)
		_, known := seen[id]
		seen[id] = time.Now()
		return known || time.Since(ended) > matchRecent
	})
	for _, s := range scripts {
		f := s.Trigger.Match.filter()
		if f.Compile() != nil {
			continue
		}
		for _, su := range fresh {
			if !f.Match(&su) {
				continue
			}
			q := waiting[s.Name]
			if n := len(q); n == 0 || q[n-1].session != x.Session || len(q[n-1].ids) >= maxExchanges {
				if n >= maxWaiting {
					break
				}
				q = append(q, batch{session: x.Session})
			}
			q[len(q)-1].ids = append(q[len(q)-1].ids, fmt.Sprint(su.ID))
			waiting[s.Name] = q
		}
	}
}

// fire starts what is due. last holds when each script was started, or first seen with its trigger on.
func (m *Manager) fire(now time.Time, waiting map[string][]batch, last map[string]time.Time, session func() string) {
	on := map[string]bool{}
	for _, s := range m.List() {
		if !s.Trigger.On {
			continue
		}
		on[s.Name] = true
		since, known := last[s.Name]
		if !known {
			since = now
			last[s.Name] = now
		}
		every, _ := time.ParseDuration(s.Trigger.Every)
		by, b := "", batch{}
		if q := waiting[s.Name]; len(q) > 0 && (!known || now.Sub(since) >= matchGap) {
			by, b = "traffic", q[0]
		} else if every > 0 && now.Sub(since) >= every {
			by, b.session = "schedule", session()
		} else {
			continue
		}
		_, err := m.Start(m.ctx, s, Request{By: by, Session: b.session, Exchanges: b.ids})
		if errors.Is(err, ErrRunning) {
			continue // when it is done
		}
		if err != nil {
			slog.Warn("scratchpad script did not start", "script", s.Name, "err", err)
		}
		last[s.Name] = now
		if by == "traffic" {
			waiting[s.Name] = waiting[s.Name][1:]
		}
	}
	for name := range last {
		if !on[name] {
			delete(last, name)
		}
	}
	for name := range waiting {
		if !on[name] {
			delete(waiting, name)
		}
	}
}
