package scratch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

func pad(t *testing.T) *Manager {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func save(t *testing.T, m *Manager, s Script) Script {
	t.Helper()
	s, err := m.Save(s, s.Modified)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func run(t *testing.T, m *Manager, s Script, rq Request) (Run, string) {
	t.Helper()
	id, err := m.Start(context.Background(), s, rq)
	if err != nil {
		t.Fatal(err)
	}
	m.Wait(id)
	r, out, _ := m.Output(id)
	return r, out
}

func TestRunInWorkspace(t *testing.T) {
	t.Parallel()
	m := pad(t)
	m.Env = func() []string { return []string{"PROXYSCOPE_API=http://x"} }
	s := save(t, m, Script{Name: "hello", Code: "#!/no/such/dir/sh\npwd; echo \"$PWD|$PARAM_WHO|$PROXYSCOPE_API|$PROXYSCOPE_SESSION\"; echo kept > out.txt; echo oops >&2; exit 3", Params: []Param{{Name: "who", Required: true}}})
	if _, err := m.Start(context.Background(), s, Request{}); err == nil {
		t.Error("ran without a required parameter")
	}
	if _, err := m.Start(context.Background(), s, Request{Params: map[string]string{"who": "x", "path": "y"}}); err == nil {
		t.Error("accepted an unknown parameter")
	}
	r, out := run(t, m, s, Request{Session: "S", Params: map[string]string{"who": "$(id) `id`"}})
	ws := m.Workspace("hello")
	if r.Status != "failed" || r.Exit != 3 || out != ws+"\n"+ws+"|$(id) `id`|http://x|S\noops\n" {
		t.Errorf("%+v\n%s", r, out)
	}
	if f, _ := m.Files("hello"); len(f) != 2 || !f[0].Main || f[0].Path != "script.sh" || f[1].Path != "out.txt" {
		t.Errorf("files %+v", f)
	}
	os.Symlink("/etc/hostname", filepath.Join(ws, "link"))
	for _, p := range []string{"../script.json", "link", "/etc/hostname", "."} {
		if f, err := m.Open("hello", p); err == nil {
			f.Close()
			t.Errorf("opened %s", p)
		}
	}
	if _, out := run(t, m, save(t, m, Script{Name: "missing", Code: "#!/usr/bin/env no-such-program"}), Request{}); out != "" {
		t.Error(out)
	}
}

func TestWorkspaceFiles(t *testing.T) {
	t.Parallel()
	m := pad(t)
	save(t, m, Script{Name: "x", Code: "#!/bin/sh\ncat data/in.txt"})
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("s"), 0o600)
	os.Symlink(filepath.Dir(outside), filepath.Join(m.Workspace("x"), "dir"))
	os.Symlink(outside, filepath.Join(m.Workspace("x"), "link"))
	for _, p := range []string{"", ".", "..", "../script.json", "/tmp/x", "a/../../script.json", "dir/new", "link"} {
		if _, err := m.WriteFile("x", p, []byte("bad"), 0); err == nil {
			t.Errorf("wrote %q", p)
		}
		if p != "link" && m.DeleteFile("x", p) == nil {
			t.Errorf("deleted %q", p)
		}
	}
	if b, _ := os.ReadFile(outside); string(b) != "s" {
		t.Fatalf("changed a file outside: %s", b)
	}
	one, err := m.WriteFile("x", "data/in.txt", []byte("one"), 0)
	if err != nil || one.Path != "data/in.txt" {
		t.Fatalf("%v %+v", err, one)
	}
	if _, err := m.WriteFile("x", "data/in.txt", []byte("two"), 0); err != ErrFile {
		t.Errorf("replaced a file by creating one: %v", err)
	}
	if _, err := m.WriteFile("x", "gone.txt", nil, 5); err != ErrFile {
		t.Errorf("brought back a deleted file: %v", err)
	}
	full := filepath.Join(m.Workspace("x"), "data", "in.txt")
	os.Chmod(full, 0o755)
	if _, err := m.WriteFile("x", "data/in.txt", []byte("two"), one.Modified); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(full); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", fi.Mode())
	}
	s, _ := m.Get("x")
	if _, out := run(t, m, s, Request{}); out != "two" {
		t.Errorf("the script read %q", out)
	}
	if err := m.DeleteFile("x", "data"); err == nil {
		t.Error("deleted a directory")
	}
	if err := m.DeleteFile("x", "data/in.txt"); err != nil {
		t.Error(err)
	}
	if f, _ := m.Files("x"); len(f) != 2 || !f[1].Dir || f[1].Path != "data" {
		t.Errorf("left %+v", f)
	}
	m.Off = "off"
	if _, err := m.WriteFile("x", "a", nil, 0); err == nil {
		t.Error("wrote while off")
	}
}

func TestWorkspaceFolders(t *testing.T) {
	t.Parallel()
	m := pad(t)
	save(t, m, Script{Name: "x", Code: "#!/bin/sh\n"})
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Error(err)
		}
	}
	refused := func(err error) {
		t.Helper()
		if err == nil {
			t.Error("not refused")
		}
	}
	ok(m.MakeDir("x", "a/b"))
	refused(m.MakeDir("x", "a"))
	_, err := m.WriteFile("x", "a/b/f.txt", []byte("f"), 0)
	ok(err)
	_, err = m.WriteFile("x", "g.txt", nil, 0)
	ok(err)
	refused(m.Move("x", "g.txt", "a/b/f.txt"))
	refused(m.Move("x", "a", "a/b/c"))
	refused(m.Move("x", "g.txt", "../../g.txt"))
	refused(m.Move("x", "script.sh", "other.sh"))
	refused(m.Move("x", "g.txt", "script.sh"))
	refused(m.DeleteFile("x", "script.sh"))
	refused(m.DeleteDir("x", "g.txt"))
	refused(m.DeleteDir("x", "."))
	ok(m.Move("x", "g.txt", "new/h.txt"))
	ok(m.Move("x", "a/b", "new/b"))
	ok(m.DeleteDir("x", "a"))
	var got []string
	files, err := m.Files("x")
	ok(err)
	for _, f := range files {
		got = append(got, f.Path)
	}
	if s := strings.Join(got, " "); s != "script.sh new new/b new/b/f.txt new/h.txt" {
		t.Error(s)
	}
}

func TestScriptFileInWorkspace(t *testing.T) {
	t.Parallel()
	m := pad(t)
	s := save(t, m, Script{Name: "x", Code: "#!/bin/sh\necho one"})
	ws := m.Workspace("x")
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(ws, name))
		return string(b)
	}
	if read("script.sh") != s.Code {
		t.Fatal("saving left no script in the workspace")
	}
	// Changed by another program: not run, and not lost.
	os.WriteFile(filepath.Join(ws, "script.sh"), []byte("#!/bin/sh\necho outside"), 0o700)
	if _, out := run(t, m, s, Request{}); out != "one\n" {
		t.Errorf("ran %q", out)
	}
	kept, _ := filepath.Glob(filepath.Join(ws, "script-changed-outside-*.sh"))
	if len(kept) != 1 || !strings.Contains(read(filepath.Base(kept[0])), "outside") {
		t.Errorf("kept %v", kept)
	}
	// Another language is another file, and saving leaves no more copies.
	s.Code = "#!/usr/bin/env python3\nprint(1)"
	if _, err := m.Save(s, s.Modified); err != nil {
		t.Fatal(err)
	}
	if read("script.py") != s.Code || read("script.sh") != "" {
		t.Error("the workspace has the wrong script file")
	}
	if kept, _ = filepath.Glob(filepath.Join(ws, "script-changed*")); len(kept) != 1 {
		t.Errorf("kept %v", kept)
	}
}

func TestStopEndsEverything(t *testing.T) {
	t.Parallel()
	m := pad(t)
	s := save(t, m, Script{Name: "slow", Code: "#!/bin/sh\n(sleep 2; echo late > late.txt) &\necho started\nsleep 60"})
	id, err := m.Start(context.Background(), s, Request{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), s, Request{}); err != ErrRunning {
		t.Errorf("ran twice in one workspace: %v", err)
	}
	if err := m.Delete("slow"); err != ErrRunning {
		t.Errorf("deleted while running: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if _, out, _ := m.Output(id); out != "" {
			break
		}
	}
	m.Stop(id)
	m.Wait(id)
	if r, out, _ := m.Output(id); r.Status != "stopped" || out != "started\n" {
		t.Errorf("%+v %q", r, out)
	}
	s.Timeout = 1
	if r, _ := run(t, m, s, Request{}); r.Status != "timed out" || r.Ms > 4000 {
		t.Errorf("%+v", r)
	}
	// What a script leaves in the background ends with it, also when it holds the output open.
	if r, _ := run(t, m, save(t, m, Script{Name: "bg", Code: "#!/bin/sh\n(sleep 2; echo late > late.txt) &\nexit 0"}), Request{}); r.Status != "done" {
		t.Errorf("%+v", r)
	}
	time.Sleep(1200 * time.Millisecond)
	for _, name := range []string{"slow", "bg"} {
		if f, _ := m.Files(name); len(f) != 1 {
			t.Errorf("%s went on after its end: %+v", name, f)
		}
	}
}

func TestSave(t *testing.T) {
	t.Parallel()
	m := pad(t)
	code := "#!/bin/sh\necho 1"
	for name, s := range map[string]Script{
		"path":     {Name: "../x", Code: code},
		"shebang":  {Name: "x", Code: "echo 1"},
		"tool":     {Name: "x", Code: code, Tool: true},
		"param":    {Name: "x", Code: code, Params: []Param{{Name: "A=B"}}},
		"often":    {Name: "x", Code: code, Trigger: Trigger{Every: "1s"}},
		"nothing":  {Name: "x", Code: code, Trigger: Trigger{On: true}},
		"regex":    {Name: "x", Code: code, Trigger: Trigger{Match: Match{URL: "("}}},
		"required": {Name: "x", Code: code, Params: []Param{{Name: "a", Required: true}}, Trigger: Trigger{On: true, Every: "1m"}},
	} {
		if _, err := m.Save(s, 0); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	one := save(t, m, Script{Name: "x", Code: code, Trigger: Trigger{On: true, Every: "1h"}})
	if _, err := m.Save(Script{Name: "x", Code: code}, 0); err != ErrConflict {
		t.Errorf("replaced a script by creating one: %v", err)
	}
	two := save(t, m, Script{Name: "x", Code: code, AI: true, Description: "d", Modified: one.Modified})
	if !two.Trigger.On {
		t.Error("the trigger was lost although the code is the same")
	}
	if _, err := m.Save(one, one.Modified); err != ErrConflict {
		t.Errorf("overwrote the AI's change unseen: %v", err)
	}
	three := save(t, m, Script{Name: "x", Code: code + "2", AI: true, Trigger: Trigger{On: true, Every: "10s"}, Modified: two.Modified})
	if three.Trigger.On || three.Trigger.Every != "1h" {
		t.Errorf("the AI decided what runs unattended: %+v", three.Trigger)
	}
	again, err := New(m.dir)
	if err != nil || len(again.List()) != 1 || again.List()[0].Code != code+"2" {
		t.Errorf("after a restart: %v %+v", err, again.List())
	}
	os.WriteFile(m.file("x"), []byte("{"), 0o600)
	if again, _ = New(m.dir); len(again.List()) != 0 {
		t.Error("read a damaged script")
	}
	if _, err := again.Save(Script{Name: "x", Code: code}, 0); err == nil {
		t.Error("overwrote a damaged script")
	}
	m.Off = "off"
	if _, err := m.Save(three, three.Modified); err == nil {
		t.Error("saved while off")
	}
	if _, err := m.Start(context.Background(), three, Request{}); err == nil {
		t.Error("ran while off")
	}
}

func TestTriggers(t *testing.T) {
	t.Parallel()
	m := pad(t)
	code := "#!/bin/sh\necho \"$PROXYSCOPE_RUN_BY $PROXYSCOPE_SESSION $PROXYSCOPE_EXCHANGES\""
	save(t, m, Script{Name: "logins", Code: code, Trigger: Trigger{On: true, Match: Match{URL: `/log[io]n\b`, Status: "2xx"}}})
	save(t, m, Script{Name: "hourly", Code: code, Trigger: Trigger{On: true, Every: "1h"}})
	save(t, m, Script{Name: "off", Code: code, Trigger: Trigger{Every: "10s", Match: Match{Status: "2xx"}}})
	now := time.Now()
	su := func(id uint64, url string, status int, at time.Time) capture.Summary {
		return capture.Summary{ID: id, URL: url, Status: status, StartedAt: at.UnixMilli()}
	}
	x := store.ExchangesEvent{Session: "S", Items: []capture.Summary{su(1, "http://a/login", 200, now), su(2, "http://a/login", 500, now), su(3, "http://a/x", 200, now), su(4, "http://a/LOGIN", 204, now), su(5, "http://a/login", 200, now.Add(-time.Hour))}}
	waiting, last, seen := map[string][]batch{}, map[string]time.Time{}, map[string]time.Time{}
	m.collect(x, waiting, seen)
	m.collect(x, waiting, seen) // highlighted: announced again
	session := func() string { return "L" }
	m.fire(now, waiting, last, session)
	m.wg.Wait()
	m.fire(now.Add(time.Minute), waiting, last, session)
	m.wg.Wait()
	m.fire(now.Add(time.Hour), waiting, last, session)
	m.wg.Wait()
	var got []string
	for _, r := range m.Runs() {
		_, out, _ := m.Output(r.ID)
		got = append(got, r.Script+": "+strings.TrimSpace(out))
	}
	if want := []string{"hourly: schedule L", "logins: traffic S 1 4"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestPackages(t *testing.T) {
	t.Parallel()
	code := "#!/usr/bin/env python3\n# /// script\n# requires-python = \">=3.11\"\n# dependencies = [\n#   \"requests[socks]>=2\", # \"no\"\n#   'rich',\n# ]\n# ///\nx = [\"dependencies\"]\n"
	if got := packages(code); !slices.Equal(got, []string{"requests[socks]>=2", "rich"}) {
		t.Errorf("%q", got)
	}
	for _, s := range []string{"", "#!/usr/bin/env python3\ndependencies = [\"x\"]", "# /// script\n# ///"} {
		if got := packages(s); got != nil {
			t.Errorf("%q has %q", s, got)
		}
	}
}

func TestPythonHasItsOwnEnvironment(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	m := pad(t)
	r, out := run(t, m, save(t, m, Script{Name: "py", Code: "#!/usr/bin/env python3\nimport os, sys\nprint(sys.prefix, os.getcwd())"}), Request{})
	if ws := m.Workspace("py"); r.Status != "done" || out != filepath.Join(ws, ".venv")+" "+ws+"\n" {
		t.Errorf("%+v %s", r, out)
	}
}

func TestTailKeepsTheEnd(t *testing.T) {
	t.Parallel()
	var b tail
	for range 5 {
		b.Write([]byte(strings.Repeat("x", maxOutput)))
	}
	b.Write([]byte("end"))
	if s := b.String(); !strings.HasSuffix(s, "xend") || !strings.HasPrefix(s, "[") || len(s) > maxOutput+100 {
		t.Errorf("%d characters: %.60s", len(s), s)
	}
}
