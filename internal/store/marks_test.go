package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"proxyscope/internal/capture"
)

// writeCapture creates a closed capture file with exchanges 1..n.
func writeCapture(t *testing.T, mgr *Manager, n int) string {
	t.Helper()
	name, w, _, err := mgr.NewFile("test")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= n; i++ {
		ex := &capture.Exchange{ID: uint64(i), Kind: capture.KindHTTP, StartedAt: time.Now()}
		ex.Request.Method = "GET"
		ex.Request.URL = "http://example.test/item"
		su := ex.Summarize()
		if _, err := w.Append(RecExchange, capture.AppendSummary(nil, &su), ex.AppendBinary(nil)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return name
}

func ptr(s string) *string { return &s }

func TestMarksPersistAndFilter(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	name := writeCapture(t, mgr, 4)
	s, err := mgr.Get(name)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.SetMarks(MarkUpdate{IDs: []uint64{1}, Color: ptr("pink")}); !errors.Is(err, ErrInvalidMark) {
		t.Fatalf("unknown color should fail, got %v", err)
	}
	changed, err := s.SetMarks(MarkUpdate{IDs: []uint64{1, 2, 99}, Color: ptr("red")})
	if err != nil || len(changed) != 2 || changed[0].Highlight != "red" {
		t.Fatalf("mark: %v %+v", err, changed)
	}
	if _, err := s.SetMarks(MarkUpdate{IDs: []uint64{3}, Color: ptr("blue"), Note: ptr("  session token  ")}); err != nil {
		t.Fatal(err)
	}
	// Re-applying the same mark changes nothing.
	if changed, _ := s.SetMarks(MarkUpdate{IDs: []uint64{1}, Color: ptr("red")}); len(changed) != 0 {
		t.Fatalf("no-op update reported changes: %+v", changed)
	}

	ids := func(f Filter) (out []uint64) {
		for _, su := range s.List(f) {
			out = append(out, su.ID)
		}
		return out
	}
	if got := ids(Filter{Highlight: "any"}); len(got) != 3 {
		t.Fatalf("any: %v", got)
	}
	if got := ids(Filter{Highlight: "blue,green"}); len(got) != 1 || got[0] != 3 {
		t.Fatalf("blue,green: %v", got)
	}
	if got := ids(Filter{Text: "TOKEN"}); len(got) != 1 || got[0] != 3 {
		t.Fatalf("note text search: %v", got)
	}

	// A note without a color is allowed and is not a highlight.
	if _, err := s.SetMarks(MarkUpdate{IDs: []uint64{4}, Note: ptr("csrf")}); err != nil {
		t.Fatal(err)
	}
	if got := ids(Filter{Highlight: "any"}); len(got) != 3 {
		t.Fatalf("note-only entry must not count as highlighted: %v", got)
	}
	if got := ids(Filter{Text: "csrf"}); len(got) != 1 || got[0] != 4 {
		t.Fatalf("note-only search: %v", got)
	}
	// Clearing the color keeps the note; clearing both drops the mark.
	if _, err := s.SetMarks(MarkUpdate{IDs: []uint64{3}, Color: ptr("")}); err != nil {
		t.Fatal(err)
	}
	if m, ok := s.Mark(3); !ok || m.Color != "" || m.Note != "session token" {
		t.Fatalf("after clearing color: %+v %v", m, ok)
	}
	if _, err := s.SetMarks(MarkUpdate{IDs: []uint64{3}, Note: ptr(" ")}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Mark(3); ok {
		t.Fatal("mark with no color and no note should be removed")
	}
}

func TestMarksReloadAndDelete(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	name := writeCapture(t, mgr, 2)
	s, _ := mgr.Get(name)
	if _, err := s.SetMarks(MarkUpdate{IDs: []uint64{2}, Color: ptr("green"), Note: ptr("login")}); err != nil {
		t.Fatal(err)
	}
	mgr.Close()

	mgr2, _ := NewManager(dir)
	s2, err := mgr2.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := s2.Mark(2); !ok || m.Color != "green" || m.Note != "login" {
		t.Fatalf("reloaded mark: %+v %v", m, ok)
	}
	// Clearing the last mark removes the sidecar.
	if _, err := s2.SetMarks(MarkUpdate{IDs: []uint64{2}, Color: ptr(""), Note: ptr("")}); err != nil {
		t.Fatal(err)
	}
	side := MarksPath(filepath.Join(dir, name))
	if _, err := os.Stat(side); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sidecar should be gone: %v", err)
	}
	// Deleting a capture removes its sidecar too.
	if _, err := s2.SetMarks(MarkUpdate{IDs: []uint64{1}, Color: ptr("red")}); err != nil {
		t.Fatal(err)
	}
	if err := mgr2.Delete(name); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(side); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sidecar should be deleted with the capture: %v", err)
	}
}
