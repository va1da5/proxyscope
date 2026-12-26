package store

import (
	"os"
	"strings"
	"testing"
)

func TestNotes(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	s, err := mgr.Get(writeCapture(t, mgr, 1))
	if err != nil {
		t.Fatal(err)
	}
	s.SetNote(Note{Text: "by the user"})
	s.SetNote(Note{Text: " by the AI ", AI: true})
	for name, n := range map[string]Note{"empty": {}, "long": {Text: strings.Repeat("ä", 301)}, "unknown": {ID: 9, Text: "x"}, "the user's, by the AI": {ID: 1, Text: "x", AI: true}} {
		if _, err := s.SetNote(n); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	s.SetNote(Note{Text: "leak", AI: true, Important: true})
	if notes, _ := s.SetNote(Note{ID: 3, Text: "leak in #4", AI: true}); !notes[2].Important {
		t.Error("a correction by the AI removed the flag")
	}
	if notes, _ := s.SetNote(Note{ID: 3, Text: "leak in #4"}); notes[2].Important {
		t.Error("the user can't remove the flag")
	}
	s.SetNote(Note{ID: 3})
	s.SetNote(Note{ID: 1})
	notes, err := s.Notes()
	if err != nil || len(notes) != 1 || notes[0].Text != "by the AI" || notes[0].ID != 2 {
		t.Fatalf("%+v, %v", notes, err)
	}
	if err := mgr.Delete(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(NotesPath(s.Path)); !os.IsNotExist(err) {
		t.Error("the notes outlived the capture")
	}
}
