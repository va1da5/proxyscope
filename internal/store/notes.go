package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Note is a fact recorded about a capture, by the assistant or the user. Notes live in a sidecar file
// next to the capture.
type Note struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
	AI   bool   `json:"ai"` // written by the assistant
	Time int64  `json:"time"`
	// Important notes need somebody to act on them.
	Important bool `json:"important,omitempty"`
}

const (
	maxNotes    = 35 // they are sent to the AI provider with every question, cut at 12,000 characters
	maxNoteText = 300
)

// NotesPath returns the case notes sidecar path for a capture file.
func NotesPath(capturePath string) string { return capturePath + ".notes.json" }

var notesMu sync.Mutex // reading, changing and writing the file is one step

// Notes returns the case notes, oldest first.
func (s *Session) Notes() ([]Note, error) {
	notesMu.Lock()
	defer notesMu.Unlock()
	return s.readNotes()
}

func (s *Session) readNotes() ([]Note, error) {
	notes := []Note{}
	b, err := os.ReadFile(NotesPath(s.Path))
	if errors.Is(err, os.ErrNotExist) {
		return notes, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &notes)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(NotesPath(s.Path)), err)
	}
	return notes, nil
}

// SetNote adds a note (ID 0), changes one, or removes it when the text is empty.
func (s *Session) SetNote(n Note) ([]Note, error) {
	n.Text = strings.TrimSpace(n.Text)
	if utf8.RuneCountInString(n.Text) > maxNoteText {
		return nil, fmt.Errorf("a note has at most %d characters", maxNoteText)
	}
	notesMu.Lock()
	defer notesMu.Unlock()
	notes, err := s.readNotes()
	if err != nil {
		return nil, err
	}
	n.Time = time.Now().UnixMilli()
	i := slices.IndexFunc(notes, func(x Note) bool { return x.ID == n.ID })
	switch {
	case n.ID != 0 && i < 0:
		return nil, fmt.Errorf("there is no note %d", n.ID)
	case n.ID != 0 && n.AI && !notes[i].AI:
		return nil, fmt.Errorf("note %d was written by the user", n.ID)
	case n.ID != 0 && n.Text == "":
		notes = slices.Delete(notes, i, i+1)
	case n.ID != 0:
		if n.AI { // a correction doesn't make it less important
			n.Important = n.Important || notes[i].Important
		}
		notes[i] = n
	case n.Text == "":
		return nil, errors.New("the note is empty")
	case len(notes) >= maxNotes:
		return nil, fmt.Errorf("there are already %d notes; replace or remove one", maxNotes)
	default:
		for _, x := range notes {
			n.ID = max(n.ID, x.ID)
		}
		n.ID++
		notes = append(notes, n)
	}
	b, err := json.MarshalIndent(notes, "", "  ")
	if err != nil {
		return nil, err
	}
	return notes, WriteFileAtomic(NotesPath(s.Path), b)
}
