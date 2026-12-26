package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"proxyscope/internal/capture"
)

// Mark is a user highlight on one exchange. Marks live in a sidecar file
// next to the capture (<capture>.marks.json) so capture files stay
// append-only and saved captures can be marked without reopening them for
// writing. A mark has a color, a note, or both.
type Mark struct {
	Color string `json:"color,omitempty"`
	Note  string `json:"note,omitempty"`
}

func (m Mark) empty() bool { return m.Color == "" && m.Note == "" }

// HighlightColors is the fixed highlight palette, in display order.
var HighlightColors = []string{"red", "orange", "yellow", "green", "blue", "purple"}

// MaxNoteLen caps a highlight note, in characters.
const MaxNoteLen = 1000

// ValidColor reports whether c is in the highlight palette.
func ValidColor(c string) bool {
	for _, x := range HighlightColors {
		if x == c {
			return true
		}
	}
	return false
}

// MarksPath returns the sidecar path for a capture file.
func MarksPath(capturePath string) string { return capturePath + ".marks.json" }

// FindingsPath returns the security findings sidecar path for a capture file.
func FindingsPath(capturePath string) string { return capturePath + ".findings.json" }

// IndexPath returns the analytics index sidecar path for a capture file.
func IndexPath(capturePath string) string { return capturePath + ".index" }

// ArtifactsPath returns the artifacts sidecar path for a capture file.
func ArtifactsPath(capturePath string) string { return capturePath + ".artifacts.json" }

type marksFile struct {
	Version int             `json:"version"`
	Marks   map[string]Mark `json:"marks"` // keyed by decimal exchange ID
}

func loadMarks(path string) (map[uint64]Mark, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[uint64]Mark{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f marksFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	out := make(map[uint64]Mark, len(f.Marks))
	for k, m := range f.Marks {
		id, err := strconv.ParseUint(k, 10, 64)
		if err != nil || (m.Color != "" && !ValidColor(m.Color)) || m.empty() {
			continue
		}
		out[id] = m
	}
	return out, nil
}

// saveMarks writes the sidecar atomically, or removes it when empty.
func saveMarks(path string, marks map[uint64]Mark) error {
	if len(marks) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	f := marksFile{Version: 1, Marks: make(map[string]Mark, len(marks))}
	for id, m := range marks {
		f.Marks[strconv.FormatUint(id, 10)] = m
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, b)
}

// WriteFileAtomic replaces path with b via a temp file and rename, so readers never see a partial file.
func WriteFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// MarkUpdate changes the marks of several exchanges at once. A nil field is
// left unchanged. Color "" removes the highlight color and Note "" removes
// the note; the mark is dropped once both are empty.
type MarkUpdate struct {
	IDs   []uint64
	Color *string
	Note  *string
}

// ErrInvalidMark is returned for invalid mark updates.
var ErrInvalidMark = errors.New("invalid highlight")

// Mark returns the mark of an exchange, if any.
func (s *Session) Mark(id uint64) (Mark, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.marks[id]
	return m, ok
}

// SetMarks applies u, persists the sidecar and returns the summaries of the
// exchanges that changed.
func (s *Session) SetMarks(u MarkUpdate) ([]capture.Summary, error) {
	if u.Color != nil && *u.Color != "" && !ValidColor(*u.Color) {
		return nil, fmt.Errorf("%w: unknown color %q", ErrInvalidMark, *u.Color)
	}
	var note string
	if u.Note != nil {
		note = strings.TrimSpace(*u.Note)
		if utf8.RuneCountInString(note) > MaxNoteLen {
			return nil, fmt.Errorf("%w: note is longer than %d characters", ErrInvalidMark, MaxNoteLen)
		}
	}
	if len(u.IDs) == 0 {
		return nil, fmt.Errorf("%w: no exchanges given", ErrInvalidMark)
	}

	// marksMu serializes writers so sidecar writes land in order; readers
	// only need mu, which is held just long enough to swap the map.
	s.marksMu.Lock()
	defer s.marksMu.Unlock()
	if s.marksErr != nil {
		return nil, fmt.Errorf("highlights for this capture could not be loaded, so they are not saved: %w", s.marksErr)
	}

	s.mu.RLock()
	next := make(map[uint64]Mark, len(s.marks)+len(u.IDs))
	for id, m := range s.marks {
		next[id] = m
	}
	var changed []uint64
	for _, id := range u.IDs {
		if _, ok := s.idx[id]; !ok {
			continue
		}
		old := next[id]
		m := old
		if u.Color != nil {
			m.Color = *u.Color
		}
		if u.Note != nil {
			m.Note = note
		}
		if m == old {
			continue
		}
		if m.empty() {
			delete(next, id)
		} else {
			next[id] = m
		}
		changed = append(changed, id)
	}
	s.mu.RUnlock()
	if len(changed) == 0 {
		return nil, nil
	}
	if s.Path != "" {
		if err := saveMarks(MarksPath(s.Path), next); err != nil {
			return nil, fmt.Errorf("saving highlights: %w", err)
		}
	}

	s.mu.Lock()
	s.marks = next
	out := make([]capture.Summary, 0, len(changed))
	for _, id := range changed {
		if i, ok := s.idx[id]; ok {
			out = append(out, s.decorate(s.list[i]))
		}
	}
	s.mu.Unlock()
	return out, nil
}

// decorate overlays the mark onto a summary copy. Caller holds mu.
func (s *Session) decorate(su capture.Summary) capture.Summary {
	m := s.marks[su.ID]
	su.Highlight, su.Note = m.Color, m.Note
	return su
}
