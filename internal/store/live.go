package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// ErrInUse is returned when another ProxyScope is recording to the capture file.
var ErrInUse = errors.New("this capture is being recorded by another ProxyScope")

const maxSessionName = 100

// sessionState is what the manager remembers between runs (captures/sessions.json).
type sessionState struct {
	Last  string            `json:"last,omitempty"`  // capture recorded to most recently
	Names map[string]string `json:"names,omitempty"` // capture ID → user-given name
}

func (m *Manager) statePath() string { return filepath.Join(m.dir, "sessions.json") }

func (m *Manager) loadState() (st sessionState, err error) {
	b, err := os.ReadFile(m.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	return st, err
}

// updateState changes the saved state. Caller holds mu.
func (m *Manager) updateState(change func(*sessionState)) error {
	st, err := m.loadState()
	if err != nil {
		return fmt.Errorf("sessions.json: %w", err) // don't overwrite names we could not read
	}
	if st.Names == nil {
		st.Names = map[string]string{}
	}
	change(&st)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(m.statePath(), b)
}

// setLive makes s the live session.
func (m *Manager) setLive(s *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.live = s
	m.open[s.ID] = s
	if err := m.updateState(func(st *sessionState) { st.Last = s.ID }); err != nil {
		slog.Warn("the next start may not continue this capture", "err", err)
	}
}

// Last returns the capture to continue on startup: the one recorded to most recently, else the
// newest recorded (not imported) file, else "".
func (m *Manager) Last() string {
	if st, err := m.loadState(); err == nil && validName(st.Last) {
		if _, err := os.Stat(filepath.Join(m.dir, st.Last)); err == nil {
			return st.Last
		}
	}
	list, _ := m.List()
	for _, s := range list {
		if strings.HasPrefix(s.ID, "capture-") {
			return s.ID
		}
	}
	return ""
}

// Rename gives a capture a display name; "" removes it. The file keeps its name.
func (m *Manager) Rename(id, name string) error {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > maxSessionName {
		return fmt.Errorf("name is longer than %d characters", maxSessionName)
	}
	if id == "live" {
		s, err := m.Get(id)
		if err != nil {
			return err
		}
		id = s.ID
	}
	if !validName(id) {
		return ErrNotFound
	}
	if _, err := os.Stat(filepath.Join(m.dir, id)); errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.updateState(func(st *sessionState) {
		if name == "" {
			delete(st.Names, id)
		} else {
			st.Names[id] = name
		}
	})
}

// StartLive creates a new live session and returns it with its writer.
func (m *Manager) StartLive() (*Session, *Writer, error) {
	name, w, f, err := m.NewFile("capture")
	if err != nil {
		return nil, nil, err
	}
	// Best effort: a file system without locks can still record to a file nobody else knows about.
	if err := tryLock(f); err != nil {
		slog.Debug("capture lock", "err", err)
	}
	// The session reads through its own handle, so it stays readable after the writer closes.
	s, err := OpenSession(name, filepath.Join(m.dir, name))
	if err != nil {
		w.Close()
		return nil, nil, err
	}
	m.setLive(s)
	return s, w, nil
}

// Resume makes an existing capture live again: new records are appended to it.
func (m *Manager) Resume(id string) (_ *Session, _ *Writer, err error) {
	s, err := m.Get(id)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(s.Path, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	if err := tryLock(f); err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if s.Size() != st.Size() {
		// Another instance may have appended since this session was indexed: index it again,
		// now that the lock keeps others out.
		if s, err = OpenSession(id, s.Path); err != nil {
			return nil, nil, err
		}
		if s.size != st.Size() {
			if !tornTail(f, s.size, st.Size()) {
				s.Close()
				return nil, nil, fmt.Errorf("%s is damaged at byte %d; it can be read up to there but not resumed", id, s.size)
			}
			if err := f.Truncate(s.size); err != nil { // half a record, left by a crash
				s.Close()
				return nil, nil, err
			}
		}
	}
	w, err := appendWriter(f, s.flags, s.Size())
	if err != nil {
		return nil, nil, err
	}
	m.setLive(s)
	return s, w, nil
}

// tornTail reports whether the bytes from off to size are one record cut short, as a crash leaves it.
// Anything else is damage inside the file, and what follows it may be worth recovering.
func tornTail(f io.ReaderAt, off, size int64) bool {
	rest := size - off
	if rest < recHeaderSize {
		return true
	}
	var h [4]byte
	if _, err := f.ReadAt(h[:], off); err != nil {
		return false
	}
	total := int64(binary.LittleEndian.Uint32(h[:]))
	return total >= recHeaderSize-4 && total <= maxRecordSize && 4+total > rest
}

// maxID returns the highest exchange ID used in the file, including frames whose exchange is missing.
func (s *Session) maxID() (n uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for id := range s.idx {
		n = max(n, id)
	}
	for id := range s.frameRecs {
		n = max(n, id)
	}
	return n
}

// empty reports whether nothing was recorded.
func (s *Session) empty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.list) == 0 && len(s.frameRecs) == 0
}
