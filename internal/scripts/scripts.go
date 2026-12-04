// Package scripts stores named repeater scripts (opaque JSON documents
// owned by the GUI) in the data directory.
package scripts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MaxSize bounds a stored script document.
const MaxSize = 8 << 20

var (
	// ErrNotFound is returned for unknown scripts.
	ErrNotFound = errors.New("script not found")
	// ErrInvalidName is returned for names that are not allowed.
	ErrInvalidName = errors.New("invalid script name (use letters, digits, spaces, '.', '_' or '-', up to 100 characters)")

	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$`)
)

// Info describes a stored script.
type Info struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
}

// Store keeps scripts as <dir>/<name>.json.
type Store struct{ dir string }

// New creates the directory if needed.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func (s *Store) path(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !nameRE.MatchString(name) || strings.Contains(name, "..") {
		return "", ErrInvalidName
	}
	return filepath.Join(s.dir, name+".json"), nil
}

// Dir returns the directory scripts are stored in.
func (s *Store) Dir() string { return s.dir }

// List returns stored scripts, most recently modified first.
func (s *Store) List() ([]Info, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := []Info{}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || !nameRE.MatchString(name) {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, Info{Name: name, Size: fi.Size(), Modified: fi.ModTime().UnixMilli()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified > out[j].Modified })
	return out, nil
}

// Get returns a script document.
func (s *Store) Get(name string) (json.RawMessage, error) {
	p, err := s.path(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

// Put validates and stores a script document atomically.
func (s *Store) Put(name string, doc json.RawMessage) (Info, error) {
	p, err := s.path(name)
	if err != nil {
		return Info{}, err
	}
	if len(doc) > MaxSize {
		return Info{}, errors.New("script too large")
	}
	if !json.Valid(doc) {
		return Info{}, errors.New("script must be valid JSON")
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, doc, 0o600); err != nil {
		return Info{}, err
	}
	if err := os.Rename(tmp, p); err != nil {
		return Info{}, err
	}
	return Info{Name: strings.TrimSpace(name), Size: int64(len(doc)), Modified: time.Now().UnixMilli()}, nil
}

// Delete removes a script.
func (s *Store) Delete(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else {
		return err
	}
}
