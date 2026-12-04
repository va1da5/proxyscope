package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/capture"
)

// Session is an indexed capture file. Summaries live in memory; full
// exchanges are read from disk on demand.
type Session struct {
	ID      string
	Path    string
	Live    bool
	Created time.Time

	f     *os.File
	flags uint16

	mu        sync.RWMutex
	list      []capture.Summary
	idx       map[uint64]int
	offsets   map[uint64]int64
	frameRecs map[uint64][]int64
	size      int64

	marks    map[uint64]Mark // guarded by mu
	marksMu  sync.Mutex      // serializes mark writers
	marksErr error           // sidecar could not be read; writes are refused
}

func newSession(id, path string, f *os.File, flags uint16, live bool) *Session {
	return &Session{
		ID: id, Path: path, Live: live, Created: time.Now(),
		f: f, flags: flags,
		idx: map[uint64]int{}, offsets: map[uint64]int64{}, frameRecs: map[uint64][]int64{},
		marks: map[uint64]Mark{},
	}
}

// OpenSession opens and indexes an existing capture file read-only.
func OpenSession(id, path string) (*Session, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	s := newSession(id, path, f, 0, false)
	if st, err := f.Stat(); err == nil {
		s.Created = st.ModTime()
	}
	flags, end, err := Scan(f, func(m RecordMeta, sum []byte) error {
		switch m.Type {
		case RecExchange:
			su, err := capture.UnmarshalSummary(sum)
			if err == nil {
				s.addExchange(su, m.Offset)
			}
		case RecFrameBatch:
			id, n, err := capture.UnmarshalFrameBatchSummary(sum)
			if err == nil {
				s.addFrames(id, n, m.Offset)
			}
		}
		return nil
	})
	if err != nil {
		f.Close()
		return nil, err
	}
	s.flags = flags
	s.size = end
	if marks, err := loadMarks(MarksPath(path)); err != nil {
		s.marksErr = err
	} else {
		s.marks = marks
	}
	return s, nil
}

// caller must hold mu (or be the only user, during open).
func (s *Session) addExchange(su capture.Summary, off int64) {
	if i, ok := s.idx[su.ID]; ok { // later record supersedes earlier one
		su.Frames = s.list[i].Frames
		s.list[i] = su
	} else {
		s.idx[su.ID] = len(s.list)
		s.list = append(s.list, su)
	}
	s.offsets[su.ID] = off
}

func (s *Session) addFrames(id uint64, n int, off int64) {
	s.frameRecs[id] = append(s.frameRecs[id], off)
	if i, ok := s.idx[id]; ok {
		s.list[i].Frames += n
	}
}

type pendingRec struct {
	typ     uint8
	off     int64
	summary capture.Summary
	frameID uint64
	frames  int
}

// apply publishes flushed records to the in-memory index. It returns the
// summaries that changed so they can be broadcast.
func (s *Session) apply(recs []pendingRec, size int64) (changed []capture.Summary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[uint64]bool{}
	for _, r := range recs {
		switch r.typ {
		case RecExchange:
			s.addExchange(r.summary, r.off)
			seen[r.summary.ID] = true
		case RecFrameBatch:
			s.addFrames(r.frameID, r.frames, r.off)
			seen[r.frameID] = true
		}
	}
	for _, r := range recs {
		id := r.summary.ID
		if r.typ == RecFrameBatch {
			id = r.frameID
		}
		if seen[id] {
			if i, ok := s.idx[id]; ok {
				changed = append(changed, s.decorate(s.list[i]))
			}
			delete(seen, id)
		}
	}
	s.size = size
	return changed
}

// Count returns the number of exchanges.
func (s *Session) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.list)
}

// Size returns the indexed file size in bytes.
func (s *Session) Size() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.size
}

// Filter selects exchanges.
type Filter struct {
	Text   string // substring of URL or tags (case-insensitive), or a regexp when Regex is set
	Regex  bool   // Text is a case-insensitive RE2 regular expression
	Method string
	Status string // "2xx".."5xx", "error"
	Host   string // substring of host
	Type   string // substring of content type, or "websocket"/"tunnel"
	Body   bool   // also match Text against decoded bodies
	// Highlight keeps only marked exchanges: "any", or a comma-separated
	// list of colors. Empty means no highlight filtering.
	Highlight string
	After     uint64 // only IDs greater than this
	Limit     int
	// InScope, when set, keeps only exchanges it accepts (kind, URL).
	InScope func(kind, url string) bool

	re    *regexp.Regexp // compiled Text when Regex
	lower string         // lower-cased Text otherwise
}

// Compile prepares Text for matching; it fails only for an invalid regular expression.
func (f *Filter) Compile() error {
	f.re, f.lower = nil, strings.ToLower(f.Text)
	if f.Regex && f.Text != "" {
		if _, err := regexp.Compile(f.Text); err != nil {
			return err // reported against the user's text, without the (?i) prefix
		}
		f.re = regexp.MustCompile("(?i)" + f.Text)
	}
	return nil
}

func (f *Filter) matchText(s string) bool {
	if f.re != nil {
		return f.re.MatchString(s)
	}
	return strings.Contains(strings.ToLower(s), f.lower)
}

func (f *Filter) matchBytes(b []byte) bool {
	if f.re != nil {
		return f.re.Match(b)
	}
	return bytes.Contains(bytes.ToLower(b), []byte(f.lower))
}

func (f *Filter) matchHighlight(color string) bool {
	switch f.Highlight {
	case "":
		return true
	case "any":
		return color != ""
	}
	if color == "" {
		return false
	}
	for _, c := range strings.Split(f.Highlight, ",") {
		if strings.TrimSpace(c) == color {
			return true
		}
	}
	return false
}

// matchSummary expects s to be decorated with its mark.
func (f *Filter) matchSummary(s *capture.Summary) (ok bool, textMatched bool) {
	if f.After > 0 && s.ID <= f.After {
		return false, false
	}
	if !f.matchHighlight(s.Highlight) {
		return false, false
	}
	if f.InScope != nil && !f.InScope(s.Kind, s.URL) {
		return false, false
	}
	if f.Method != "" && !strings.EqualFold(f.Method, s.Method) {
		return false, false
	}
	if f.Host != "" && !strings.Contains(strings.ToLower(s.Host), strings.ToLower(f.Host)) {
		return false, false
	}
	switch f.Status {
	case "":
	case "error":
		if s.Error == "" {
			return false, false
		}
	case "1xx", "2xx", "3xx", "4xx", "5xx":
		if s.Status/100 != int(f.Status[0]-'0') {
			return false, false
		}
	}
	if f.Type != "" {
		t := strings.ToLower(f.Type)
		if t != s.Kind && !strings.Contains(strings.ToLower(s.ContentType), t) {
			return false, false
		}
	}
	if f.Text == "" {
		return true, true
	}
	if f.matchText(s.URL) {
		return true, true
	}
	for _, t := range s.Tags {
		if f.matchText(t) {
			return true, true
		}
	}
	if s.Note != "" && f.matchText(s.Note) {
		return true, true
	}
	return true, false
}

// List returns summaries matching f, in capture order. An invalid regex matches nothing
// (callers that report errors use Filter.Compile first).
func (s *Session) List(f Filter) []capture.Summary {
	if f.Compile() != nil {
		return []capture.Summary{}
	}
	type cand struct {
		su       capture.Summary
		needBody bool
	}
	var cands []cand
	s.mu.RLock()
	for i := range s.list {
		su := s.decorate(s.list[i])
		ok, tm := f.matchSummary(&su)
		if !ok || (!tm && !f.Body) {
			continue
		}
		cands = append(cands, cand{su, !tm})
		if f.Limit > 0 && !f.Body && len(cands) >= f.Limit {
			break
		}
	}
	s.mu.RUnlock()

	out := make([]capture.Summary, 0, len(cands))
	for _, c := range cands {
		if c.needBody && !s.bodyContains(c.su.ID, &f) {
			continue
		}
		out = append(out, c.su)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out
}

func (s *Session) bodyContains(id uint64, f *Filter) bool {
	ex, err := s.Exchange(id)
	if err != nil {
		return false
	}
	check := func(m *capture.Message) bool {
		b, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding"))
		if err != nil {
			b = m.Body
		}
		return f.matchBytes(b)
	}
	if check(&ex.Request.Message) || (ex.HasResponse && check(&ex.Response.Message)) {
		return true
	}
	for _, h := range append(ex.Request.Headers, ex.Response.Headers...) {
		if f.matchText(h.Value) {
			return true
		}
	}
	return false
}

// ErrNotFound is returned for unknown exchange IDs.
var ErrNotFound = errors.New("not found")

// Exchange loads the full exchange from disk.
func (s *Session) Exchange(id uint64) (*capture.Exchange, error) {
	s.mu.RLock()
	off, ok := s.offsets[id]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	typ, payload, err := ReadRecord(s.f, s.flags, off)
	if err != nil {
		return nil, err
	}
	if typ != RecExchange {
		return nil, fmt.Errorf("unexpected record type %d", typ)
	}
	return capture.UnmarshalExchange(payload)
}

// Frames loads all WebSocket frames for an exchange.
func (s *Session) Frames(id uint64) ([]capture.Frame, error) {
	s.mu.RLock()
	offs := append([]int64(nil), s.frameRecs[id]...)
	s.mu.RUnlock()
	var out []capture.Frame
	for _, off := range offs {
		_, payload, err := ReadRecord(s.f, s.flags, off)
		if err != nil {
			return out, err
		}
		_, fs, err := capture.UnmarshalFrames(payload)
		if err != nil {
			return out, err
		}
		out = append(out, fs...)
	}
	return out, nil
}

// Close releases the file handle.
func (s *Session) Close() error { return s.f.Close() }

// SessionInfo describes a capture file.
type SessionInfo struct {
	ID       string `json:"id"`
	Live     bool   `json:"live"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
	Count    int    `json:"count"` // -1 when not indexed yet
}

// Manager owns the capture directory and open sessions.
type Manager struct {
	dir string

	mu   sync.Mutex
	open map[string]*Session
	live *Session
}

// NewManager creates the capture directory if needed.
func NewManager(dir string) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Manager{dir: dir, open: map[string]*Session{}}, nil
}

func (m *Manager) Dir() string { return m.dir }

func validName(id string) bool {
	return id != "" && !strings.ContainsAny(id, `/\`) && !strings.HasPrefix(id, ".") && strings.HasSuffix(id, ".pxc")
}

// NewFile creates a fresh capture file with a timestamped name.
func (m *Manager) NewFile(prefix string) (string, *Writer, *os.File, error) {
	base := prefix + "-" + time.Now().Format("20060102-150405")
	for i := 0; ; i++ {
		name := base + ".pxc"
		if i > 0 {
			name = fmt.Sprintf("%s-%d.pxc", base, i)
		}
		w, f, err := CreateFile(filepath.Join(m.dir, name))
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return name, w, f, err
	}
}

// StartLive creates a new live session and returns it with its writer.
func (m *Manager) StartLive() (*Session, *Writer, error) {
	name, w, f, err := m.NewFile("capture")
	if err != nil {
		return nil, nil, err
	}
	s := newSession(name, filepath.Join(m.dir, name), f, flagZstd, true)
	s.size = headerSize
	m.mu.Lock()
	if m.live != nil {
		// Its writer closed the shared file handle; the next Get reopens it read-only.
		delete(m.open, m.live.ID)
	}
	m.live = s
	m.open[name] = s
	m.mu.Unlock()
	return s, w, nil
}

// Live returns the current live session.
func (m *Manager) Live() *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.live
}

// Get returns a session by ID ("live" for the live session).
func (m *Manager) Get(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == "live" {
		if m.live == nil {
			return nil, ErrNotFound
		}
		return m.live, nil
	}
	if s, ok := m.open[id]; ok {
		return s, nil
	}
	if !validName(id) {
		return nil, ErrNotFound
	}
	s, err := OpenSession(id, filepath.Join(m.dir, id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m.open[id] = s
	return s, nil
}

// List enumerates capture files, newest first.
func (m *Manager) List() ([]SessionInfo, error) {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SessionInfo
	for _, e := range entries {
		if e.IsDir() || !validName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		si := SessionInfo{ID: e.Name(), Size: info.Size(), Modified: info.ModTime().UnixMilli(), Count: -1}
		if s, ok := m.open[e.Name()]; ok {
			si.Count = s.Count()
			si.Live = s == m.live
			if si.Live {
				si.Size = s.Size()
			}
		}
		out = append(out, si)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified > out[j].Modified })
	return out, nil
}

// Delete removes a capture file. The live session cannot be deleted.
func (m *Manager) Delete(id string) error {
	if !validName(id) {
		return ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.open[id]; ok {
		if s == m.live {
			return errors.New("cannot delete the live capture")
		}
		s.Close()
		delete(m.open, id)
	}
	path := filepath.Join(m.dir, id)
	if err := os.Remove(path); err != nil {
		return err
	}
	if err := os.Remove(MarksPath(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("capture deleted, but its highlights file could not be removed: %w", err)
	}
	if err := os.Remove(FindingsPath(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("capture deleted, but its findings file could not be removed: %w", err)
	}
	return nil
}

// Close closes all open sessions.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.open {
		if s != m.live {
			s.Close()
		}
	}
}
