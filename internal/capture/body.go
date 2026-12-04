package capture

import (
	"io"
	"net/http"
	"sort"
	"sync"
)

func sortedKeys(h http.Header) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// TeeBody wraps a body, streaming it through unchanged while copying up to
// limit bytes into memory. It never blocks the stream on capture.
type TeeBody struct {
	rc    io.ReadCloser
	limit int64

	mu        sync.Mutex
	buf       []byte
	size      int64
	truncated bool

	once   sync.Once
	onDone func(*TeeBody, error)
}

// NewTeeBody wraps rc. onDone (optional) is called exactly once, on EOF,
// read error, or Close, whichever comes first.
func NewTeeBody(rc io.ReadCloser, limit int64, onDone func(*TeeBody, error)) *TeeBody {
	return &TeeBody{rc: rc, limit: limit, onDone: onDone}
}

func (t *TeeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.size += int64(n)
		if room := t.limit - int64(len(t.buf)); room > 0 {
			c := p[:n]
			if int64(len(c)) > room {
				c = c[:room]
				t.truncated = true
			}
			t.buf = append(t.buf, c...)
		} else {
			t.truncated = true
		}
		t.mu.Unlock()
	}
	if err != nil {
		if err == io.EOF {
			t.finish(nil)
		} else {
			t.finish(err)
		}
	}
	return n, err
}

func (t *TeeBody) Close() error {
	err := t.rc.Close()
	t.finish(nil)
	return err
}

func (t *TeeBody) finish(err error) {
	t.once.Do(func() {
		if t.onDone != nil {
			t.onDone(t, err)
		}
	})
}

// Snapshot returns the captured bytes, total size and truncation flag.
func (t *TeeBody) Snapshot() (body []byte, size int64, truncated bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf, t.size, t.truncated
}

// Fill copies the snapshot into m. A TeeBody with limit 0 only counts bytes;
// its message is marked Skipped rather than Truncated.
func (t *TeeBody) Fill(m *Message) {
	m.Body, m.BodySize, m.Truncated = t.Snapshot()
	if t.limit == 0 {
		m.Body, m.Truncated, m.Skipped = nil, false, true
	}
}
