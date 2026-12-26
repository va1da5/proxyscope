package artifacts

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

const (
	textVersion = 2   // changes with text and what counts as secret, so that captures are read again
	maxPerFind  = 500 // values kept per pattern; the ones not seen for longest go first
	maxSeen     = 10  // names and hosts kept per value
	batch       = 64
)

// Who recorded an item that no pattern found.
const (
	ByUser = "You"
	ByAI   = "AI"
)

// Item is one value. Its ID never changes, so chats and notes can refer to it.
type Item struct {
	ID     int      `json:"id"`
	Kind   string   `json:"kind"`
	Value  string   `json:"value"`
	Names  []string `json:"names,omitempty"` // of the fields it was found in
	Hosts  []string `json:"hosts,omitempty"` // see Host
	By     string   `json:"by"`              // pattern name, ByUser or ByAI
	Manual bool     `json:"manual,omitempty"`
	Secret bool     `json:"secret,omitempty"`
	Last   uint64   `json:"last,omitempty"` // exchange ID
	Count  int      `json:"count"`          // exchanges it was seen in
	Gone   bool     `json:"gone,omitempty"` // removed by the user: not found again
}

type file struct {
	Version int     `json:"version"`
	Key     string  `json:"key"`  // the patterns that were used
	Next    int     `json:"next"` // session entries before this one were searched
	LastID  int     `json:"lastId"`
	Items   []*Item `json:"items"`
}

// Set holds the artifacts of one session and searches new traffic in the background.
type Set struct {
	path string

	mu       sync.Mutex
	f        file
	at       map[[2]string]*Item // by kind and value
	key      string              // of patterns
	patterns []compiled
	dirty    bool
	running  chan struct{} // closed when the search ends; nil when none runs
	gone     bool          // the session was deleted
}

func open(path string) (*Set, error) {
	x := &Set{path: path, at: map[[2]string]*Item{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return x, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &x.f)
	}
	if err != nil {
		return nil, fmt.Errorf("artifacts: %w", err)
	}
	for _, it := range x.f.Items {
		x.at[[2]string{it.Kind, it.Value}] = it
	}
	return x, nil
}

// Update searches what was captured since the last call, or everything after the patterns changed.
// With save the position is written too, not only new artifacts.
func (x *Set) Update(sess *store.Session, patterns []Pattern, save bool) {
	b, _ := json.Marshal(patterns)
	key := fmt.Sprintf("%d %s", textVersion, b)
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.gone {
		return
	}
	if key != x.key {
		x.key, x.patterns = key, compile(patterns)
	}
	if x.running != nil || x.f.Key == key && x.f.Next >= sess.Count() && !(save && x.dirty) {
		return
	}
	done := make(chan struct{})
	x.running = done
	go func() {
		added := false
		for x.round(sess, &added) {
		}
		x.mu.Lock()
		if added || save {
			x.save()
		}
		x.running = nil
		x.mu.Unlock()
		close(done)
	}()
}

// round searches what sess has now. It returns false when there was nothing left or the session is closed.
func (x *Set) round(sess *store.Session, added *bool) bool {
	x.mu.Lock()
	key, patterns := x.key, x.patterns
	if x.f.Key != key {
		x.f.Key, x.f.Next, x.dirty = key, 0, true
		for _, it := range x.f.Items {
			it.Count = 0
		}
	}
	ids := sess.IDsFrom(x.f.Next)
	if len(ids) == 0 {
		// What no pattern finds any more goes; Gone ones stay known, so that they don't come back.
		x.f.Items = slices.DeleteFunc(x.f.Items, func(it *Item) bool {
			stale := it.Count == 0 && !it.Manual && !it.Gone
			if stale {
				delete(x.at, [2]string{it.Kind, it.Value})
				x.dirty, *added = true, true
			}
			return stale
		})
		x.mu.Unlock()
		return false
	}
	x.mu.Unlock()

	for part := range slices.Chunk(ids, batch) {
		found := make([][]hit, len(part))
		hosts := make([]string, len(part))
		closed := false
		var wg sync.WaitGroup
		var mu sync.Mutex
		next := 0
		for range max(runtime.GOMAXPROCS(0)/2, 1) { // half the CPUs: the proxy comes first
			wg.Go(func() {
				for {
					mu.Lock()
					i := next
					next++
					mu.Unlock()
					if i >= len(part) {
						return
					}
					ex, err := sess.Exchange(part[i])
					if errors.Is(err, os.ErrClosed) {
						mu.Lock()
						closed = true
						mu.Unlock()
						return
					}
					if err == nil && ex.Kind != capture.KindTunnel {
						hosts[i], found[i] = Host(ex.Request.URL), find(ex, patterns)
					}
				}
			})
		}
		wg.Wait()
		x.mu.Lock()
		if x.gone || closed {
			x.mu.Unlock()
			return false
		}
		if x.key != key { // the patterns changed meanwhile
			x.mu.Unlock()
			return true
		}
		for i, hits := range found {
			for _, h := range hits {
				if x.put(h, part[i], hosts[i]) {
					*added = true
				}
			}
		}
		x.f.Next += len(part)
		x.dirty = true
		x.mu.Unlock()
	}
	return true
}

// put records a hit and reports whether the value is new. The caller holds mu.
func (x *Set) put(h hit, id uint64, host string) bool {
	it := x.at[[2]string{h.kind, h.value}]
	fresh := it == nil
	if fresh {
		x.makeRoom(h.by)
		it = x.add(h)
	}
	if it.Count == 0 && !it.Manual {
		it.By = h.by
	}
	if it.Last != id || it.Count == 0 {
		it.Count++
	}
	it.Last, it.Secret = id, it.Secret || h.secret
	it.seen(h.name, host)
	return fresh
}

func (x *Set) add(h hit) *Item {
	x.f.LastID++
	it := &Item{ID: x.f.LastID, Kind: h.kind, Value: h.value, By: h.by, Secret: h.secret}
	x.f.Items = append(x.f.Items, it)
	x.at[[2]string{h.kind, h.value}] = it
	return it
}

func (it *Item) seen(name, host string) {
	if name != "" && len(it.Names) < maxSeen && !slices.Contains(it.Names, name) {
		it.Names = append(it.Names, name)
	}
	if host != "" && len(it.Hosts) < maxSeen && !slices.Contains(it.Hosts, host) {
		it.Hosts = append(it.Hosts, host)
	}
}

func (x *Set) makeRoom(by string) {
	n, old := 0, -1
	for i, it := range x.f.Items {
		if it.By == by && !it.Manual && !it.Gone {
			if n++; old < 0 || it.Last < x.f.Items[old].Last {
				old = i
			}
		}
	}
	if n >= maxPerFind {
		it := x.f.Items[old]
		delete(x.at, [2]string{it.Kind, it.Value})
		x.f.Items = slices.Delete(x.f.Items, old, old+1)
	}
}

// Add records a value by hand. from is the exchange it comes from, if any.
func (x *Set) Add(kind, name, value, by string, from uint64, host string) (Item, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !kindRe.MatchString(kind) {
		return Item{}, errBadKind
	}
	if !usable(value) || len(value) > maxValue {
		return Item{}, fmt.Errorf("the value must be one line of 1 to %d characters", maxValue)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	it := x.at[[2]string{kind, value}]
	if it == nil {
		n := 0
		for _, o := range x.f.Items {
			if o.Manual {
				n++
			}
		}
		if n >= maxPerFind {
			return Item{}, fmt.Errorf("there are already %d artifacts added by hand", maxPerFind)
		}
		it = x.add(hit{kind: kind, value: value, by: by, secret: slices.Contains(secretKinds, kind)})
		it.Last = from
	}
	it.Manual, it.Gone, x.dirty = true, false, true
	it.seen(cut(name), host)
	return it.copy(), x.save()
}

// Remove hides an artifact for good, also when a pattern matches it again.
func (x *Set) Remove(id int) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, it := range x.f.Items {
		if it.ID == id {
			it.Gone, x.dirty = true, true
			return x.save()
		}
	}
	return store.ErrNotFound
}

func (it *Item) copy() Item {
	c := *it
	c.Names, c.Hosts = slices.Clone(it.Names), slices.Clone(it.Hosts)
	return c
}

// List returns the artifacts, latest seen first, and how many exchanges of sess are still to be searched.
func (x *Set) List(sess *store.Session) (items []Item, pending int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	items = []Item{}
	for _, it := range x.f.Items {
		if !it.Gone {
			items = append(items, it.copy())
		}
	}
	slices.SortFunc(items, func(a, b Item) int { return cmp.Or(cmp.Compare(b.Last, a.Last), cmp.Compare(b.ID, a.ID)) })
	if x.f.Key != x.key { // the patterns changed and the search has not started yet
		return items, sess.Count()
	}
	return items, max(sess.Count()-x.f.Next, 0)
}

// Get returns one artifact.
func (x *Set) Get(id int) (Item, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, it := range x.f.Items {
		if it.ID == id && !it.Gone {
			return it.copy(), true
		}
	}
	return Item{}, false
}

// Wait waits until the running search ends, but not longer than d.
func (x *Set) Wait(d time.Duration) {
	x.mu.Lock()
	done := x.running
	x.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(d):
		}
	}
}

// Save writes the sidecar if anything changed.
func (x *Set) Save() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.save()
}

// save writes the sidecar. The caller holds mu.
func (x *Set) save() error {
	if x.gone || !x.dirty || len(x.f.Items) == 0 && x.f.LastID == 0 {
		return nil
	}
	x.f.Version = 1
	b, err := json.Marshal(x.f)
	if err == nil {
		err = store.WriteFileAtomic(x.path, b)
	}
	if err != nil {
		slog.Warn("saving artifacts", "err", err)
		return err
	}
	x.dirty = false
	return nil
}

// Sets holds the artifacts of every session in use.
type Sets struct {
	mu sync.Mutex
	m  map[string]*Set
}

// Get returns the artifacts of a session, loading its sidecar the first time.
func (s *Sets) Get(sess *store.Session) (*Set, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[sess.ID]
	if x == nil {
		var err error
		if x, err = open(store.ArtifactsPath(sess.Path)); err != nil {
			return nil, err // not replaced: it may hold values added by hand
		}
		if s.m == nil {
			s.m = map[string]*Set{}
		}
		s.m[sess.ID] = x
	}
	return x, nil
}

// Drop forgets the artifacts of a deleted session and removes its sidecar.
func (s *Sets) Drop(id, path string) {
	s.mu.Lock()
	x := s.m[id]
	delete(s.m, id)
	s.mu.Unlock()
	if x != nil {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.gone = true
	}
	os.Remove(path)
}

// Host is the host[:port] of a URL, after "http://" if the connection is not encrypted.
func Host(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	if s := strings.ToLower(u.Scheme); s == "http" || s == "ws" {
		return "http://" + host
	}
	return host
}
