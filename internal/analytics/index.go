package analytics

import (
	"bytes"
	"encoding/gob"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

// factsVersion changes whenever extraction finds something new or different, so that saved
// indexes are rebuilt.
const factsVersion = 3

// maxPairs bounds the distinct body parameters kept per request.
const maxPairs = 5000

// Pair is a body parameter seen N times in one request.
type Pair struct {
	K, V string
	N    int
}

// Hit is a technology one exchange reveals.
type Hit struct {
	Cat, Name, Ver, Evidence string
	Implied                  bool
}

// Facts is everything analytics needs from an exchange's headers and bodies. Reading and searching
// bodies is the slow part of a report, so it happens once per exchange.
// shortcut: facts stay in memory (a few KB per exchange), move them to disk if captures reach millions of exchanges.
type Facts struct {
	ID     uint64
	Params []Pair
	Tech   []Hit
	// The identity provider or third-party service requested, and the host[:port] of the page that called it.
	SvcCat, Svc, App string
	Refs             []Ref
}

func extract(ex *capture.Exchange) *Facts {
	f := &Facts{ID: ex.ID, Refs: extractRefs(ex)}
	at := map[[2]string]int{}
	BodyParams(&ex.Request.Message, func(k, v string) {
		// Clone: a substring would keep the whole body in memory.
		key := [2]string{strings.Clone(k), strings.Clone(clip(v))}
		if i, ok := at[key]; ok {
			f.Params[i].N++
		} else if len(at) < maxPairs {
			at[key] = len(f.Params)
			f.Params = append(f.Params, Pair{key[0], key[1], 1})
		}
	})
	hits, svc, app := techHits(ex)
	f.Tech, f.SvcCat, f.Svc, f.App = hits, svc.cat, svc.name, app
	return f
}

// Index holds the facts of one session and fills itself in the background.
type Index struct {
	path string // sidecar; "" keeps the index in memory only

	mu     sync.RWMutex
	facts  map[uint64]*Facts
	checks map[string]Check
	next   int // session entries before this one are indexed
	dirty  bool
	done   chan struct{} // closed when the running worker exits; nil when none runs
	stop   atomic.Bool

	saving sync.Mutex // held while the sidecar is written or removed
}

type indexFile struct {
	Version int
	Facts   []Facts
	Checks  map[string]Check
}

func openIndex(path string) *Index {
	ix := &Index{path: path, facts: map[uint64]*Facts{}, checks: map[string]Check{}}
	f, err := os.Open(path)
	if err != nil {
		return ix
	}
	defer f.Close()
	var in indexFile
	zr, err := zstd.NewReader(f)
	if err == nil {
		defer zr.Close()
		err = gob.NewDecoder(zr).Decode(&in)
	}
	if err != nil {
		slog.Warn("analytics index will be rebuilt", "file", path, "err", err)
		return ix
	}
	if in.Checks != nil {
		ix.checks = in.Checks
	}
	if in.Version == factsVersion {
		for i := range in.Facts {
			ix.facts[in.Facts[i].ID] = &in.Facts[i]
		}
	}
	return ix
}

// Save writes the sidecar if anything changed. The sidecar of a deleted session is not written again.
func (ix *Index) Save() {
	ix.saving.Lock()
	defer ix.saving.Unlock()
	if ix.stop.Load() {
		return
	}
	ix.mu.Lock()
	if !ix.dirty || ix.path == "" {
		ix.mu.Unlock()
		return
	}
	out := indexFile{Version: factsVersion, Facts: make([]Facts, 0, len(ix.facts)), Checks: map[string]Check{}}
	for _, f := range ix.facts {
		out.Facts = append(out.Facts, *f)
	}
	for u, c := range ix.checks {
		out.Checks[u] = c
	}
	ix.dirty = false
	ix.mu.Unlock()

	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedFastest))
	err := gob.NewEncoder(zw).Encode(out)
	if err == nil {
		err = zw.Close()
	}
	if err == nil {
		err = store.WriteFileAtomic(ix.path, buf.Bytes())
	}
	if err != nil {
		slog.Warn("saving analytics index", "err", err) // only costs time: it is rebuilt from the capture
	}
}

// Update indexes exchanges added since the last call, in the background. With save, the sidecar is
// written once everything is indexed.
func (ix *Index) Update(sess *store.Session, save bool) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.done != nil || ix.stop.Load() || (ix.next >= sess.Count() && !(save && ix.dirty)) {
		return
	}
	done := make(chan struct{})
	ix.done = done
	go func() {
		for ix.round(sess) {
		}
		if save && !ix.stop.Load() {
			ix.Save()
		}
		ix.mu.Lock()
		ix.done = nil
		ix.mu.Unlock()
		close(done)
	}()
}

// round indexes what sess has now; it returns false when there was nothing to do or it was stopped.
func (ix *Index) round(sess *store.Session) bool {
	ix.mu.Lock()
	fresh := sess.IDsFrom(ix.next)
	todo := make([]uint64, 0, len(fresh))
	for _, id := range fresh {
		if ix.facts[id] == nil {
			todo = append(todo, id)
		}
	}
	ix.mu.Unlock()
	if len(fresh) == 0 {
		return false
	}
	var (
		wg sync.WaitGroup
		n  atomic.Int64
	)
	// Newest first, so a report opened meanwhile shows recent traffic. Half the CPUs: the proxy comes first.
	slices.Reverse(todo)
	for range max(runtime.GOMAXPROCS(0)/2, 1) {
		wg.Go(func() {
			for !ix.stop.Load() {
				i := int(n.Add(1)) - 1
				if i >= len(todo) {
					return
				}
				f := &Facts{ID: todo[i]} // an unreadable record has no facts
				ex, err := sess.Exchange(todo[i])
				if errors.Is(err, os.ErrClosed) {
					ix.stop.Store(true)
					return
				}
				if err == nil {
					f = extract(ex)
				}
				ix.mu.Lock()
				ix.facts[f.ID] = f
				ix.dirty = true
				ix.mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ix.stop.Load() {
		return false
	}
	ix.mu.Lock()
	ix.next += len(fresh)
	ix.mu.Unlock()
	return true
}

// Report aggregates items (see Build). all is every exchange of the session, whatever the filters.
func (ix *Index) Report(items, all []capture.Summary, domain string, inScope func(rawURL string) bool) Report {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return Build(items, all, domain, inScope, ix.facts, ix.checks)
}

// SetCheck records the outcome of requesting a referenced URL.
func (ix *Index) SetCheck(rawURL string, c Check) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.checks[rawURL] = c
	ix.dirty = true
}

// Checked reports whether a referenced URL was requested before.
func (ix *Index) Checked(rawURL string) bool {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	_, ok := ix.checks[rawURL]
	return ok
}

// Indexes holds the index of every session in use.
type Indexes struct {
	mu sync.Mutex
	m  map[string]*Index
}

// Get returns the index of a session, loading its sidecar the first time.
func (x *Indexes) Get(sess *store.Session) *Index {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.m == nil {
		x.m = map[string]*Index{}
	}
	ix := x.m[sess.ID]
	if ix == nil {
		ix = openIndex(store.IndexPath(sess.Path))
		x.m[sess.ID] = ix
	}
	return ix
}

// Drop forgets the index of a deleted session and removes its sidecar.
func (x *Indexes) Drop(id, path string) {
	x.mu.Lock()
	ix := x.m[id]
	delete(x.m, id)
	x.mu.Unlock()
	if ix != nil {
		ix.stop.Store(true)
		ix.mu.RLock()
		done := ix.done
		ix.mu.RUnlock()
		if done != nil {
			<-done
		}
		ix.saving.Lock()
		defer ix.saving.Unlock()
	}
	os.Remove(path)
}
