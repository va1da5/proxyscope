package security

import (
	"context"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
	"proxyscope/internal/vulndb"
)

// bodyEntry is what the body rules found for one response.
type bodyEntry struct {
	fs      []Finding
	refMeta bool // the page sets its referrer policy in a <meta> tag
}

// bodyCache remembers body-rule results by response, so repeated identical responses (polling,
// reloads) cost a hash instead of the rules. Safe for parallel workers.
type bodyCache struct {
	mu sync.Mutex
	m  map[uint64]bodyEntry
}

func (c *bodyCache) get(k uint64) (bodyEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	return e, ok
}

func (c *bodyCache) put(k uint64, e bodyEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[uint64]bodyEntry{}
	}
	c.m[k] = e
}

// responseKey covers everything the body rules read: request line and body, status, content
// headers and the raw response body.
func responseKey(ex *capture.Exchange) uint64 {
	h := fnv.New64a()
	for _, s := range []string{ex.Request.Method, ex.Request.URL, strconv.Itoa(ex.Response.Status),
		capture.Get(ex.Response.Headers, "Content-Type"), capture.Get(ex.Response.Headers, "Content-Encoding"),
		capture.Get(ex.Response.Headers, "SourceMap") + capture.Get(ex.Response.Headers, "X-SourceMap")} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	h.Write(ex.Request.Body)
	h.Write([]byte{0})
	h.Write(ex.Response.Body)
	return h.Sum64()
}

// shortcut: page markers (generator tags, script names) repeat across a site, so only the first
// 50 distinct HTML pages per host are fingerprinted from their bodies; headers are always read.
const maxFingerprintPages = 50

// scanState is shared by the workers of one passive scan. Which exchanges get the costly body
// fingerprint and retire.js matching is decided up front in capture order, so parallel workers
// give the same result as one, run after run.
type scanState struct {
	rj    *vulndb.Retire
	cache bodyCache

	fingerprint map[uint64]bool // first occurrence of each of a host's first 50 HTML URLs
	retire      map[uint64]bool // first occurrence of each script URL
}

func newScanState(rj *vulndb.Retire, items []capture.Summary) *scanState {
	st := &scanState{rj: rj, fingerprint: map[uint64]bool{}, retire: map[uint64]bool{}}
	pages := map[string]map[string]bool{} // host → HTML URLs picked
	scripts := map[string]bool{}
	for _, su := range items {
		switch ct := mediaType(su.ContentType); {
		case ct == "text/html":
			p := pages[su.Host]
			if p == nil {
				p = map[string]bool{}
				pages[su.Host] = p
			}
			if !p[su.URL] && len(p) < maxFingerprintPages {
				p[su.URL] = true
				st.fingerprint[su.ID] = true
			}
		case strings.Contains(ct, "javascript") || ct == "text/ecmascript" || strings.HasSuffix(su.Path, ".js") ||
			strings.HasSuffix(su.Path, ".mjs") || strings.Contains(su.Path, ".js?"):
			if !scripts[su.URL] {
				scripts[su.URL] = true
				st.retire[su.ID] = true
			}
		}
	}
	return st
}

// process runs the passive rules and component detection on one exchange.
func (st *scanState) process(ex *capture.Exchange) ([]Finding, []Component) {
	fs, _ := check(ex, &st.cache)
	var rj *vulndb.Retire
	if st.retire[ex.ID] { // repeated copies of a script cost ~0.4 s each and add nothing
		rj = st.rj
	}
	fp := ex
	ct := mediaType(capture.Get(ex.Response.Headers, "Content-Type"))
	if ex.HasResponse && (ct == "text/html" && !st.fingerprint[ex.ID] || strings.Contains(ct, "javascript") && !st.retire[ex.ID]) {
		cp := *ex
		cp.Response.Body = nil // headers and cookies only
		fp = &cp
	}
	return fs, detectComponents(fp, rj)
}

// scanItems scans items[from:] with parallel workers. Results are committed in capture order,
// so a resumed scan's Done always marks a finished prefix. wait blocks while paused and fails
// once the scan stops.
func scanItems(ctx context.Context, sess *store.Session, items []capture.Summary, from, workers int, st *scanState,
	wait func(context.Context) error, commit func(i int, ex *capture.Exchange, fs []Finding, cs []Component)) error {
	workers = max(workers, 1)
	window := workers * 4
	type result struct {
		done bool
		ex   *capture.Exchange
		fs   []Finding
		cs   []Component
	}
	for start := from; start < len(items); start += window {
		out := make([]result, min(window, len(items)-start))
		var next atomic.Int64
		var (
			errMu   sync.Mutex
			stopErr error
			wg      sync.WaitGroup
		)
		for range min(workers, len(out)) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					k := int(next.Add(1) - 1)
					if k >= len(out) {
						return
					}
					if err := wait(ctx); err != nil {
						errMu.Lock()
						if stopErr == nil {
							stopErr = err
						}
						errMu.Unlock()
						return
					}
					r := result{done: true}
					if ex, err := sess.Exchange(items[start+k].ID); err == nil {
						r.ex = ex
						r.fs, r.cs = st.process(ex)
					}
					out[k] = r
				}
			}()
		}
		wg.Wait()
		for k := range out {
			if !out[k].done {
				break
			}
			commit(start+k, out[k].ex, out[k].fs, out[k].cs)
		}
		if stopErr != nil {
			return stopErr
		}
	}
	return nil
}
