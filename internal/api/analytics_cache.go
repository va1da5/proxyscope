package api

import (
	"context"
	"errors"
	"sync"
	"time"

	"proxyscope/internal/analytics"
)

const maxCachedReports = 16

// reportCache holds analytics reports of sessions that no longer change (not live).
// A build runs detached from the request, so leaving the tab mid-scan doesn't waste it:
// coming back joins the running build or gets the finished report.
type reportCache struct {
	mu sync.Mutex
	m  map[string]*reportEntry
}

type reportEntry struct {
	sid     string
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	ok      bool // finished without being cancelled
	r       analytics.Report
	used    time.Time
}

var errBuildCancelled = errors.New("analytics build was cancelled")

// get returns the cached report for key, or builds it. cached reports whether it was already finished.
func (c *reportCache) get(ctx context.Context, sid, key string, build func(context.Context) analytics.Report) (r analytics.Report, cached bool, err error) {
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]*reportEntry{}
	}
	e := c.m[key]
	if e != nil && e.ok {
		e.used = time.Now()
		c.mu.Unlock()
		return e.r, true, nil
	}
	if e == nil {
		// A new key for this session (other filters, scope or limit) supersedes builds nobody waits for.
		for k, o := range c.m {
			if o.sid == sid && !o.ok && o.waiters == 0 {
				o.cancel()
				delete(c.m, k)
			}
		}
		bctx, cancel := context.WithCancel(context.Background())
		e = &reportEntry{sid: sid, done: make(chan struct{}), cancel: cancel}
		c.m[key] = e
		go func() {
			r := build(bctx)
			c.mu.Lock()
			e.r, e.ok, e.used = r, bctx.Err() == nil, time.Now()
			if !e.ok && c.m[key] == e {
				delete(c.m, key)
			}
			c.evict()
			c.mu.Unlock()
			cancel()
			close(e.done)
		}()
	}
	e.waiters++
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		e.waiters--
		c.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return analytics.Report{}, false, ctx.Err()
	case <-e.done:
		if !e.ok {
			return analytics.Report{}, false, errBuildCancelled
		}
		return e.r, false, nil
	}
}

// evict drops the least recently used finished reports beyond maxCachedReports. Caller holds mu.
func (c *reportCache) evict() {
	for {
		n, oldest := 0, ""
		for k, e := range c.m {
			if !e.ok {
				continue
			}
			n++
			if oldest == "" || e.used.Before(c.m[oldest].used) {
				oldest = k
			}
		}
		if n <= maxCachedReports {
			return
		}
		delete(c.m, oldest)
	}
}

// forget drops one report so the next request rebuilds it.
func (c *reportCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.m[key]; e != nil && e.ok {
		delete(c.m, key)
	}
}

// invalidate forgets every report of a session (its marks changed or it was deleted).
func (c *reportCache) invalidate(sid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.m {
		if e.sid == sid {
			if !e.ok && e.waiters == 0 {
				e.cancel()
			}
			delete(c.m, k)
		}
	}
}
