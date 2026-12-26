package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/analytics"
	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/security"
	"proxyscope/internal/store"
)

// IndexLive keeps the live session's analytics index and artifacts up to date until ctx ends, then saves them.
func (s *Server) IndexLive(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var cur *store.Session
	for {
		if live := s.Mgr.Live(); live != nil {
			if cur != nil && cur != live {
				s.indexes.Get(cur).Update(cur, true) // recording moved on: finish and save the previous one
				s.artifacts(cur, true)
			}
			cur = live
			s.indexes.Get(cur).Update(cur, false)
			s.artifacts(cur, false)
		}
		select {
		case <-ctx.Done():
			if cur != nil {
				s.indexes.Get(cur).Save()
				if x, err := s.finds.Get(cur); err == nil {
					x.Save()
				}
			}
			return
		case <-tick.C:
		}
	}
}

type analyticsReport struct {
	analytics.Report
	Check linkCheck `json:"check"`
	// LinkHosts are where a link check would send requests.
	LinkHosts []linkHost `json:"linkHosts"`
}

// linkHost counts the URLs of one host that a check would request.
type linkHost struct {
	Name string `json:"name"`
	New  int    `json:"new"`
	All  int    `json:"all"` // when checking again
}

// report builds the analytics of sess. It never waits for indexing: Pending tells what is missing.
func (s *Server) report(sess *store.Session, f store.Filter, domain string) analytics.Report {
	ix := s.indexes.Get(sess)
	ix.Update(sess, sess != s.Mgr.Live())
	var inScope func(string) bool
	if s.Rules.ScopeActive() {
		inScope = func(u string) bool { return s.Rules.SummaryInScope("http", u) }
	}
	return ix.Report(sess.List(f), sess.List(store.Filter{}), domain, inScope)
}

func (s *Server) analytics(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	f, ok := s.parseFilter(w, r)
	if !ok {
		return
	}
	check := s.links.get(sess.ID) // before the report, or old results could be returned as finished
	rep := s.report(sess, f, r.URL.Query().Get("domain"))
	_, hosts, _ := s.linkPlan(sess, rep.Links, false)
	writeJSON(w, http.StatusOK, analyticsReport{rep, check, hosts})
}

const (
	linkWorkers    = 4
	linkInterval   = 100 * time.Millisecond // between requests, over all hosts
	linkTimeoutMs  = 10000
	maxLinksPerRun = 5000
)

// linkCheck is the state of a session's link check.
type linkCheck struct {
	Running bool   `json:"running"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Skipped int    `json:"skipped"` // look like they change data (/logout, /delete…), never requested
	Unclear int    `json:"unclear"` // answered 429 or 5xx, which says nothing about the link
	Error   string `json:"error,omitempty"`
	cancel  context.CancelFunc
}

type linkChecks struct {
	mu sync.Mutex
	m  map[string]*linkCheck
}

func (l *linkChecks) get(sid string) linkCheck {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c := l.m[sid]; c != nil {
		return *c
	}
	return linkCheck{}
}

func (l *linkChecks) stop(sid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c := l.m[sid]; c != nil {
		c.cancel()
	}
}

// checkLinks starts (or with action "stop" ends) requesting the referenced URLs the capture doesn't
// contain. No captured credentials are sent, and redirects are not followed.
func (s *Server) checkLinks(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	switch r.PathValue("action") {
	case "stop":
		s.links.stop(sess.ID)
	case "check":
		f, ok := s.parseFilter(w, r)
		if !ok {
			return
		}
		if err := s.startLinkCheck(sess, f, r.URL.Query().Get("domain"), r.URL.Query().Get("recheck") == "1"); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
	default:
		writeErr(w, store.ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, s.links.get(sess.ID))
}

// linkPlan returns what a check would request, the same per host, and how many URLs it leaves out
// because requesting them may change data.
func (s *Server) linkPlan(sess *store.Session, links analytics.Links, recheck bool) (urls []string, hosts []linkHost, skipped int) {
	ix := s.indexes.Get(sess)
	hosts = []linkHost{}
	at := map[string]int{}
	for _, raw := range links.URLs() {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		checked := ix.Checked(raw)
		if security.Destructive(u) {
			if !checked {
				skipped++
			}
			continue
		}
		i, ok := at[u.Host]
		if !ok {
			i = len(hosts)
			at[u.Host] = i
			hosts = append(hosts, linkHost{Name: u.Host})
		}
		hosts[i].All++
		if !checked {
			hosts[i].New++
		}
		if (recheck || !checked) && len(urls) < maxLinksPerRun {
			urls = append(urls, raw)
		}
	}
	return urls, hosts, skipped
}

func (s *Server) startLinkCheck(sess *store.Session, f store.Filter, domain string, recheck bool) error {
	ix := s.indexes.Get(sess)
	ctx, cancel := context.WithCancel(context.Background())
	urls, _, skipped := s.linkPlan(sess, s.report(sess, f, domain).Links, recheck)
	job := &linkCheck{Running: true, Total: len(urls), Skipped: skipped, cancel: cancel}

	s.links.mu.Lock()
	defer s.links.mu.Unlock()
	if c := s.links.m[sess.ID]; c != nil && c.Running {
		cancel()
		return errors.New("links are already being checked")
	}
	if s.links.m == nil {
		s.links.m = map[string]*linkCheck{}
	}
	s.links.m[sess.ID] = job
	go func() {
		defer cancel()
		s.runLinkCheck(ctx, ix, job, urls)
		ix.Save() // also while recording: checking again after a crash would take minutes
	}()
	return nil
}

func (s *Server) runLinkCheck(ctx context.Context, ix *analytics.Index, job *linkCheck, urls []string) {
	tick := time.NewTicker(linkInterval)
	defer tick.Stop()
	send := func(method, u string) (repeater.Result, bool) {
		select {
		case <-ctx.Done():
			return repeater.Result{}, false
		case <-tick.C:
		}
		res := s.Repeater.Send(ctx, repeater.Request{Method: method, URL: u, TimeoutMs: linkTimeoutMs})
		return res, ctx.Err() == nil
	}
	jobs := make(chan string)
	failed := map[string]analytics.Check{} // guarded by links.mu
	answered := false
	var wg sync.WaitGroup
	for range linkWorkers {
		wg.Go(func() {
			for u := range jobs {
				res, ok := send("HEAD", u)
				if ok && (res.Error != "" || res.Status >= 400) { // some servers only answer GET properly
					res, ok = send("GET", u)
				}
				if !ok {
					continue
				}
				s.links.mu.Lock()
				job.Done++
				switch {
				case res.Status == 0:
					failed[u] = analytics.Check{Err: res.Error}
				case res.Status == 429 || res.Status >= 500:
					answered = true
					job.Unclear++
				default:
					answered = true
					ix.SetCheck(u, analytics.Check{Status: res.Status,
						HTML: strings.Contains(strings.ToLower(capture.Get(res.Headers, "Content-Type")), "html")})
				}
				s.links.mu.Unlock()
			}
		})
	}
feed:
	for _, u := range urls {
		select {
		case jobs <- u:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	s.links.mu.Lock()
	defer s.links.mu.Unlock()
	job.Running = false
	for u, c := range failed {
		if !answered && len(failed) > 1 {
			job.Error = "no link got an answer, so nothing was marked as broken; is this computer online? (" + c.Err + ")"
			break
		}
		ix.SetCheck(u, c)
	}
}
