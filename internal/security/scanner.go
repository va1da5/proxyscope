package security

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
	"proxyscope/internal/vulndb"
)

// Scan states.
const (
	StateIdle    = "idle"    // never scanned, or stopped part-way
	StateRunning = "running" // scanning
	StatePaused  = "paused"
	StateDone    = "done" // every exchange present at start was scanned
	// StateMatching: the exchanges are scanned and components are being looked up in vulnerability data.
	StateMatching = "matching"
)

const checkpointEvery = time.Second

// ScanAll scans every exchange of sess not yet in r with the given number of workers, then
// matches components against db (nil: no matching). This is the CLI path: no pause, no checkpoints.
func ScanAll(ctx context.Context, sess *store.Session, r *Result, db *vulndb.DB, workers int) error {
	rj, rwarn, rerr := loadRetire(ctx, db)
	items := sess.List(store.Filter{})
	st := newScanState(rj, items)
	err := scanItems(ctx, sess, items, r.Done, workers, st, func(ctx context.Context) error { return ctx.Err() },
		func(i int, ex *capture.Exchange, fs []Finding, cs []Component) {
			if ex != nil {
				r.Add(ex, fs)
				r.addComponents(ex.ID, cs)
			}
			r.Done = i + 1
		})
	if err != nil {
		return err
	}
	if db != nil {
		m := matchComponents(ctx, db, rj, r.componentList())
		if err := ctx.Err(); err != nil {
			return err
		}
		r.applyMatch(m, rwarn, rerr)
	}
	return nil
}

// NewResult returns an empty result for the current rules.
func NewResult() *Result { return newResult() }

// Scanner runs on-demand scans of sessions, one job per capture file.
type Scanner struct {
	// Vuln is the vulnerability data used to check detected components; nil turns that off.
	Vuln *vulndb.DB
	// Send and Settings enable active scans (nil: active scanning unavailable).
	Send     SendFunc
	Settings func() Settings

	mu   sync.Mutex
	jobs map[string]*job
}

type job struct {
	path string // capture file; findings go to store.FindingsPath(path)
	db   *vulndb.DB

	mu      sync.Mutex
	cond    *sync.Cond
	state   string
	stop    bool
	cancel  context.CancelFunc // interrupts vulnerability lookups
	done    chan struct{}      // closed when the running goroutine exits; nil when none ran
	res     *Result
	err     string
	mode    string // "passive" or "active"
	workers int    // parallel workers of the passive scan
	total   int    // active work items of the running active scan
	// cli: a one-shot run (ActiveAll) with nobody to refresh credentials, so expired
	// credentials end it with runErr instead of pausing.
	cli    bool
	runErr error
}

// ActiveAll runs a complete active scan of sess into r without pausing (the CLI path). It is
// the scan job's loop run synchronously, so the CLI and the UI scan exactly the same way.
func ActiveAll(ctx context.Context, sess *store.Session, r *Result, set ActiveSettings, send SendFunc) error {
	j := &job{res: r, state: StateRunning, cli: true}
	j.cond = sync.NewCond(&j.mu)
	p, err := newProber(set, send, j.gate)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	j.cancel = cancel
	j.runActive(ctx, cancel, sess, make(chan struct{}), p, set)
	return j.runErr
}

func (s *Scanner) job(sess *store.Session) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs == nil {
		s.jobs = map[string]*job{}
	}
	if j := s.jobs[sess.ID]; j != nil {
		return j
	}
	j := &job{path: sess.Path, state: StateIdle, res: newResult(), db: s.Vuln}
	j.cond = sync.NewCond(&j.mu)
	if sess.Path != "" {
		if r, err := loadResult(store.FindingsPath(sess.Path)); err != nil {
			j.err = "saved findings could not be read and will be replaced by the next scan: " + err.Error()
		} else if r != nil {
			j.res = r
			if r.Done >= sess.Count() {
				j.state = StateDone
			}
		}
	}
	s.jobs[sess.ID] = j
	return j
}

// Report returns the current findings of sess with settings applied, and the scan state.
func (s *Scanner) Report(sess *store.Session, set Settings) Report {
	j := s.job(sess)
	j.mu.Lock()
	rep := j.res.Report(set)
	state, errMsg := j.state, j.err
	j.mu.Unlock()
	rep.Session, rep.State, rep.Error, rep.Total = sess.ID, state, errMsg, sess.Count()
	j.mu.Lock()
	rep.Mode, rep.ActiveTotal = j.mode, j.total
	j.mu.Unlock()
	// Probe traffic recorded in a live capture isn't the user's: the passive scan skips it, so
	// counting it would announce "46 new exchanges" that have nothing to scan.
	for i, su := range sess.List(store.Filter{}) {
		if !slices.Contains(su.Tags, "probe") {
			rep.Captured++
			if i >= rep.Scanned {
				rep.Pending++
			}
		}
	}
	if state == StateDone && rep.Mode != "active" && rep.Scanned < rep.Total {
		rep.State = StateIdle // a live capture grew since: scanning again picks up the new exchanges
	}
	rep.ActiveReady = s.Send != nil && len(set.Active.Targets) > 0

	return rep
}

// Do performs a control action: start (or continue), pause, resume, stop or rescan.
func (s *Scanner) Do(sess *store.Session, action string) error {
	j := s.job(sess)
	switch action {
	case "start", "resume":
		j.mu.Lock()
		defer j.mu.Unlock()
		switch j.state {
		case StatePaused:
			j.state = StateRunning
			j.cond.Broadcast()
		case StateIdle, StateDone:
			if j.res.RulesVersion != RulesVersion {
				j.res = newResult()
			}
			j.workers = s.passiveWorkers()
			j.start(sess)
		}
	case "pause":
		j.mu.Lock()
		if j.state == StateRunning {
			j.state = StatePaused
			j.save() // keep progress safe while the user decides
		}
		j.mu.Unlock()
	case "stop":
		j.halt()
	case "rescan":
		j.halt()
		j.mu.Lock()
		defer j.mu.Unlock()
		j.res, j.err = j.res.keepActive(), ""
		j.workers = s.passiveWorkers()
		j.start(sess)
	case "active", "active-rescan":
		if s.Send == nil || s.Settings == nil {
			return errors.New("active scanning is not available here")
		}
		if action == "active-rescan" {
			j.halt()
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.state == StatePaused {
			j.state = StateRunning
			j.cond.Broadcast()
			return nil
		}
		if j.state != StateIdle && j.state != StateDone {
			return nil
		}
		if action == "active-rescan" {
			j.res.dropActive()
		}
		set := s.Settings().Active
		p, err := newProber(set, s.Send, j.gate)
		if err != nil {
			return err
		}
		p.reload = func() ActiveSettings { return s.Settings().Active }
		j.err = ""
		j.startActive(sess, p, set)
	default:
		return fmt.Errorf("unknown action %q (want start, pause, resume, stop, rescan, active or active-rescan)", action)
	}
	return nil
}

// gate blocks while the job is paused. It reports whether it waited, and errStopped once stopping.
func (j *job) gate(ctx context.Context) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	waited := false
	for j.state == StatePaused && !j.stop {
		waited = true
		j.cond.Wait()
	}
	if j.stop {
		return waited, errStopped
	}
	return waited, ctx.Err()
}

// startActive launches an active scan. Caller holds j.mu and no scan is running.
func (j *job) startActive(sess *store.Session, p *prober, set ActiveSettings) {
	ctx, cancel := context.WithCancel(context.Background())
	j.state, j.stop, j.done, j.cancel, j.mode, j.total = StateRunning, false, make(chan struct{}), cancel, "active", 0
	go j.runActive(ctx, cancel, sess, j.done, p, set)
}

func (j *job) runActive(ctx context.Context, cancel context.CancelFunc, sess *store.Session, done chan struct{}, p *prober, set ActiveSettings) {
	defer close(done)
	defer cancel()
	type item struct {
		key, origin string
		discover    bool // run discovery on origin
		id          uint64
		op          *apiOp // an operation from a schema or a discovered page
	}
	hosts, eps := activeWork(sess, p)
	var items []item
	for _, h := range hosts {
		items = append(items, item{key: "host " + h, origin: h})
	}
	for _, h := range hosts {
		items = append(items, item{key: "discover " + h, origin: h, discover: true})
	}
	foundOp := map[string]apiOp{} // discovered this run, with the credentials discovery used

	j.mu.Lock()
	if j.res.ActiveSeen == nil {
		j.res.ActiveSeen = map[string]bool{}
	}
	sentBefore := j.res.ActiveSent
	j.total = len(items) + len(eps)
	j.mu.Unlock()

	process := func(it item) (exs []*capture.Exchange, fss [][]Finding, err error) {
		switch {
		case it.discover:
			pages, notes, derr := p.discover(ctx, sess, it.origin, set.Discovery)
			ops, dexs, dfss := foundOps(pages)
			j.mu.Lock()
			for k := range ops {
				foundOp[ops[k].url] = ops[k]
				j.res.ActiveFound = appendNew(j.res.ActiveFound, ops[k].url)
			}
			j.res.DiscoveryNotes = appendNew(j.res.DiscoveryNotes, notes...)
			j.mu.Unlock()
			return dexs, dfss, derr
		case it.origin != "":
			exs, fss, specs, err := p.hostProbes(ctx, it.origin)
			j.mu.Lock()
			j.res.ActiveSpecs = appendNew(j.res.ActiveSpecs, specs...)
			j.mu.Unlock()
			return exs, fss, err
		case it.op != nil:
			ex := it.op.exchange()
			fs := it.op.findings
			if !it.op.noProbe && p.allowed(it.op.method, it.op.url) {
				pfs, err := p.endpointProbes(ctx, ex)
				return []*capture.Exchange{ex}, [][]Finding{append(append([]Finding(nil), fs...), pfs...)}, err
			}
			return []*capture.Exchange{ex}, [][]Finding{fs}, nil
		default:
			ex, err := sess.Exchange(it.id)
			if err != nil {
				return nil, nil, nil
			}
			fs, err := p.endpointProbes(ctx, ex)
			return []*capture.Exchange{ex}, [][]Finding{fs}, err
		}
	}

	// Shared by the workers, guarded by j.mu.
	var (
		queue    []int // items to do
		refused  []int // refused since the last success: retried if credentials turn out expired
		inFlight int
		halt     bool
		credGen  int // goes up at every pause for expired credentials
		last     = time.Now()
	)
	// handle records an item's outcome; gen is the credential generation the item started under.
	// Caller holds j.mu.
	handle := func(i, gen int, exs []*capture.Exchange, fss [][]Finding, err error) {
		for k := range exs {
			j.res.Add(exs[k], fss[k])
		}
		j.res.ActiveSent = sentBefore + p.sentCount()
		switch {
		case errors.Is(err, errRefused) && (gen < credGen || j.state == StatePaused):
			queue = append(queue, i) // sent with credentials already known to be expired: retry
		case errors.Is(err, errRefused): // not done; retried if this turns out to be expired credentials
			refused = append(refused, i)
		case errors.Is(err, errExpired) && j.cli:
			j.runErr, halt = err, true
		case errors.Is(err, errExpired):
			j.state, j.err = StatePaused, errExpired.Error()
			j.save()
			credGen++
			queue = append(append(append([]int{}, refused...), i), queue...) // retried after resume; requests wait in gate
			refused = nil
		case err != nil && !errors.Is(err, errSkip):
			j.runErr, halt = err, true // stopped or cancelled
		default:
			refused = nil
			j.res.ActiveSeen[items[i].key] = true
			if j.err == errExpired.Error() {
				j.err = ""
			}
			if time.Since(last) >= checkpointEvery {
				j.save()
				last = time.Now()
			}
		}
	}

	// 1. Host probes and discovery, in order (discovery runs its own parallel workers).
	for i := range items {
		j.mu.Lock()
		seen := j.res.ActiveSeen[items[i].key]
		j.mu.Unlock()
		if seen {
			continue
		}
		exs, fss, err := process(items[i])
		j.mu.Lock()
		handle(i, credGen, exs, fss, err)
		stop := halt
		j.mu.Unlock()
		if stop {
			break
		}
	}

	// 2. Endpoints: captured ones, discovered pages (this run's or saved), schema operations.
	if !halt {
		have := map[string]bool{}
		for _, e := range eps {
			items = append(items, item{key: e.key, id: e.id})
			have[e.key] = true
		}
		j.mu.Lock()
		for _, raw := range j.res.ActiveFound {
			op, ok := foundOp[raw]
			if !ok {
				op = apiOp{method: "GET", url: raw}
				for k, v := range p.schemaAuth() {
					op.headers = append(op.headers, capture.Header{Name: k, Value: v})
				}
			}
			if u, err := url.Parse(raw); err == nil && !have[endpointKey("GET", u)] {
				have[endpointKey("GET", u)] = true
				items = append(items, item{key: "found " + endpointKey("GET", u), op: &op})
			}
		}
		sources := append(append([]string{}, set.Schemas...), j.res.ActiveSpecs...)
		j.mu.Unlock()
		seps, ops, notes, err := p.schemaWork(ctx, sess, sources, have)
		j.mu.Lock()
		j.res.ActiveNotes = notes
		for k := range seps {
			items = append(items, item{key: seps[k].key, op: &ops[k]})
		}
		j.total = len(items)
		if err != nil {
			j.runErr, halt = err, true
		}
		for i := 2 * len(hosts); i < len(items); i++ {
			if !j.res.ActiveSeen[items[i].key] {
				queue = append(queue, i)
			}
		}
		j.mu.Unlock()
	}

	// 3. Probe the endpoints with parallel workers; the global rate limit still applies.
	var wg sync.WaitGroup
	for range set.concurrency() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				j.mu.Lock()
				for !halt && len(queue) == 0 && inFlight > 0 { // others may requeue after a pause
					j.mu.Unlock()
					time.Sleep(20 * time.Millisecond)
					j.mu.Lock()
				}
				if halt || len(queue) == 0 {
					j.mu.Unlock()
					return
				}
				i, gen := queue[0], credGen
				queue = queue[1:]
				inFlight++
				j.mu.Unlock()
				exs, fss, err := process(items[i])
				j.mu.Lock()
				inFlight--
				handle(i, gen, exs, fss, err)
				j.mu.Unlock()
			}
		}()
	}
	wg.Wait()

	j.mu.Lock()
	if j.stop {
		j.state = StateIdle
	} else {
		j.state = StateDone
	}
	j.stop = false
	j.save()
	j.mu.Unlock()
}

func (s *Scanner) passiveWorkers() int {
	if s.Settings == nil {
		return 1
	}
	return max(s.Settings().Workers, 1)
}

// Forget stops the scan of a session that is going away (deleted) and drops its job.
func (s *Scanner) Forget(id string) {
	s.mu.Lock()
	j := s.jobs[id]
	delete(s.jobs, id)
	s.mu.Unlock()
	if j != nil {
		j.halt()
	}
}

// halt stops a running scan and waits for it to save and exit.
func (j *job) halt() {
	j.mu.Lock()
	done := j.done
	if j.state == StateRunning || j.state == StatePaused || j.state == StateMatching {
		j.stop = true
		j.cancel()
		j.cond.Broadcast()
	}
	j.mu.Unlock()
	if done != nil {
		<-done
	}
}

// start launches the scan goroutine. Caller holds j.mu and no scan is running.
func (j *job) start(sess *store.Session) {
	ctx, cancel := context.WithCancel(context.Background())
	j.state, j.stop, j.done, j.cancel, j.mode = StateRunning, false, make(chan struct{}), cancel, "passive"
	go j.run(ctx, cancel, sess, j.done)
}

func (j *job) run(ctx context.Context, cancel context.CancelFunc, sess *store.Session, done chan struct{}) {
	defer close(done)
	defer cancel() // this run's own context: j.cancel may already belong to a newer run
	rj, rwarn, rerr := loadRetire(ctx, j.db)
	items := sess.List(store.Filter{})
	st := newScanState(rj, items)
	j.mu.Lock()
	from, workers := j.res.Done, j.workers
	j.mu.Unlock()
	last := time.Now()
	err := scanItems(ctx, sess, items, from, workers, st,
		func(ctx context.Context) error { _, err := j.gate(ctx); return err },
		func(i int, ex *capture.Exchange, fs []Finding, cs []Component) {
			j.mu.Lock()
			defer j.mu.Unlock()
			if ex != nil {
				j.res.Add(ex, fs)
				j.res.addComponents(ex.ID, cs)
			}
			j.res.Done = i + 1
			if time.Since(last) >= checkpointEvery {
				j.save()
				last = time.Now()
			}
		})

	j.mu.Lock()
	if err == nil && !j.stop && j.db != nil {
		j.state = StateMatching
		comps := j.res.componentList()
		j.save()
		j.mu.Unlock()
		m := matchComponents(ctx, j.db, rj, comps)
		j.mu.Lock()
		if ctx.Err() == nil {
			j.res.applyMatch(m, rwarn, rerr)
		}
	}
	if j.stop {
		j.state = StateIdle
	} else {
		j.state = StateDone
	}
	j.stop = false
	j.save()
	j.mu.Unlock()
}

// save writes the sidecar. Caller holds j.mu.
func (j *job) save() {
	if j.path == "" {
		return
	}
	if _, err := os.Stat(j.path); err != nil {
		return // capture was deleted: don't leave an orphan findings file
	}
	if err := j.res.save(store.FindingsPath(j.path)); err != nil {
		j.err = "findings could not be saved: " + err.Error()
		slog.Warn("saving security findings", "err", err)
	}
}
