package store

import (
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"proxyscope/internal/capture"
)

const (
	frameBatchMax   = 64
	frameFlushEvery = 250 * time.Millisecond
)

// Event is a live notification for UI subscribers.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// Hub fans events out to subscribers. Slow subscribers miss events rather
// than slowing down the producer.
type Hub struct {
	mu   sync.Mutex
	subs map[chan Event]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[chan Event]struct{}{}} }

// Subscribe registers a subscriber; call the returned func to unsubscribe.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 256)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func (h *Hub) Publish(e Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// ExchangesEvent is published after records are flushed to disk.
type ExchangesEvent struct {
	Session string            `json:"session"`
	Items   []capture.Summary `json:"items"`
}

// Stats are recorder counters.
type Stats struct {
	Recorded uint64 `json:"recorded"`
	Dropped  uint64 `json:"dropped"`
	Frames   uint64 `json:"frames"`
	Queue    int    `json:"queue"`
}

// switchReq moves recording to a new capture file, or to the existing one named resume.
type switchReq struct {
	resume string
	reply  chan error
}

// Recorder persists exchanges and frames asynchronously.
type Recorder struct {
	mgr *Manager
	hub *Hub
	ch  chan any

	nextID   atomic.Uint64
	recorded atomic.Uint64
	dropped  atomic.Uint64
	frames   atomic.Uint64

	// owned by run goroutine
	sess    *Session
	w       *Writer
	pending []pendingRec
	fbuf    map[uint64][]capture.Frame
	scratch []byte
	sumBuf  []byte
	// Resuming a capture: exchanges in flight got their IDs before the switch, and those up to
	// staleMax may be taken in the resumed file, so they get new ones on arrival.
	staleMax uint64
	renumber map[uint64]uint64

	quit chan struct{} // closed by Close; ch stays open, since requests in flight may still submit
	done chan struct{}
}

var errRecorderClosed = errors.New("recording has stopped")

// NewRecorder starts a live session and the recorder goroutine.
func NewRecorder(mgr *Manager, hub *Hub, queue int) (*Recorder, error) {
	s, w, err := mgr.StartLive()
	if err != nil {
		return nil, err
	}
	r := &Recorder{
		mgr: mgr, hub: hub, ch: make(chan any, queue),
		sess: s, w: w, fbuf: map[uint64][]capture.Frame{}, quit: make(chan struct{}), done: make(chan struct{}),
	}
	go r.run()
	return r, nil
}

// NextID allocates an exchange ID.
func (r *Recorder) NextID() uint64 { return r.nextID.Add(1) }

// Submit queues a finished exchange. It never blocks. After Close the exchange is lost.
func (r *Recorder) Submit(ex *capture.Exchange) {
	select {
	case r.ch <- ex:
	default:
		r.dropped.Add(1)
	}
}

// SubmitFrame queues a WebSocket frame. It never blocks.
func (r *Recorder) SubmitFrame(f capture.Frame) {
	select {
	case r.ch <- f:
	default:
		r.dropped.Add(1)
	}
}

// Rotate closes the current live file and starts a new one.
func (r *Recorder) Rotate() error { return r.switchTo("") }

// Resume closes the current live file and continues recording to an existing capture.
func (r *Recorder) Resume(id string) error { return r.switchTo(id) }

func (r *Recorder) switchTo(id string) error {
	req := switchReq{resume: id, reply: make(chan error, 1)}
	select {
	case r.ch <- req:
	case <-r.done:
		return errRecorderClosed
	}
	select {
	case err := <-req.reply:
		return err
	case <-r.done:
		return errRecorderClosed
	}
}

// handleSwitch opens the next file before closing the current one, so a failure leaves recording as it was.
func (r *Recorder) handleSwitch(id string) error {
	if id == r.sess.ID {
		return nil
	}
	var (
		s   *Session
		w   *Writer
		err error
	)
	r.flushFrames(true)
	r.commit()
	if id == "" {
		s, w, err = r.mgr.StartLive()
	} else {
		s, w, err = r.mgr.Resume(id)
	}
	if err != nil {
		return err
	}
	old := r.sess
	r.w.Close()
	r.sess, r.w = s, w
	if top := s.maxID(); top > 0 {
		for {
			prev := r.nextID.Load()
			if r.nextID.CompareAndSwap(prev, max(prev, top)) {
				r.staleMax, r.renumber = min(prev, top), map[uint64]uint64{}
				break
			}
		}
	}
	if old.empty() { // don't let unused files pile up
		if err := r.mgr.Delete(old.ID); err != nil {
			slog.Warn("removing empty capture", "err", err)
		}
	}
	r.hub.Publish(Event{Type: "session", Data: map[string]string{"live": s.ID}})
	return nil
}

// currentID returns the ID to record an exchange or its frames under.
func (r *Recorder) currentID(id uint64) uint64 {
	if id > r.staleMax {
		return id
	}
	n, ok := r.renumber[id]
	if !ok {
		n = r.NextID()
		r.renumber[id] = n
	}
	return n
}

func (r *Recorder) Stats() Stats {
	return Stats{Recorded: r.recorded.Load(), Dropped: r.dropped.Load(), Frames: r.frames.Load(), Queue: len(r.ch)}
}

// Close writes what is queued and closes the live file.
func (r *Recorder) Close() {
	close(r.quit)
	<-r.done
}

func (r *Recorder) run() {
	defer close(r.done)
	tick := time.NewTicker(frameFlushEvery)
	defer tick.Stop()
	for {
		select {
		case item := <-r.ch:
			r.handle(item)
			r.drain() // commit once for whatever else is queued
			r.commit()
		case <-r.quit:
			r.drain()
			r.flushFrames(true)
			r.commit()
			r.w.Close()
			return
		case <-tick.C:
			r.flushFrames(true)
			r.commit()
		}
	}
}

// drain handles what is queued now. Only the run goroutine receives, so it never blocks.
func (r *Recorder) drain() {
	for range len(r.ch) {
		r.handle(<-r.ch)
	}
}

func (r *Recorder) handle(item any) {
	switch v := item.(type) {
	case *capture.Exchange:
		if id := r.currentID(v.ID); id != v.ID {
			c := *v // the submitter may still be reading v
			c.ID = id
			v = &c
		}
		su := v.Summarize()
		r.sumBuf = capture.AppendSummary(r.sumBuf[:0], &su)
		r.scratch = v.AppendBinary(r.scratch[:0])
		off, err := r.w.Append(RecExchange, r.sumBuf, r.scratch)
		if err != nil {
			slog.Error("capture write failed", "err", err)
			r.dropped.Add(1)
			return
		}
		r.recorded.Add(1)
		r.pending = append(r.pending, pendingRec{typ: RecExchange, off: off, summary: su})
	case capture.Frame:
		v.ExchangeID = r.currentID(v.ExchangeID)
		r.frames.Add(1)
		r.fbuf[v.ExchangeID] = append(r.fbuf[v.ExchangeID], v)
		if len(r.fbuf[v.ExchangeID]) >= frameBatchMax {
			r.writeFrames(v.ExchangeID)
		}
	case switchReq:
		v.reply <- r.handleSwitch(v.resume)
	}
}

func (r *Recorder) writeFrames(id uint64) {
	fs := r.fbuf[id]
	if len(fs) == 0 {
		return
	}
	r.sumBuf = capture.AppendFrameBatchSummary(r.sumBuf[:0], id, len(fs))
	r.scratch = capture.AppendFrames(r.scratch[:0], id, fs)
	off, err := r.w.Append(RecFrameBatch, r.sumBuf, r.scratch)
	delete(r.fbuf, id)
	if err != nil {
		slog.Error("frame write failed", "err", err)
		return
	}
	r.pending = append(r.pending, pendingRec{typ: RecFrameBatch, off: off, frameID: id, frames: len(fs)})
}

func (r *Recorder) flushFrames(all bool) {
	for id := range r.fbuf {
		r.writeFrames(id)
	}
}

// commit flushes buffered writes, then publishes them to the index and UI.
func (r *Recorder) commit() {
	if len(r.pending) == 0 {
		return
	}
	if err := r.w.Flush(); err != nil {
		slog.Error("capture flush failed", "err", err)
	}
	changed := r.sess.apply(r.pending, r.w.off)
	r.pending = r.pending[:0]
	if len(changed) > 0 {
		r.hub.Publish(Event{Type: "exchanges", Data: ExchangesEvent{Session: r.sess.ID, Items: changed}})
	}
}
