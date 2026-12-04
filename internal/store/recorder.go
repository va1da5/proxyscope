package store

import (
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

type rotateReq struct{ reply chan error }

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

	done chan struct{}
}

// NewRecorder starts a live session and the recorder goroutine.
func NewRecorder(mgr *Manager, hub *Hub, queue int) (*Recorder, error) {
	s, w, err := mgr.StartLive()
	if err != nil {
		return nil, err
	}
	r := &Recorder{
		mgr: mgr, hub: hub, ch: make(chan any, queue),
		sess: s, w: w, fbuf: map[uint64][]capture.Frame{}, done: make(chan struct{}),
	}
	go r.run()
	return r, nil
}

// NextID allocates an exchange ID.
func (r *Recorder) NextID() uint64 { return r.nextID.Add(1) }

// Submit queues a finished exchange. It never blocks.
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
func (r *Recorder) Rotate() error {
	req := rotateReq{reply: make(chan error, 1)}
	r.ch <- req
	return <-req.reply
}

func (r *Recorder) Stats() Stats {
	return Stats{Recorded: r.recorded.Load(), Dropped: r.dropped.Load(), Frames: r.frames.Load(), Queue: len(r.ch)}
}

// Close drains the queue and closes the live file.
func (r *Recorder) Close() {
	close(r.ch)
	<-r.done
}

func (r *Recorder) run() {
	defer close(r.done)
	tick := time.NewTicker(frameFlushEvery)
	defer tick.Stop()
	for {
		select {
		case item, ok := <-r.ch:
			if !ok {
				r.flushFrames(true)
				r.commit()
				r.w.Close()
				return
			}
			r.handle(item)
			// Drain whatever is immediately available, then commit once.
			for drained := false; !drained; {
				select {
				case item, ok := <-r.ch:
					if !ok {
						r.flushFrames(true)
						r.commit()
						r.w.Close()
						return
					}
					r.handle(item)
				default:
					drained = true
				}
			}
			r.commit()
		case <-tick.C:
			r.flushFrames(true)
			r.commit()
		}
	}
}

func (r *Recorder) handle(item any) {
	switch v := item.(type) {
	case *capture.Exchange:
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
		r.frames.Add(1)
		r.fbuf[v.ExchangeID] = append(r.fbuf[v.ExchangeID], v)
		if len(r.fbuf[v.ExchangeID]) >= frameBatchMax {
			r.writeFrames(v.ExchangeID)
		}
	case rotateReq:
		r.flushFrames(true)
		r.commit()
		r.w.Close()
		s, w, err := r.mgr.StartLive()
		if err == nil {
			r.sess, r.w = s, w
			r.hub.Publish(Event{Type: "session", Data: map[string]string{"live": s.ID}})
		}
		v.reply <- err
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
