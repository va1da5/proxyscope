// Package capture defines the captured traffic model and the low-overhead
// primitives used to capture it (bounded tee bodies, WebSocket frame parsing).
package capture

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"proxyscope/internal/wire"
)

// Kind is the type of a captured exchange.
type Kind uint8

const (
	KindHTTP      Kind = 1
	KindWebSocket Kind = 2
	KindTunnel    Kind = 3
)

func (k Kind) String() string {
	switch k {
	case KindHTTP:
		return "http"
	case KindWebSocket:
		return "websocket"
	case KindTunnel:
		return "tunnel"
	}
	return "unknown"
}

// Header is a single header field, kept in wire order.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HeadersFrom flattens an http.Header into ordered pairs (sorted by name for
// determinism; Go does not preserve wire order).
func HeadersFrom(h http.Header) []Header {
	out := make([]Header, 0, len(h))
	for _, k := range sortedKeys(h) {
		for _, v := range h[k] {
			out = append(out, Header{k, v})
		}
	}
	return out
}

// Get returns the first value of the named header (case-insensitive).
func Get(hs []Header, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Message holds headers and the captured body.
type Message struct {
	Headers   []Header
	Body      []byte
	BodySize  int64
	Truncated bool
	// Skipped means the body was deliberately not captured (ignored MIME type).
	Skipped bool
}

type Request struct {
	Method string
	URL    string
	Proto  string
	Message
}

type Response struct {
	Status int
	Proto  string
	Message
}

// Timing offsets are relative to Exchange.StartedAt.
type Timing struct {
	RequestSent time.Duration
	FirstByte   time.Duration
	Completed   time.Duration
}

type TLSInfo struct {
	Intercepted bool
	ServerName  string
	ALPN        string
}

// Exchange is one captured request/response pair (or tunnel / WebSocket).
type Exchange struct {
	ID          uint64
	Kind        Kind
	StartedAt   time.Time
	Timing      Timing
	ClientAddr  string
	Request     Request
	HasResponse bool
	Response    Response
	TLS         TLSInfo
	Error       string
	Tags        []string

	// BytesIn / BytesOut are used by tunnels (client->server / server->client).
	BytesIn  int64
	BytesOut int64
}

// Frame is one captured WebSocket frame.
type Frame struct {
	ExchangeID uint64
	Time       time.Time
	Dir        uint8 // DirClientToServer or DirServerToClient
	Opcode     uint8
	Fin        bool
	Payload    []byte
	Size       int64
	Truncated  bool
}

const (
	DirClientToServer uint8 = 0
	DirServerToClient uint8 = 1
)

// Summary is the compact per-exchange record used by list views.
type Summary struct {
	ID          uint64   `json:"id"`
	Kind        string   `json:"kind"`
	StartedAt   int64    `json:"startedAt"` // unix millis
	Method      string   `json:"method"`
	URL         string   `json:"url"`
	Host        string   `json:"host"`
	Path        string   `json:"path"`
	Status      int      `json:"status"`
	ReqSize     int64    `json:"reqSize"`
	RespSize    int64    `json:"respSize"`
	ContentType string   `json:"contentType"`
	DurationUs  int64    `json:"durationUs"`
	Tags        []string `json:"tags,omitempty"`
	Error       string   `json:"error,omitempty"`
	Intercepted bool     `json:"intercepted"`
	Frames      int      `json:"frames,omitempty"`
	// Highlight and Note come from the session's marks sidecar; they are
	// not part of the capture file record.
	Highlight string `json:"highlight,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Summarize derives a Summary from a full exchange.
func (e *Exchange) Summarize() Summary {
	s := Summary{
		ID:          e.ID,
		Kind:        e.Kind.String(),
		StartedAt:   e.StartedAt.UnixMilli(),
		Method:      e.Request.Method,
		URL:         e.Request.URL,
		ReqSize:     e.Request.BodySize,
		DurationUs:  e.Timing.Completed.Microseconds(),
		Tags:        e.Tags,
		Error:       e.Error,
		Intercepted: e.TLS.Intercepted,
	}
	if e.Kind == KindTunnel {
		s.ReqSize, s.RespSize = e.BytesIn, e.BytesOut
	}
	if e.Kind == KindTunnel {
		s.Host = e.Request.URL
	} else if u, err := url.Parse(e.Request.URL); err == nil {
		s.Host = u.Host
		s.Path = u.RequestURI()
	}
	if e.HasResponse {
		s.Status = e.Response.Status
		if e.Kind != KindTunnel {
			s.RespSize = e.Response.BodySize
		}
		s.ContentType = Get(e.Response.Headers, "Content-Type")
	}
	if i := strings.IndexByte(s.ContentType, ';'); i >= 0 {
		s.ContentType = strings.TrimSpace(s.ContentType[:i])
	}
	return s
}

// ---- binary encoding ----

// exchangeVersion 2 added Message.Skipped. Version 1 records remain readable.
const exchangeVersion = 2

func writeHeaders(w *wire.Writer, hs []Header) {
	w.Uvarint(uint64(len(hs)))
	for _, h := range hs {
		w.String(h.Name)
		w.String(h.Value)
	}
}

func readHeaders(r *wire.Reader) []Header {
	n := r.Uvarint()
	if n > uint64(r.Len()) {
		r.U8() // force failure
		return nil
	}
	hs := make([]Header, 0, n)
	for i := uint64(0); i < n && r.Err() == nil; i++ {
		hs = append(hs, Header{r.String(), r.String()})
	}
	return hs
}

func writeMessage(w *wire.Writer, m *Message) {
	writeHeaders(w, m.Headers)
	w.Bytes(m.Body)
	w.Varint(m.BodySize)
	w.Bool(m.Truncated)
	w.Bool(m.Skipped)
}

func readMessage(r *wire.Reader, m *Message, version uint8) {
	m.Headers = readHeaders(r)
	m.Body = r.Bytes()
	m.BodySize = r.Varint()
	m.Truncated = r.Bool()
	if version >= 2 {
		m.Skipped = r.Bool()
	}
}

// MarshalBinary encodes the exchange.
func (e *Exchange) AppendBinary(b []byte) []byte {
	w := wire.Writer{B: b}
	w.U8(exchangeVersion)
	w.Uvarint(e.ID)
	w.U8(uint8(e.Kind))
	w.Varint(e.StartedAt.UnixNano())
	w.Varint(int64(e.Timing.RequestSent))
	w.Varint(int64(e.Timing.FirstByte))
	w.Varint(int64(e.Timing.Completed))
	w.String(e.ClientAddr)
	w.String(e.Request.Method)
	w.String(e.Request.URL)
	w.String(e.Request.Proto)
	writeMessage(&w, &e.Request.Message)
	w.Bool(e.HasResponse)
	if e.HasResponse {
		w.Uvarint(uint64(e.Response.Status))
		w.String(e.Response.Proto)
		writeMessage(&w, &e.Response.Message)
	}
	w.Bool(e.TLS.Intercepted)
	w.String(e.TLS.ServerName)
	w.String(e.TLS.ALPN)
	w.String(e.Error)
	w.Strings(e.Tags)
	w.Varint(e.BytesIn)
	w.Varint(e.BytesOut)
	return w.B
}

// UnmarshalExchange decodes an exchange encoded with AppendBinary.
func UnmarshalExchange(b []byte) (*Exchange, error) {
	r := wire.NewReader(b)
	e := &Exchange{}
	version := r.U8()
	e.ID = r.Uvarint()
	e.Kind = Kind(r.U8())
	e.StartedAt = time.Unix(0, r.Varint())
	e.Timing.RequestSent = time.Duration(r.Varint())
	e.Timing.FirstByte = time.Duration(r.Varint())
	e.Timing.Completed = time.Duration(r.Varint())
	e.ClientAddr = r.String()
	e.Request.Method = r.String()
	e.Request.URL = r.String()
	e.Request.Proto = r.String()
	readMessage(r, &e.Request.Message, version)
	e.HasResponse = r.Bool()
	if e.HasResponse {
		e.Response.Status = int(r.Uvarint())
		e.Response.Proto = r.String()
		readMessage(r, &e.Response.Message, version)
	}
	e.TLS.Intercepted = r.Bool()
	e.TLS.ServerName = r.String()
	e.TLS.ALPN = r.String()
	e.Error = r.String()
	e.Tags = r.Strings()
	e.BytesIn = r.Varint()
	e.BytesOut = r.Varint()
	return e, r.Err()
}

// AppendSummary encodes a summary (without the Frames count, which is
// derived from frame records at index time).
func AppendSummary(b []byte, s *Summary) []byte {
	w := wire.Writer{B: b}
	w.U8(1)
	w.Uvarint(s.ID)
	w.String(s.Kind)
	w.Varint(s.StartedAt)
	w.String(s.Method)
	w.String(s.URL)
	w.String(s.Host)
	w.String(s.Path)
	w.Uvarint(uint64(s.Status))
	w.Varint(s.ReqSize)
	w.Varint(s.RespSize)
	w.String(s.ContentType)
	w.Varint(s.DurationUs)
	w.Strings(s.Tags)
	w.String(s.Error)
	w.Bool(s.Intercepted)
	return w.B
}

func UnmarshalSummary(b []byte) (Summary, error) {
	r := wire.NewReader(b)
	var s Summary
	_ = r.U8()
	s.ID = r.Uvarint()
	s.Kind = r.String()
	s.StartedAt = r.Varint()
	s.Method = r.String()
	s.URL = r.String()
	s.Host = r.String()
	s.Path = r.String()
	s.Status = int(r.Uvarint())
	s.ReqSize = r.Varint()
	s.RespSize = r.Varint()
	s.ContentType = r.String()
	s.DurationUs = r.Varint()
	s.Tags = r.Strings()
	if len(s.Tags) == 0 {
		s.Tags = nil
	}
	s.Error = r.String()
	s.Intercepted = r.Bool()
	return s, r.Err()
}

// AppendFrames encodes a batch of frames belonging to one exchange.
func AppendFrames(b []byte, exID uint64, frames []Frame) []byte {
	w := wire.Writer{B: b}
	w.U8(1)
	w.Uvarint(exID)
	w.Uvarint(uint64(len(frames)))
	for i := range frames {
		f := &frames[i]
		w.Varint(f.Time.UnixNano())
		w.U8(f.Dir)
		w.U8(f.Opcode)
		w.Bool(f.Fin)
		w.Bytes(f.Payload)
		w.Varint(f.Size)
		w.Bool(f.Truncated)
	}
	return w.B
}

func UnmarshalFrames(b []byte) (uint64, []Frame, error) {
	r := wire.NewReader(b)
	_ = r.U8()
	id := r.Uvarint()
	n := r.Uvarint()
	if n > uint64(r.Len()) {
		return 0, nil, wire.ErrShort
	}
	out := make([]Frame, 0, n)
	for i := uint64(0); i < n && r.Err() == nil; i++ {
		f := Frame{ExchangeID: id}
		f.Time = time.Unix(0, r.Varint())
		f.Dir = r.U8()
		f.Opcode = r.U8()
		f.Fin = r.Bool()
		f.Payload = r.Bytes()
		f.Size = r.Varint()
		f.Truncated = r.Bool()
		out = append(out, f)
	}
	return id, out, r.Err()
}

// FrameBatchSummary is the summary section of a frame batch record.
func AppendFrameBatchSummary(b []byte, exID uint64, count int) []byte {
	w := wire.Writer{B: b}
	w.Uvarint(exID)
	w.Uvarint(uint64(count))
	return w.B
}

func UnmarshalFrameBatchSummary(b []byte) (uint64, int, error) {
	r := wire.NewReader(b)
	id := r.Uvarint()
	n := r.Uvarint()
	return id, int(n), r.Err()
}
