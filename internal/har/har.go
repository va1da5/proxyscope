// Package har converts between capture sessions and HAR 1.2.
package har

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

type NV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type PostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
	Encoding string `json:"encoding,omitempty"`
}

type Request struct {
	Method      string    `json:"method"`
	URL         string    `json:"url"`
	HTTPVersion string    `json:"httpVersion"`
	Cookies     []NV      `json:"cookies"`
	Headers     []NV      `json:"headers"`
	QueryString []NV      `json:"queryString"`
	PostData    *PostData `json:"postData,omitempty"`
	HeadersSize int       `json:"headersSize"`
	BodySize    int64     `json:"bodySize"`
}

type Content struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type Response struct {
	Status      int     `json:"status"`
	StatusText  string  `json:"statusText"`
	HTTPVersion string  `json:"httpVersion"`
	Cookies     []NV    `json:"cookies"`
	Headers     []NV    `json:"headers"`
	Content     Content `json:"content"`
	RedirectURL string  `json:"redirectURL"`
	HeadersSize int     `json:"headersSize"`
	BodySize    int64   `json:"bodySize"`
}

type Timings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

type WSMessage struct {
	Type   string  `json:"type"` // send | receive
	Time   float64 `json:"time"` // unix seconds
	Opcode int     `json:"opcode"`
	Data   string  `json:"data"`
}

type Entry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         Request     `json:"request"`
	Response        Response    `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         Timings     `json:"timings"`
	Comment         string      `json:"comment,omitempty"`
	WebSocket       []WSMessage `json:"_webSocketMessages,omitempty"`
	ResourceType    string      `json:"_resourceType,omitempty"`
}

type Creator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Log struct {
	Version string  `json:"version"`
	Creator Creator `json:"creator"`
	Entries []Entry `json:"entries"`
}

type File struct {
	Log Log `json:"log"`
}

func nvs(hs []capture.Header) []NV {
	out := make([]NV, 0, len(hs))
	for _, h := range hs {
		out = append(out, NV{h.Name, h.Value})
	}
	return out
}

func bodyText(m *capture.Message) (text, encoding string) {
	b, err := capture.DecodeBody(m.Body, capture.Get(m.Headers, "Content-Encoding"))
	if err != nil {
		b = m.Body
	}
	if utf8.Valid(b) {
		return string(b), ""
	}
	return base64.StdEncoding.EncodeToString(b), "base64"
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// ToEntry converts an exchange (and its frames) to a HAR entry.
func ToEntry(ex *capture.Exchange, frames []capture.Frame) Entry {
	e := Entry{
		StartedDateTime: ex.StartedAt.UTC().Format(time.RFC3339Nano),
		Time:            ms(ex.Timing.Completed),
		Comment:         ex.Error,
	}
	e.Request = Request{
		Method: ex.Request.Method, URL: ex.Request.URL, HTTPVersion: ex.Request.Proto,
		Cookies: []NV{}, Headers: nvs(ex.Request.Headers), QueryString: []NV{},
		HeadersSize: -1, BodySize: ex.Request.BodySize,
	}
	if u, err := url.Parse(ex.Request.URL); err == nil {
		for k, vs := range u.Query() {
			for _, v := range vs {
				e.Request.QueryString = append(e.Request.QueryString, NV{k, v})
			}
		}
	}
	if len(ex.Request.Body) > 0 {
		t, enc := bodyText(&ex.Request.Message)
		e.Request.PostData = &PostData{MimeType: capture.Get(ex.Request.Headers, "Content-Type"), Text: t, Encoding: enc}
	}
	e.Response = Response{Cookies: []NV{}, Headers: []NV{}, HeadersSize: -1, HTTPVersion: ex.Response.Proto}
	if ex.HasResponse {
		e.Response.Status = ex.Response.Status
		e.Response.StatusText = http.StatusText(ex.Response.Status)
		e.Response.Headers = nvs(ex.Response.Headers)
		e.Response.BodySize = ex.Response.BodySize
		e.Response.RedirectURL = capture.Get(ex.Response.Headers, "Location")
		e.Response.Content.MimeType = capture.Get(ex.Response.Headers, "Content-Type")
		e.Response.Content.Size = ex.Response.BodySize
		if len(ex.Response.Body) > 0 {
			e.Response.Content.Text, e.Response.Content.Encoding = bodyText(&ex.Response.Message)
		}
	}
	e.Timings = Timings{
		Send: ms(ex.Timing.RequestSent),
		Wait: ms(ex.Timing.FirstByte - ex.Timing.RequestSent),
	}
	if ex.Timing.Completed > ex.Timing.FirstByte {
		e.Timings.Receive = ms(ex.Timing.Completed - ex.Timing.FirstByte)
	}
	if ex.Kind == capture.KindWebSocket {
		e.ResourceType = "websocket"
		for _, f := range frames {
			typ := "send"
			if f.Dir == capture.DirServerToClient {
				typ = "receive"
			}
			data := string(f.Payload)
			if f.Opcode == 2 || !utf8.Valid(f.Payload) {
				data = base64.StdEncoding.EncodeToString(f.Payload)
			}
			e.WebSocket = append(e.WebSocket, WSMessage{Type: typ, Time: float64(f.Time.UnixNano()) / 1e9, Opcode: int(f.Opcode), Data: data})
		}
	}
	return e
}

// Export streams a HAR document for the given summaries.
func Export(w io.Writer, s *store.Session, items []capture.Summary, version string) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	head, _ := json.Marshal(Creator{Name: "ProxyScope", Version: version})
	bw.WriteString(`{"log":{"version":"1.2","creator":`)
	bw.Write(head)
	bw.WriteString(`,"entries":[`)
	first := true
	for _, it := range items {
		if it.Kind == capture.KindTunnel.String() {
			continue
		}
		ex, err := s.Exchange(it.ID)
		if err != nil {
			continue
		}
		var frames []capture.Frame
		if ex.Kind == capture.KindWebSocket {
			frames, _ = s.Frames(ex.ID)
		}
		b, err := json.Marshal(ToEntry(ex, frames))
		if err != nil {
			continue
		}
		if !first {
			bw.WriteByte(',')
		}
		first = false
		bw.Write(b)
	}
	bw.WriteString("]}}\n")
	return bw.Flush()
}

func fromNVs(nv []NV) []capture.Header {
	out := make([]capture.Header, 0, len(nv))
	for _, x := range nv {
		// Drop pseudo-headers (":method" etc.) that some browsers export.
		if strings.HasPrefix(x.Name, ":") {
			continue
		}
		out = append(out, capture.Header{Name: x.Name, Value: x.Value})
	}
	return out
}

// stripEncoding removes Content-Encoding because HAR bodies are decoded.
func stripEncoding(hs []capture.Header) []capture.Header {
	out := hs[:0]
	for _, h := range hs {
		if !strings.EqualFold(h.Name, "Content-Encoding") {
			out = append(out, h)
		}
	}
	return out
}

func decodeText(text, encoding string) []byte {
	if encoding == "base64" {
		if b, err := base64.StdEncoding.DecodeString(text); err == nil {
			return b
		}
	}
	return []byte(text)
}

// Import reads a HAR document and writes it as a new capture file.
// It returns the new session ID.
func Import(r io.Reader, mgr *store.Manager) (string, int, error) {
	var f File
	if err := json.NewDecoder(r).Decode(&f); err != nil {
		return "", 0, err
	}
	name, w, _, err := mgr.NewFile("import")
	if err != nil {
		return "", 0, err
	}
	defer w.Close()
	var sum, payload []byte
	for i, e := range f.Log.Entries {
		id := uint64(i + 1)
		started, _ := time.Parse(time.RFC3339Nano, e.StartedDateTime)
		ex := &capture.Exchange{
			ID: id, Kind: capture.KindHTTP, StartedAt: started, Error: e.Comment,
			Request: capture.Request{Method: e.Request.Method, URL: e.Request.URL, Proto: e.Request.HTTPVersion},
		}
		ex.Request.Headers = stripEncoding(fromNVs(e.Request.Headers))
		if e.Request.PostData != nil {
			ex.Request.Body = decodeText(e.Request.PostData.Text, e.Request.PostData.Encoding)
			ex.Request.BodySize = int64(len(ex.Request.Body))
		}
		if e.Response.Status > 0 {
			ex.HasResponse = true
			ex.Response.Status = e.Response.Status
			ex.Response.Proto = e.Response.HTTPVersion
			ex.Response.Headers = stripEncoding(fromNVs(e.Response.Headers))
			ex.Response.Body = decodeText(e.Response.Content.Text, e.Response.Content.Encoding)
			ex.Response.BodySize = int64(len(ex.Response.Body))
			if e.Response.Content.Size > ex.Response.BodySize && len(ex.Response.Body) == 0 {
				ex.Response.BodySize = e.Response.Content.Size
				ex.Response.Truncated = true
			}
		}
		ex.Timing.RequestSent = time.Duration(e.Timings.Send * float64(time.Millisecond))
		ex.Timing.FirstByte = ex.Timing.RequestSent + time.Duration(max(e.Timings.Wait, 0)*float64(time.Millisecond))
		ex.Timing.Completed = time.Duration(e.Time * float64(time.Millisecond))
		if len(e.WebSocket) > 0 || e.ResourceType == "websocket" {
			ex.Kind = capture.KindWebSocket
		}
		su := ex.Summarize()
		sum = capture.AppendSummary(sum[:0], &su)
		payload = ex.AppendBinary(payload[:0])
		if _, err := w.Append(store.RecExchange, sum, payload); err != nil {
			return "", 0, err
		}
		if len(e.WebSocket) > 0 {
			frames := make([]capture.Frame, 0, len(e.WebSocket))
			for _, m := range e.WebSocket {
				fr := capture.Frame{ExchangeID: id, Opcode: uint8(m.Opcode), Fin: true,
					Time: time.Unix(0, int64(m.Time*1e9))}
				if m.Type == "receive" {
					fr.Dir = capture.DirServerToClient
				}
				if m.Opcode == 2 {
					fr.Payload = decodeText(m.Data, "base64")
				} else {
					fr.Payload = []byte(m.Data)
				}
				fr.Size = int64(len(fr.Payload))
				frames = append(frames, fr)
			}
			sum = capture.AppendFrameBatchSummary(sum[:0], id, len(frames))
			payload = capture.AppendFrames(payload[:0], id, frames)
			if _, err := w.Append(store.RecFrameBatch, sum, payload); err != nil {
				return "", 0, err
			}
		}
	}
	return name, len(f.Log.Entries), nil
}
