// Package abi defines the binary contract between the proxy (host) and WASM
// modules (guests). It is shared by the host and the guest SDK and must stay
// free of heavy dependencies so modules remain small.
package abi

import (
	"strings"

	"proxyscope/internal/wire"
)

// Version is the ABI version modules must report from pxy_abi_version.
const Version = 1

// Manifest flags.
const (
	HookRequest      uint32 = 1 << 0
	HookResponse     uint32 = 1 << 1
	NeedRequestBody  uint32 = 1 << 2
	NeedResponseBody uint32 = 1 << 3
	DecodeBodies     uint32 = 1 << 4
)

// FlagNames returns human-readable names for flags.
func FlagNames(f uint32) []string {
	var out []string
	for _, x := range []struct {
		f uint32
		n string
	}{{HookRequest, "request"}, {HookResponse, "response"}, {NeedRequestBody, "request-body"}, {NeedResponseBody, "response-body"}, {DecodeBodies, "decode-bodies"}} {
		if f&x.f != 0 {
			out = append(out, x.n)
		}
	}
	return out
}

// Manifest describes a module.
type Manifest struct {
	Name        string
	Version     string
	Description string
	Priority    int32
	Flags       uint32
}

func (m *Manifest) Encode() []byte {
	w := wire.Writer{}
	w.String(m.Name)
	w.String(m.Version)
	w.String(m.Description)
	w.Varint(int64(m.Priority))
	w.Uvarint(uint64(m.Flags))
	return w.B
}

func DecodeManifest(b []byte) (Manifest, error) {
	r := wire.NewReader(b)
	m := Manifest{Name: r.String(), Version: r.String(), Description: r.String()}
	m.Priority = int32(r.Varint())
	m.Flags = uint32(r.Uvarint())
	return m, r.Err()
}

// Header is a header field.
type Header struct{ Name, Value string }

// Headers is an ordered header list with helpers.
type Headers []Header

// Get returns the first value for name (case-insensitive).
func (h Headers) Get(name string) string {
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			return x.Value
		}
	}
	return ""
}

// Values returns all values for name.
func (h Headers) Values(name string) []string {
	var out []string
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			out = append(out, x.Value)
		}
	}
	return out
}

// Set replaces all values for name with value.
func (h *Headers) Set(name, value string) {
	h.Del(name)
	*h = append(*h, Header{name, value})
}

// Add appends a value.
func (h *Headers) Add(name, value string) { *h = append(*h, Header{name, value}) }

// Del removes all values for name.
func (h *Headers) Del(name string) {
	out := (*h)[:0]
	for _, x := range *h {
		if !strings.EqualFold(x.Name, name) {
			out = append(out, x)
		}
	}
	*h = out
}

func writeHeaders(w *wire.Writer, h Headers) {
	w.Uvarint(uint64(len(h)))
	for _, x := range h {
		w.String(x.Name)
		w.String(x.Value)
	}
}

func readHeaders(r *wire.Reader) Headers {
	n := r.Uvarint()
	if n > uint64(r.Len()) {
		r.U8()
		r.BytesRef()
		return nil
	}
	h := make(Headers, 0, n)
	for i := uint64(0); i < n && r.Err() == nil; i++ {
		h = append(h, Header{r.String(), r.String()})
	}
	return h
}

// Request is the request view passed to request hooks.
type Request struct {
	ID         uint64
	Method     string
	URL        string
	Proto      string
	ClientAddr string
	Headers    Headers
	Body       []byte
	HasBody    bool // false when the body was not provided (not requested or too large)
}

func (q *Request) Encode(b []byte) []byte {
	w := wire.Writer{B: b}
	w.U8(1)
	w.Uvarint(q.ID)
	w.String(q.Method)
	w.String(q.URL)
	w.String(q.Proto)
	w.String(q.ClientAddr)
	writeHeaders(&w, q.Headers)
	w.OptBytes(q.Body, q.HasBody)
	return w.B
}

func DecodeRequest(b []byte) (*Request, error) {
	r := wire.NewReader(b)
	_ = r.U8()
	q := &Request{ID: r.Uvarint(), Method: r.String(), URL: r.String(), Proto: r.String(), ClientAddr: r.String()}
	q.Headers = readHeaders(r)
	q.Body, q.HasBody = r.OptBytes()
	return q, r.Err()
}

// Response is the response view passed to response hooks.
type Response struct {
	ID            uint64
	RequestMethod string
	RequestURL    string
	Status        int
	Proto         string
	Headers       Headers
	Body          []byte
	HasBody       bool
}

func (p *Response) Encode(b []byte) []byte {
	w := wire.Writer{B: b}
	w.U8(1)
	w.Uvarint(p.ID)
	w.String(p.RequestMethod)
	w.String(p.RequestURL)
	w.Uvarint(uint64(p.Status))
	w.String(p.Proto)
	writeHeaders(&w, p.Headers)
	w.OptBytes(p.Body, p.HasBody)
	return w.B
}

func DecodeResponse(b []byte) (*Response, error) {
	r := wire.NewReader(b)
	_ = r.U8()
	p := &Response{ID: r.Uvarint(), RequestMethod: r.String(), RequestURL: r.String()}
	p.Status = int(r.Uvarint())
	p.Proto = r.String()
	p.Headers = readHeaders(r)
	p.Body, p.HasBody = r.OptBytes()
	return p, r.Err()
}

// ActionKind is what the host should do after a hook.
type ActionKind uint8

const (
	Continue ActionKind = 0 // no changes
	Modify   ActionKind = 1 // apply the fields set in Action.Fields
	Respond  ActionKind = 2 // short-circuit with a synthetic response (request hooks only)
)

// Action fields bitmask (which values to apply for Modify).
const (
	FieldMethod  uint32 = 1 << 0
	FieldURL     uint32 = 1 << 1
	FieldHeaders uint32 = 1 << 2
	FieldBody    uint32 = 1 << 3
	FieldStatus  uint32 = 1 << 4
)

// Action is returned by hooks.
type Action struct {
	Kind    ActionKind
	Fields  uint32
	Method  string
	URL     string
	Status  int
	Headers Headers
	Body    []byte
	Tags    []string
}

func (a *Action) Encode(b []byte) []byte {
	w := wire.Writer{B: b}
	w.U8(uint8(a.Kind))
	w.Uvarint(uint64(a.Fields))
	w.String(a.Method)
	w.String(a.URL)
	w.Uvarint(uint64(a.Status))
	writeHeaders(&w, a.Headers)
	w.Bytes(a.Body)
	w.Strings(a.Tags)
	return w.B
}

func DecodeAction(b []byte) (*Action, error) {
	if len(b) == 0 {
		return &Action{Kind: Continue}, nil
	}
	r := wire.NewReader(b)
	a := &Action{Kind: ActionKind(r.U8()), Fields: uint32(r.Uvarint())}
	a.Method = r.String()
	a.URL = r.String()
	a.Status = int(r.Uvarint())
	a.Headers = readHeaders(r)
	a.Body = r.Bytes()
	a.Tags = r.Strings()
	if a.Kind == Respond {
		a.Fields |= FieldStatus | FieldHeaders | FieldBody
	}
	return a, r.Err()
}
