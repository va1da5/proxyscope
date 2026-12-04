//go:build wasip1

// Package sdk is the Go SDK for writing ProxyScope WASM modules.
//
// Build a module with standard Go (1.24+):
//
//	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o mymodule.wasm .
//
// and drop the .wasm file into the proxy's modules directory. Modules are
// hot-reloaded when the file changes.
package sdk

import (
	"fmt"
	"unsafe"

	"proxyscope/internal/abi"
)

// Re-exported ABI types.
type (
	Request  = abi.Request
	Response = abi.Response
	Headers  = abi.Headers
	Header   = abi.Header
	Action   = abi.Action
)

// Module describes a module and its hooks. Set the Need* fields only when
// you must see bodies: buffering bodies adds latency and disables streaming.
type Module struct {
	Name        string
	Version     string
	Description string
	// Priority orders modules; lower runs first. Default 0.
	Priority int32

	OnRequest  func(*Request) Action
	OnResponse func(*Response) Action

	NeedRequestBody  bool
	NeedResponseBody bool
	// DecodeBodies asks the host to remove Content-Encoding (gzip, br, ...)
	// before passing bodies to the module.
	DecodeBodies bool
}

var (
	mod      *Module
	manifest []byte
	inbuf    []byte
	outbuf   []byte
)

// Register installs the module. Call it from an init function.
func Register(m Module) {
	mod = &m
	var flags uint32
	if m.OnRequest != nil {
		flags |= abi.HookRequest
	}
	if m.OnResponse != nil {
		flags |= abi.HookResponse
	}
	if m.NeedRequestBody {
		flags |= abi.NeedRequestBody
	}
	if m.NeedResponseBody {
		flags |= abi.NeedResponseBody
	}
	if m.DecodeBodies {
		flags |= abi.DecodeBodies
	}
	mf := abi.Manifest{Name: m.Name, Version: m.Version, Description: m.Description, Priority: m.Priority, Flags: flags}
	manifest = mf.Encode()
}

// ---- actions ----

// Continue leaves the exchange unchanged.
func Continue() Action { return Action{Kind: abi.Continue} }

// ModifyRequest applies all fields of r (method, URL, headers and, if
// r.HasBody, body).
func ModifyRequest(r *Request) Action {
	a := Action{Kind: abi.Modify, Fields: abi.FieldMethod | abi.FieldURL | abi.FieldHeaders,
		Method: r.Method, URL: r.URL, Headers: r.Headers}
	if r.HasBody {
		a.Fields |= abi.FieldBody
		a.Body = r.Body
	}
	return a
}

// ModifyResponse applies status, headers and (if r.HasBody) body of r.
func ModifyResponse(r *Response) Action {
	a := Action{Kind: abi.Modify, Fields: abi.FieldStatus | abi.FieldHeaders, Status: r.Status, Headers: r.Headers}
	if r.HasBody {
		a.Fields |= abi.FieldBody
		a.Body = r.Body
	}
	return a
}

// Respond short-circuits a request with a synthetic response. Only valid
// from OnRequest.
func Respond(status int, headers Headers, body []byte) Action {
	return Action{Kind: abi.Respond, Status: status, Headers: headers, Body: body}
}

// Tag returns a Continue action that attaches tags to the exchange.
func Tag(tags ...string) Action { return Action{Kind: abi.Continue, Tags: tags} }

// WithTags adds tags to any action.
func WithTags(a Action, tags ...string) Action {
	a.Tags = append(a.Tags, tags...)
	return a
}

// ---- logging ----

//go:wasmimport proxyscope log
func hostLog(level, ptr, n uint32)

func logAt(level uint32, msg string) {
	if len(msg) == 0 {
		return
	}
	b := []byte(msg)
	hostLog(level, uint32(uintptr(unsafe.Pointer(&b[0]))), uint32(len(b)))
}

func Debugf(format string, a ...any) { logAt(0, fmt.Sprintf(format, a...)) }
func Infof(format string, a ...any)  { logAt(1, fmt.Sprintf(format, a...)) }
func Warnf(format string, a ...any)  { logAt(2, fmt.Sprintf(format, a...)) }
func Errorf(format string, a ...any) { logAt(3, fmt.Sprintf(format, a...)) }

// ---- ABI exports ----

func pack(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&b[0])))<<32 | uint64(len(b))
}

//go:wasmexport pxy_abi_version
func pxyABIVersion() uint32 { return abi.Version }

//go:wasmexport pxy_info
func pxyInfo() uint64 {
	if mod == nil {
		return 0
	}
	return pack(manifest)
}

//go:wasmexport pxy_input
func pxyInput(size uint32) uint32 {
	if cap(inbuf) < int(size) || cap(inbuf) == 0 {
		inbuf = make([]byte, max(int(size), 4096))
	}
	inbuf = inbuf[:cap(inbuf)]
	return uint32(uintptr(unsafe.Pointer(&inbuf[0])))
}

func result(a Action) uint64 {
	if a.Kind == abi.Continue && len(a.Tags) == 0 {
		return 0
	}
	outbuf = a.Encode(outbuf[:0])
	return pack(outbuf)
}

//go:wasmexport pxy_on_request
func pxyOnRequest(n uint32) uint64 {
	if mod == nil || mod.OnRequest == nil {
		return 0
	}
	req, err := abi.DecodeRequest(inbuf[:n])
	if err != nil {
		Errorf("decode request: %v", err)
		return 0
	}
	return result(mod.OnRequest(req))
}

//go:wasmexport pxy_on_response
func pxyOnResponse(n uint32) uint64 {
	if mod == nil || mod.OnResponse == nil {
		return 0
	}
	resp, err := abi.DecodeResponse(inbuf[:n])
	if err != nil {
		Errorf("decode response: %v", err)
		return 0
	}
	return result(mod.OnResponse(resp))
}
