package proxy

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"proxyscope/internal/capture"
	"proxyscope/internal/intercept"
)

// SetInterceptor enables live interception (nil disables it).
func (p *Proxy) SetInterceptor(m *intercept.Manager) { p.icpt = m }

// Headers that are derived from the body/framing and set automatically.
var autoHeaders = map[string]bool{"Content-Length": true, "Transfer-Encoding": true}

func headLines(h http.Header, skip map[string]bool) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		if !skip[http.CanonicalHeaderKey(k)] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var lines []string
	for _, k := range keys {
		for _, v := range h[k] {
			lines = append(lines, k+": "+v)
		}
	}
	return lines
}

func setBody(m *intercept.Message, body []byte) {
	if utf8.Valid(body) {
		m.Body = string(body)
	} else {
		m.Binary = true
		m.BodyBase64 = encodeB64(body)
	}
}

// requestMessage renders a request as an editable HTTP/1.1 message.
func requestMessage(r *http.Request, body []byte) *intercept.Message {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	lines := append([]string{fmt.Sprintf("%s %s HTTP/1.1", r.Method, r.URL.RequestURI()), "Host: " + host}, headLines(r.Header, autoHeaders)...)
	m := &intercept.Message{Head: strings.Join(lines, "\n")}
	setBody(m, body)
	return m
}

// responseMessage renders a response; compressed bodies are decoded so they
// can be edited (the returned body is what the message shows).
func responseMessage(res *http.Response, body []byte) (*intercept.Message, []byte) {
	skip := map[string]bool{"Content-Length": true, "Transfer-Encoding": true}
	shown := body
	decodedFrom := ""
	if enc := res.Header.Get("Content-Encoding"); enc != "" && len(body) > 0 {
		if d, err := capture.DecodeBody(body, enc); err == nil {
			shown, decodedFrom = d, enc
			skip["Content-Encoding"] = true
		}
	}
	text := http.StatusText(res.StatusCode)
	if parts := strings.SplitN(res.Status, " ", 2); len(parts) == 2 {
		text = parts[1]
	}
	lines := append([]string{fmt.Sprintf("HTTP/1.1 %d %s", res.StatusCode, text)}, headLines(res.Header, skip)...)
	m := &intercept.Message{Head: strings.Join(lines, "\n"), DecodedFrom: decodedFrom}
	setBody(m, shown)
	return m, shown
}

func decisionBody(d intercept.Decision, orig *intercept.Message, base []byte) []byte {
	if d.KeepBody || orig.Binary {
		return base
	}
	return []byte(d.Body)
}

// applyRequestEdit rewrites r from an edited message. The destination only
// changes when the request line uses an absolute URL; editing Host changes
// the Host header that is sent.
func applyRequestEdit(r *http.Request, d intercept.Decision, orig *intercept.Message, base []byte) error {
	ph, err := intercept.ParseRequestHead(d.Head)
	if err != nil {
		return err
	}
	if strings.HasPrefix(ph.Target, "http://") || strings.HasPrefix(ph.Target, "https://") {
		u, err := url.Parse(ph.Target)
		if err != nil {
			return err
		}
		r.URL = u
		r.Host = u.Host
	} else {
		u, err := url.ParseRequestURI(ph.Target)
		if err != nil {
			return err
		}
		r.URL.Path, r.URL.RawPath, r.URL.RawQuery = u.Path, u.RawPath, u.RawQuery
	}
	if ph.Host != "" {
		r.Host = ph.Host
	}
	r.Method = ph.Method
	r.Header = ph.Header
	body := decisionBody(d, orig, base)
	r.TransferEncoding = nil
	r.ContentLength = int64(len(body))
	if len(body) == 0 {
		r.Body = http.NoBody
	} else {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return nil
}

// applyResponseHead replaces res's status, headers and body.
func applyResponseHead(res *http.Response, head string, body []byte) error {
	ph, err := intercept.ParseResponseHead(head)
	if err != nil {
		return err
	}
	text := ph.StatusText
	if text == "" {
		text = http.StatusText(ph.Status)
	}
	res.StatusCode = ph.Status
	res.Status = fmt.Sprintf("%d %s", ph.Status, text)
	ph.Header.Del("Transfer-Encoding")
	ph.Header.Set("Content-Length", strconv.Itoa(len(body)))
	res.Header = ph.Header
	res.TransferEncoding = nil
	res.ContentLength = int64(len(body))
	res.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

func dropMessage(d intercept.Decision) intercept.Message {
	if d.Response != nil && strings.TrimSpace(d.Response.Head) != "" {
		return *d.Response
	}
	return intercept.DefaultDropResponse
}

func reasonTag(prefix string, d intercept.Decision) []string {
	tags := []string{prefix}
	if d.Reason != "" {
		tags = append(tags, "intercept:"+d.Reason)
	}
	return tags
}

// interceptRequest holds the request for review. It returns true when the
// request was answered by the proxy (dropped).
func (p *Proxy) interceptRequest(w http.ResponseWriter, r *http.Request, st *exState) bool {
	ex := st.ex
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		data, rest, complete, err := readUpTo(r.Body, p.cfg.MaxBody)
		if err != nil {
			return false
		}
		r.Body = rest
		if !complete {
			ex.Tags = append(ex.Tags, "intercept:skipped-large")
			return false
		}
		body = data
	}
	msg := requestMessage(r, body)
	it := &intercept.Item{ExchangeID: ex.ID, Phase: intercept.PhaseRequest, Method: r.Method, URL: r.URL.String(), Message: msg}
	d := p.icpt.Hold(r.Context(), it)
	ex.Tags = append(ex.Tags, reasonTag("intercepted", d)...)
	st.interceptResponse = d.InterceptResponse || (d.Reason == "" && p.icpt.InterceptResponses())

	if d.Action == "drop" {
		resp := dropMessage(d)
		ph, err := intercept.ParseResponseHead(resp.Head)
		if err != nil {
			ph, _ = intercept.ParseResponseHead(intercept.DefaultDropResponse.Head)
			resp = intercept.DefaultDropResponse
		}
		rb := []byte(resp.Body)
		ph.Header.Del("Transfer-Encoding")
		ph.Header.Set("Content-Length", strconv.Itoa(len(rb)))
		for k, v := range ph.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(ph.Status)
		w.Write(rb)
		ex.Request.Method, ex.Request.URL, ex.Request.Proto = r.Method, r.URL.String(), r.Proto
		ex.Request.Headers = capture.HeadersFrom(r.Header)
		ex.Request.Body, ex.Request.BodySize = body, int64(len(body))
		ex.HasResponse = true
		ex.Response = capture.Response{Status: ph.Status, Proto: "HTTP/1.1", Message: capture.Message{
			Headers: capture.HeadersFrom(ph.Header), Body: rb, BodySize: int64(len(rb)),
		}}
		ex.Tags = append(ex.Tags, "intercept:dropped")
		ex.Timing.FirstByte = time.Since(ex.StartedAt)
		st.finish("")
		return true
	}
	if d.Reason == "" && d.Edited(msg) {
		if err := applyRequestEdit(r, d, msg, body); err != nil {
			slog.Warn("intercept: could not apply request edit", "err", err)
			ex.Tags = append(ex.Tags, "intercept:edit-error")
		} else {
			ex.Tags = append(ex.Tags, "intercept:edited")
		}
	}
	return false
}

// interceptResponse holds the response for review and applies the decision.
func (p *Proxy) interceptResponse(res *http.Response, st *exState) error {
	ex := st.ex
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		ex.Tags = append(ex.Tags, "intercept:skipped-stream")
		return nil
	}
	var body []byte
	if res.Body != nil && res.Body != http.NoBody && res.Request.Method != http.MethodHead {
		data, rest, complete, err := readUpTo(res.Body, p.cfg.MaxBody)
		if err != nil {
			return err
		}
		res.Body = rest
		if !complete {
			ex.Tags = append(ex.Tags, "intercept:skipped-large")
			return nil
		}
		body = data
	}
	msg, shown := responseMessage(res, body)
	it := &intercept.Item{ExchangeID: ex.ID, Phase: intercept.PhaseResponse, Method: res.Request.Method,
		URL: res.Request.URL.String(), Status: res.StatusCode, Message: msg}
	d := p.icpt.Hold(res.Request.Context(), it)
	ex.Tags = append(ex.Tags, reasonTag("intercepted-response", d)...)
	switch {
	case d.Action == "drop":
		m := dropMessage(d)
		if err := applyResponseHead(res, m.Head, []byte(m.Body)); err != nil {
			dm := intercept.DefaultDropResponse
			applyResponseHead(res, dm.Head, []byte(dm.Body))
		}
		ex.Tags = append(ex.Tags, "intercept:response-dropped")
	case d.Reason == "" && d.Edited(msg):
		if err := applyResponseHead(res, d.Head, decisionBody(d, msg, shown)); err != nil {
			slog.Warn("intercept: could not apply response edit", "err", err)
			ex.Tags = append(ex.Tags, "intercept:edit-error")
		} else {
			ex.Tags = append(ex.Tags, "intercept:response-edited")
		}
	}
	return nil
}

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
