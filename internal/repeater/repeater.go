// Package repeater sends user-crafted requests (from the GUI's repeater
// scripts) directly to upstream servers and optionally records them.
package repeater

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

const (
	defaultTimeout = 30 * time.Second
	maxTimeout     = 5 * time.Minute
	// maxDrain bounds how much of an oversized response is read (and
	// discarded) just to report its size.
	maxDrain = 64 << 20
	maxBatch = 1000
)

// Request is one request to send.
type Request struct {
	Method          string           `json:"method"`
	URL             string           `json:"url"`
	Headers         []capture.Header `json:"headers"`
	Body            string           `json:"body,omitempty"`
	BodyBase64      string           `json:"bodyBase64,omitempty"`
	TimeoutMs       int              `json:"timeoutMs,omitempty"`
	FollowRedirects bool             `json:"followRedirects,omitempty"`
	Record          bool             `json:"record,omitempty"`
	RunID           string           `json:"runId,omitempty"`
	Tags            []string         `json:"tags,omitempty"`
}

// Result is the outcome of one request.
type Result struct {
	Status      int              `json:"status"`
	StatusText  string           `json:"statusText,omitempty"`
	Proto       string           `json:"proto,omitempty"`
	Headers     []capture.Header `json:"headers"`
	Body        string           `json:"body,omitempty"`       // decoded text body
	BodyBase64  string           `json:"bodyBase64,omitempty"` // decoded binary body
	Size        int64            `json:"size"`                 // wire size of the response body
	Truncated   bool             `json:"truncated,omitempty"`
	TimeMs      float64          `json:"timeMs"`
	FirstByteMs float64          `json:"firstByteMs"`
	Error       string           `json:"error,omitempty"`
	ExchangeID  uint64           `json:"exchangeId,omitempty"`
}

// Sender performs repeater requests.
type Sender struct {
	client  *http.Client
	follow  *http.Client
	rec     *store.Recorder
	maxBody int64
}

// New creates a sender. maxBody bounds the response body returned to the
// GUI and recorded (the proxy's -max-body).
func New(rec *store.Recorder, maxBody int64, insecure bool) *Sender {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // send exactly the headers the script set
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure},
	}
	noFollow := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Sender{
		client:  &http.Client{Transport: tr, CheckRedirect: noFollow},
		follow:  &http.Client{Transport: tr},
		rec:     rec,
		maxBody: maxBody,
	}
}

func validMethod(m string) bool {
	if m == "" || len(m) > 32 {
		return false
	}
	for _, c := range m {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
			return false
		}
	}
	return true
}

var skipHeaders = map[string]bool{
	"content-length": true, "connection": true, "proxy-connection": true,
	"keep-alive": true, "transfer-encoding": true, "te": true, "upgrade": true,
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Send performs one request. Problems with the request itself or the
// network are reported in Result.Error rather than as a Go error.
func (s *Sender) Send(ctx context.Context, rq Request) Result {
	res := Result{Headers: []capture.Header{}}
	method := strings.ToUpper(strings.TrimSpace(rq.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !validMethod(method) {
		res.Error = fmt.Sprintf("invalid method %q", rq.Method)
		return res
	}
	u, err := url.Parse(strings.TrimSpace(rq.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		res.Error = fmt.Sprintf("invalid URL %q (must be absolute http:// or https://)", rq.URL)
		return res
	}
	var body []byte
	if rq.BodyBase64 != "" {
		if body, err = base64.StdEncoding.DecodeString(rq.BodyBase64); err != nil {
			res.Error = "bodyBase64 is not valid base64"
			return res
		}
	} else {
		body = []byte(rq.Body)
	}

	timeout := defaultTimeout
	if rq.TimeoutMs > 0 {
		timeout = min(time.Duration(rq.TimeoutMs)*time.Millisecond, maxTimeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if len(body) == 0 {
		req.Body = http.NoBody
		req.ContentLength = 0
	}
	for _, h := range rq.Headers {
		name := strings.TrimSpace(h.Name)
		if name == "" || skipHeaders[strings.ToLower(name)] {
			continue
		}
		if strings.EqualFold(name, "Host") {
			req.Host = h.Value
			continue
		}
		req.Header.Add(name, h.Value)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header["User-Agent"] = []string{""} // don't add Go's default UA
	}

	ex := &capture.Exchange{
		Kind: capture.KindHTTP, StartedAt: time.Now(),
		ClientAddr: "repeater",
		Request: capture.Request{
			Method: method, URL: u.String(), Proto: "HTTP/1.1",
			Message: capture.Message{Headers: capture.HeadersFrom(req.Header), BodySize: int64(len(body))},
		},
	}
	if req.Host != "" {
		ex.Request.Headers = append([]capture.Header{{Name: "Host", Value: req.Host}}, ex.Request.Headers...)
	}
	ex.Request.Body = body
	if int64(len(body)) > s.maxBody {
		ex.Request.Body, ex.Request.Truncated = body[:s.maxBody], true
	}

	client := s.client
	if rq.FollowRedirects {
		client = s.follow
	}
	start := time.Now()
	resp, err := client.Do(req)
	firstByte := time.Since(start)
	res.FirstByteMs = ms(firstByte)
	if err != nil {
		res.Error = err.Error()
		var ue *url.Error
		if errors.As(err, &ue) && ue.Timeout() {
			res.Error = fmt.Sprintf("timed out after %s", timeout)
		}
		res.TimeMs = ms(time.Since(start))
		s.record(rq, ex, nil, nil, firstByte, time.Since(start), res.Error, &res)
		return res
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBody+1))
	size := int64(len(raw))
	if int64(len(raw)) > s.maxBody {
		raw = raw[:s.maxBody]
		res.Truncated = true
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrain))
		size += n
	}
	elapsed := time.Since(start)
	res.TimeMs = ms(elapsed)
	res.Status = resp.StatusCode
	res.StatusText = http.StatusText(resp.StatusCode)
	res.Proto = resp.Proto
	res.Headers = capture.HeadersFrom(resp.Header)
	res.Size = size
	errMsg := ""
	if err != nil {
		errMsg = "reading response body: " + err.Error()
		res.Error = errMsg
	}

	decoded := raw
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !res.Truncated {
		if d, derr := capture.DecodeBody(raw, enc); derr == nil {
			decoded = d
		}
	}
	if utf8.Valid(decoded) {
		res.Body = string(decoded)
	} else {
		res.BodyBase64 = base64.StdEncoding.EncodeToString(decoded)
	}
	s.record(rq, ex, resp, raw, firstByte, elapsed, errMsg, &res)
	return res
}

func (s *Sender) record(rq Request, ex *capture.Exchange, resp *http.Response, raw []byte, firstByte, total time.Duration, errMsg string, res *Result) {
	if !rq.Record || s.rec == nil {
		return
	}
	ex.ID = s.rec.NextID()
	ex.Tags = append([]string{"repeater"}, rq.Tags...)
	if rq.RunID != "" {
		ex.Tags = append(ex.Tags, "run:"+rq.RunID)
	}
	ex.Timing = capture.Timing{FirstByte: firstByte, Completed: total}
	ex.Error = errMsg
	if resp != nil {
		ex.Request.Proto = resp.Proto
		ex.HasResponse = true
		ex.Response = capture.Response{Status: resp.StatusCode, Proto: resp.Proto, Message: capture.Message{
			Headers: capture.HeadersFrom(resp.Header), Body: raw, BodySize: res.Size, Truncated: res.Truncated,
		}}
	}
	s.rec.Submit(ex)
	res.ExchangeID = ex.ID
}

// MaxBatch is the largest number of requests accepted in one batch.
func MaxBatch() int { return maxBatch }

// Close releases idle connections.
func (s *Sender) Close() { s.client.CloseIdleConnections() }
