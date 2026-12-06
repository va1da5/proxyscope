package repeater

import (
	"bufio"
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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"proxyscope/internal/capture"
)

// maxRawRequest bounds the bytes a raw request may contain.
const maxRawRequest = 64 << 20

// RawRequest is a byte-exact HTTP/1.x request written to a fresh connection.
type RawRequest struct {
	// Target is where to connect: http(s)://host[:port]. Only scheme, host
	// and port are used; the request line and Host header come from Raw.
	Target string `json:"target"`
	// RawBase64 holds the request bytes (preferred); Raw is used otherwise.
	RawBase64 string `json:"rawBase64,omitempty"`
	Raw       string `json:"raw,omitempty"`
	// UpdateContentLength sets Content-Length to the body length (adds it
	// when a body is present, unless Transfer-Encoding is used).
	UpdateContentLength bool `json:"updateContentLength"`
	// NormalizeCRLF rewrites header-section line endings to CRLF and makes
	// sure the header section is terminated. The body is never changed.
	NormalizeCRLF bool `json:"normalizeCRLF"`
	// Insecure skips TLS certificate verification.
	Insecure bool `json:"insecure,omitempty"`
	// SNI overrides the TLS server name (default: the target host).
	SNI       string   `json:"sni,omitempty"`
	TimeoutMs int      `json:"timeoutMs,omitempty"`
	Record    bool     `json:"record,omitempty"`
	Tags      []string `json:"tags,omitempty"`
}

// RawResult is the outcome of a raw request.
type RawResult struct {
	Result
	ConnectMs float64 `json:"connectMs"`
	// SentRaw / SentRawBase64: the exact bytes written (after CRLF and
	// Content-Length processing).
	SentRaw       string `json:"sentRaw,omitempty"`
	SentRawBase64 string `json:"sentRawBase64,omitempty"`
	// RawResponse / RawResponseBase64: the response bytes as received,
	// including the status line, headers and the (possibly chunked) body.
	RawResponse       string `json:"rawResponse,omitempty"`
	RawResponseBase64 string `json:"rawResponseBase64,omitempty"`
	RawTruncated      bool   `json:"rawTruncated,omitempty"`
	TLSVersion        string `json:"tlsVersion,omitempty"`
	RemoteAddr        string `json:"remoteAddr,omitempty"`
}

func textOrBase64(b []byte) (string, string) {
	if utf8.Valid(b) {
		return string(b), ""
	}
	return "", base64.StdEncoding.EncodeToString(b)
}

// splitHead splits raw bytes into the header section (without the blank
// line), the blank-line separator ("\r\n\r\n" or "\n\n") and the body.
// sep is empty when there is no blank line.
func splitHead(b []byte) (head []byte, sep string, body []byte) {
	i := bytes.Index(b, []byte("\r\n\r\n"))
	j := bytes.Index(b, []byte("\n\n"))
	switch {
	case i >= 0 && (j < 0 || i < j):
		return b[:i], "\r\n\r\n", b[i+4:]
	case j >= 0:
		return b[:j], "\n\n", b[j+2:]
	}
	return b, "", nil
}

// PrepareRaw applies CRLF normalization and Content-Length updates. With
// both disabled the bytes are returned unchanged.
func PrepareRaw(in []byte, normalizeCRLF, updateContentLength bool) []byte {
	out := in
	if normalizeCRLF {
		out = normalizeHead(out)
	}
	if updateContentLength {
		out = fixContentLength(out)
	}
	return out
}

// normalizeHead rewrites header-section line endings to CRLF and terminates
// the header section. The body is left byte-for-byte unchanged.
func normalizeHead(in []byte) []byte {
	head, _, body := splitHead(in)
	lines := strings.Split(string(head), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	for len(lines) > 1 && lines[len(lines)-1] == "" { // trailing newlines without a body
		lines = lines[:len(lines)-1]
	}
	var buf bytes.Buffer
	buf.WriteString(strings.Join(lines, "\r\n"))
	buf.WriteString("\r\n\r\n")
	buf.Write(body)
	return buf.Bytes()
}

// fixContentLength sets Content-Length to the body length, editing only that
// header line (other bytes, including line endings, are preserved). A header
// is added when neither Content-Length nor Transfer-Encoding is set and there
// is a body or the method expects one (POST/PUT/PATCH get "0", as net/http
// sends; servers answer 411 Length Required otherwise).
func fixContentLength(in []byte) []byte {
	head, sep, body := splitHead(in)
	if sep == "" {
		return in // no header terminator: leave malformed input alone
	}
	lines := bytes.SplitAfter(head, []byte("\n"))
	eol := []byte("\r\n")
	if len(lines) > 0 && bytes.HasSuffix(lines[0], []byte("\n")) && !bytes.HasSuffix(lines[0], []byte("\r\n")) {
		eol = []byte("\n")
	}
	found, te := false, false
	for i := 1; i < len(lines); i++ {
		name, _, ok := bytes.Cut(lines[i], []byte(":"))
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(string(name))) {
		case "content-length":
			ending := lines[i][len(bytes.TrimRight(lines[i], "\r\n")):]
			lines[i] = append(append(append([]byte{}, name...), ": "+strconv.Itoa(len(body))...), ending...)
			found = true
		case "transfer-encoding":
			te = true
		}
	}
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l)
	}
	method := ""
	if f := bytes.Fields(lines[0]); len(f) > 0 {
		method = strings.ToUpper(string(f[0]))
	}
	if !found && !te && (len(body) > 0 || method == "POST" || method == "PUT" || method == "PATCH") {
		buf.Write(eol)
		buf.WriteString("Content-Length: " + strconv.Itoa(len(body)))
	}
	buf.WriteString(sep)
	buf.Write(body)
	return buf.Bytes()
}

// capWriter keeps the first n bytes written to it.
type capWriter struct {
	buf       bytes.Buffer
	n         int
	truncated bool
}

func (c *capWriter) Write(p []byte) (int, error) {
	if room := c.n - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

// SendRaw writes a raw request to a new connection and reads one response.
func (s *Sender) SendRaw(ctx context.Context, rq RawRequest) RawResult {
	res := RawResult{Result: Result{Headers: []capture.Header{}}}
	u, err := url.Parse(strings.TrimSpace(rq.Target))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		res.Error = fmt.Sprintf("invalid target %q (use http://host[:port] or https://host[:port])", rq.Target)
		return res
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	var raw []byte
	if rq.RawBase64 != "" {
		if raw, err = base64.StdEncoding.DecodeString(rq.RawBase64); err != nil {
			res.Error = "rawBase64 is not valid base64"
			return res
		}
	} else {
		raw = []byte(rq.Raw)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		res.Error = "the request is empty"
		return res
	}
	if len(raw) > maxRawRequest {
		res.Error = "the request is too large"
		return res
	}
	raw = PrepareRaw(raw, rq.NormalizeCRLF, rq.UpdateContentLength)
	res.SentRaw, res.SentRawBase64 = textOrBase64(raw)

	timeout := defaultTimeout
	if rq.TimeoutMs > 0 {
		timeout = min(time.Duration(rq.TimeoutMs)*time.Millisecond, maxTimeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	addr := net.JoinHostPort(host, port)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = netErr(err, timeout)
		res.TimeMs = ms(time.Since(start))
		s.recordRaw(rq, u, raw, nil, nil, &res, start)
		return res
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	res.RemoteAddr = conn.RemoteAddr().String()

	if u.Scheme == "https" {
		sni := rq.SNI
		if sni == "" {
			sni = host
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: rq.Insecure,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			res.Error = "TLS handshake failed: " + netErr(err, timeout)
			res.TimeMs = ms(time.Since(start))
			s.recordRaw(rq, u, raw, nil, nil, &res, start)
			return res
		}
		res.TLSVersion = tls.VersionName(tc.ConnectionState().Version)
		conn = tc
	}
	res.ConnectMs = ms(time.Since(start))

	if _, err := conn.Write(raw); err != nil {
		res.Error = "writing request: " + netErr(err, timeout)
		res.TimeMs = ms(time.Since(start))
		s.recordRaw(rq, u, raw, nil, nil, &res, start)
		return res
	}

	// Tee everything read into a capped buffer to report the exact bytes.
	rawResp := &capWriter{n: int(s.maxBody) + 256<<10}
	br := bufio.NewReader(io.TeeReader(conn, rawResp))
	method := http.MethodGet
	if f := strings.Fields(strings.SplitN(string(raw), "\n", 2)[0]); len(f) > 0 {
		method = f[0]
	}
	var resp *http.Response
	firstByte := false
	for {
		resp, err = http.ReadResponse(br, &http.Request{Method: method})
		if !firstByte {
			firstByte = true
			res.FirstByteMs = ms(time.Since(start))
		}
		// Skip interim 1xx responses (but not 101 Switching Protocols).
		if err == nil && resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			continue
		}
		break
	}
	var body []byte
	if err != nil {
		if rawResp.buf.Len() == 0 {
			res.Error = "no response: " + netErr(err, timeout)
		} else {
			res.Error = "could not parse the response: " + err.Error()
		}
	} else {
		res.Status = resp.StatusCode
		res.StatusText = http.StatusText(resp.StatusCode)
		res.Proto = resp.Proto
		res.Headers = capture.HeadersFrom(resp.Header)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			var rerr error
			body, rerr = io.ReadAll(io.LimitReader(resp.Body, s.maxBody+1))
			res.Size = int64(len(body))
			if int64(len(body)) > s.maxBody {
				body = body[:s.maxBody]
				res.Truncated = true
				n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrain))
				res.Size += n
			}
			if rerr != nil {
				res.Error = "reading response body: " + netErr(rerr, timeout)
			}
		}
		decoded := body
		if enc := resp.Header.Get("Content-Encoding"); enc != "" && !res.Truncated {
			if d, derr := capture.DecodeBody(body, enc); derr == nil {
				decoded = d
			}
		}
		res.Body, res.BodyBase64 = textOrBase64(decoded)
	}
	res.TimeMs = ms(time.Since(start))
	res.RawResponse, res.RawResponseBase64 = textOrBase64(rawResp.buf.Bytes())
	res.RawTruncated = rawResp.truncated
	s.recordRaw(rq, u, raw, resp, body, &res, start)
	return res
}

func netErr(err error, timeout time.Duration) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return fmt.Sprintf("timed out after %s", timeout)
	}
	return err.Error()
}

// recordRaw stores the exchange in the live capture (best effort parsing of
// the request bytes; malformed requests are recorded with an error).
func (s *Sender) recordRaw(rq RawRequest, target *url.URL, raw []byte, resp *http.Response, body []byte, res *RawResult, start time.Time) {
	if !rq.Record || s.rec == nil {
		return
	}
	ex := &capture.Exchange{
		ID: s.rec.NextID(), Kind: capture.KindHTTP, StartedAt: start, ClientAddr: "repeater (raw)",
		Tags:  append([]string{"repeater", "raw"}, rq.Tags...),
		Error: res.Error,
		Timing: capture.Timing{
			RequestSent: time.Duration(res.ConnectMs * float64(time.Millisecond)),
			FirstByte:   time.Duration(res.FirstByteMs * float64(time.Millisecond)),
			Completed:   time.Duration(res.TimeMs * float64(time.Millisecond)),
		},
		TLS: capture.TLSInfo{ServerName: rq.SNI},
	}
	if req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw))); err == nil {
		reqBody, _ := io.ReadAll(io.LimitReader(req.Body, s.maxBody))
		u := *target
		u.Path, u.RawPath, u.RawQuery = req.URL.Path, req.URL.RawPath, req.URL.RawQuery
		if req.URL.IsAbs() {
			u = *req.URL
		}
		hs := capture.HeadersFrom(req.Header)
		if req.Host != "" {
			hs = append([]capture.Header{{Name: "Host", Value: req.Host}}, hs...)
		}
		ex.Request = capture.Request{Method: req.Method, URL: u.String(), Proto: req.Proto,
			Message: capture.Message{Headers: hs, Body: reqBody, BodySize: int64(len(reqBody))}}
	} else {
		line := strings.SplitN(string(raw), "\n", 2)[0]
		ex.Request = capture.Request{Method: "RAW", URL: target.String(), Proto: "HTTP/1.1",
			Message: capture.Message{Body: raw, BodySize: int64(len(raw))}}
		if ex.Error == "" {
			ex.Error = "malformed request: " + strings.TrimSpace(line)
		}
	}
	if resp != nil {
		ex.HasResponse = true
		ex.Response = capture.Response{Status: resp.StatusCode, Proto: resp.Proto, Message: capture.Message{
			Headers: capture.HeadersFrom(resp.Header), Body: body, BodySize: res.Size, Truncated: res.Truncated,
		}}
	}
	s.rec.Submit(ex)
	res.ExchangeID = ex.ID
}
