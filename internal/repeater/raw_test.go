package repeater

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/store"
)

func TestPrepareRaw(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		crlf, cl bool
		want     string
	}{
		{"untouched", "GET / HTTP/1.1\nHost: a\n\n", false, false, "GET / HTTP/1.1\nHost: a\n\n"},
		{"crlf", "GET / HTTP/1.1\nHost: a\n", true, false, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"crlf keeps body", "POST / HTTP/1.1\nHost: a\n\nline1\nline2", true, false, "POST / HTTP/1.1\r\nHost: a\r\n\r\nline1\nline2"},
		{"cl fix", "POST / HTTP/1.1\r\nContent-Length: 99\r\nX: y\r\n\r\nabc", false, true, "POST / HTTP/1.1\r\nContent-Length: 3\r\nX: y\r\n\r\nabc"},
		{"cl keeps lf endings", "POST / HTTP/1.1\nHost: a\n\nabcd", false, true, "POST / HTTP/1.1\nHost: a\nContent-Length: 4\n\nabcd"},
		{"cl add", "POST / HTTP/1.1\nHost: a\n\nabcd", true, true, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nabcd"},
		{"cl with te untouched", "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false, true, "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"no body no cl", "GET / HTTP/1.1\r\nHost: a\r\n\r\n", true, true, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"empty post gets cl 0", "POST / HTTP/1.1\r\nHost: a\r\n\r\n", false, true, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"},
		{"empty post existing cl kept at 0", "POST / HTTP/1.1\nContent-Length: 5\n\n", false, true, "POST / HTTP/1.1\nContent-Length: 0\n\n"},
		{"empty delete no cl", "DELETE / HTTP/1.1\r\nHost: a\r\n\r\n", false, true, "DELETE / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"malformed left alone", "GARBAGE", false, true, "GARBAGE"},
	}
	for _, c := range cases {
		if got := string(PrepareRaw([]byte(c.in), c.crlf, c.cl)); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// rawServer records the exact request bytes and replies with a fixed response.
func rawServer(t *testing.T, reply string, useTLS bool) (addr string, got chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		cert := httptest.NewTLSServer(http.NotFoundHandler())
		cfg := cert.TLS.Clone()
		cert.Close()
		ln = tls.NewListener(ln, cfg)
	}
	got = make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		b, _ := io.ReadAll(c) // read until the client pauses
		got <- b
		io.WriteString(c, reply)
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), got
}

func newSender(t *testing.T) (*Sender, *store.Manager) {
	mgr, err := store.NewManager(filepath.Join(t.TempDir(), "c"))
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := store.NewRecorder(mgr, store.NewHub(), 64)
	t.Cleanup(func() { rec.Close(); mgr.Close() })
	return New(rec, 1<<20, false), mgr
}

func TestSendRawByteExact(t *testing.T) {
	s, mgr := newSender(t)
	addr, got := rawServer(t, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nX-Odd:  spaced \r\n\r\n5\r\nhello\r\n0\r\n\r\n", false)
	// Odd casing, header order and a Host that differs from the target.
	raw := "POST /p?q=1 HTTP/1.1\nhost: other.test\nX-B: 2\nx-a: 1\n\n{\"k\":1}"
	res := s.SendRaw(context.Background(), RawRequest{Target: "http://" + addr, Raw: raw, NormalizeCRLF: true, UpdateContentLength: true, Record: true})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	sent := string(<-got)
	want := "POST /p?q=1 HTTP/1.1\r\nhost: other.test\r\nX-B: 2\r\nx-a: 1\r\nContent-Length: 7\r\n\r\n{\"k\":1}"
	if sent != want || res.SentRaw != want {
		t.Fatalf("server received %q, want %q (reported %q)", sent, want, res.SentRaw)
	}
	if res.Status != 200 || res.Body != "hello" {
		t.Fatalf("parsed response: %d %q", res.Status, res.Body)
	}
	if !strings.Contains(res.RawResponse, "5\r\nhello\r\n0\r\n\r\n") || !strings.Contains(res.RawResponse, "X-Odd:  spaced ") {
		t.Fatalf("raw response should be byte-exact (chunked framing, spacing): %q", res.RawResponse)
	}
	if res.ExchangeID == 0 {
		t.Fatal("expected recorded exchange")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && mgr.Live().Count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	ex, err := mgr.Live().Exchange(res.ExchangeID)
	if err != nil || ex.Request.Method != "POST" || !strings.HasSuffix(ex.Request.URL, "/p?q=1") || string(ex.Request.Body) != `{"k":1}` {
		t.Fatalf("recorded: %v %+v", err, ex)
	}
}

func TestSendRawMalformedAndErrors(t *testing.T) {
	s, _ := newSender(t)
	// Garbage response: raw bytes are still returned with a parse error.
	addr, got := rawServer(t, "NOT HTTP AT ALL\r\n\r\n", false)
	res := s.SendRaw(context.Background(), RawRequest{Target: "http://" + addr, Raw: "GET / HTTP/1.1\r\nHost: x\r\n\r\n"})
	<-got
	if !strings.Contains(res.Error, "could not parse") || !strings.Contains(res.RawResponse, "NOT HTTP AT ALL") {
		t.Fatalf("malformed response: %+v", res)
	}
	// Malformed request bytes are sent as-is when processing is off.
	addr, got = rawServer(t, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", false)
	res = s.SendRaw(context.Background(), RawRequest{Target: "http://" + addr, Raw: "GET  /\x00 HTTP/9\n\n"})
	if b := <-got; string(b) != "GET  /\x00 HTTP/9\n\n" || res.Status != 400 {
		t.Fatalf("malformed request bytes changed: %q status %d", b, res.Status)
	}
	// Bad target, refused connection, timeout.
	if r := s.SendRaw(context.Background(), RawRequest{Target: "ftp://x", Raw: "GET / HTTP/1.1\r\n\r\n"}); !strings.Contains(r.Error, "invalid target") {
		t.Fatalf("target: %q", r.Error)
	}
	if r := s.SendRaw(context.Background(), RawRequest{Target: "http://127.0.0.1:1", Raw: "GET / HTTP/1.1\r\n\r\n"}); r.Error == "" {
		t.Fatal("expected connection error")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() { c, _ := ln.Accept(); time.Sleep(time.Second); c.Close() }()
	if r := s.SendRaw(context.Background(), RawRequest{Target: "http://" + ln.Addr().String(), Raw: "GET / HTTP/1.1\r\n\r\n", TimeoutMs: 100}); !strings.Contains(r.Error, "timed out") {
		t.Fatalf("timeout: %q", r.Error)
	}
}

func TestSendRawTLSAndInterim(t *testing.T) {
	s, _ := newSender(t)
	addr, got := rawServer(t, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok", true)
	// Self-signed: fails without Insecure...
	res := s.SendRaw(context.Background(), RawRequest{Target: "https://" + addr, Raw: "GET / HTTP/1.1\r\nHost: x\r\n\r\n", TimeoutMs: 2000})
	if !strings.Contains(res.Error, "TLS handshake failed") {
		t.Fatalf("expected certificate error, got %+v", res.Error)
	}
	addr, got = rawServer(t, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok", true)
	res = s.SendRaw(context.Background(), RawRequest{Target: "https://" + addr, Raw: "GET / HTTP/1.1\r\nHost: x\r\n\r\n", Insecure: true, SNI: "example.test"})
	<-got
	if res.Error != "" || res.Status != 201 || res.Body != "ok" || res.TLSVersion == "" {
		t.Fatalf("tls + 100-continue: %+v", res)
	}
	if !strings.HasPrefix(res.RawResponse, "HTTP/1.1 100 Continue") {
		t.Fatal("raw response should include the interim response")
	}
}
