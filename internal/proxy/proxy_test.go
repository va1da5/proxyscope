package proxy

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/ca"
	"proxyscope/internal/capture"
	"proxyscope/internal/config"
	"proxyscope/internal/module"
	"proxyscope/internal/rules"
	"proxyscope/internal/store"
)

type env struct {
	t      *testing.T
	dir    string
	cfg    *config.Config
	ca     *ca.CA
	mgr    *store.Manager
	rec    *store.Recorder
	mods   *module.Manager
	rules  *rules.Store
	proxy  *Proxy
	addr   string
	client *http.Client
}

func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Parse([]string{"-data", dir, "-upstream-insecure", "-max-body", "1KiB"})
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	authority, err := ca.LoadOrCreate(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := store.NewManager(filepath.Join(dir, "captures"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.NewRecorder(mgr, store.NewHub(), 1024)
	if err != nil {
		t.Fatal(err)
	}
	mods, err := module.NewManager(context.Background(), cfg.ModulesDir, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	captureRules, err := rules.Load(filepath.Join(dir, "settings.json"), rules.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, authority, rec, mods, captureRules)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(ln)

	pool := x509.NewCertPool()
	pool.AddCert(authority.Root())
	pu, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: true,
	}}
	e := &env{t: t, dir: dir, cfg: cfg, ca: authority, mgr: mgr, rec: rec, mods: mods, rules: captureRules, proxy: p, addr: ln.Addr().String(), client: client}
	t.Cleanup(func() {
		ln.Close()
		p.Close()
		rec.Close()
		mods.Close(context.Background())
		mgr.Close()
	})
	return e
}

// waitFor polls the live session until fn returns true.
func (e *env) waitFor(fn func([]capture.Summary) bool) []capture.Summary {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		items := e.mgr.Live().List(store.Filter{})
		if fn(items) {
			return items
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("timed out waiting for capture; have %+v", e.mgr.Live().List(store.Filter{}))
	return nil
}

func TestPlainHTTPCapture(t *testing.T) {
	e := newEnv(t, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "echo:%s", b)
	}))
	defer up.Close()

	res, err := e.client.Post(up.URL+"/hello?x=1", "text/plain", strings.NewReader("ping"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "echo:ping" {
		t.Fatalf("unexpected body %q", body)
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 })
	ex, err := e.mgr.Live().Exchange(items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Request.Method != "POST" || !strings.HasSuffix(ex.Request.URL, "/hello?x=1") {
		t.Fatalf("bad request capture: %+v", ex.Request)
	}
	if string(ex.Request.Body) != "ping" || string(ex.Response.Body) != "echo:ping" || ex.Response.Status != 200 {
		t.Fatalf("bad body capture: req=%q resp=%q status=%d", ex.Request.Body, ex.Response.Body, ex.Response.Status)
	}
	if items[0].ContentType != "text/plain" {
		t.Fatalf("content type %q", items[0].ContentType)
	}
}

func TestHTTPSInterceptH1AndH2(t *testing.T) {
	e := newEnv(t, nil)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proto=%s", r.Proto)
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()

	// httptest uses 127.0.0.1; the CA issues an IP SAN certificate for it.
	res, err := e.client.Get(up.URL + "/secure")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Errorf("client<->proxy expected HTTP/2, got %s", res.Proto)
	}
	if string(body) != "proto=HTTP/2.0" {
		t.Errorf("proxy<->upstream expected HTTP/2, got %q", body)
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 })
	if !items[0].Intercepted || !strings.HasPrefix(items[0].URL, "https://") {
		t.Fatalf("expected intercepted https exchange: %+v", items[0])
	}

	// HTTP/1.1-only client.
	h1 := e.client.Transport.(*http.Transport).Clone()
	h1.ForceAttemptHTTP2 = false
	h1.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	h1.TLSClientConfig = &tls.Config{RootCAs: h1.TLSClientConfig.RootCAs, NextProtos: []string{"http/1.1"}}
	res, err = (&http.Client{Transport: h1}).Get(up.URL + "/h1")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.ProtoMajor != 1 {
		t.Errorf("expected HTTP/1.1, got %s", res.Proto)
	}
	e.waitFor(func(s []capture.Summary) bool { return len(s) == 2 })
}

func TestBodyTruncation(t *testing.T) {
	e := newEnv(t, nil) // max-body 1KiB
	big := strings.Repeat("a", 10_000)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, big)
	}))
	defer up.Close()
	res, err := e.client.Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if len(b) != len(big) {
		t.Fatalf("client got %d bytes, want %d", len(b), len(big))
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 })
	ex, _ := e.mgr.Live().Exchange(items[0].ID)
	if !ex.Response.Truncated || len(ex.Response.Body) != 1024 || ex.Response.BodySize != int64(len(big)) {
		t.Fatalf("truncation: truncated=%v captured=%d size=%d", ex.Response.Truncated, len(ex.Response.Body), ex.Response.BodySize)
	}
}

func TestWebSocketFrames(t *testing.T) {
	e := newEnv(t, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-WebSocket-Extensions") != "" {
			t.Errorf("extensions should have been stripped")
		}
		conn, brw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		h := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h[:]))
		brw.Flush()
		// read one masked frame and echo it unmasked
		hdr := make([]byte, 2)
		io.ReadFull(brw, hdr)
		n := int(hdr[1] & 0x7f)
		mask := make([]byte, 4)
		io.ReadFull(brw, mask)
		p := make([]byte, n)
		io.ReadFull(brw, p)
		for i := range p {
			p[i] ^= mask[i%4]
		}
		conn.Write(append([]byte{0x81, byte(n)}, p...))
		time.Sleep(100 * time.Millisecond)
	}))
	defer up.Close()

	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	host := strings.TrimPrefix(up.URL, "http://")
	fmt.Fprintf(c, "GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", host, host)
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 101 {
		t.Fatalf("status %d", res.StatusCode)
	}
	msg := []byte("hello")
	mask := []byte{1, 2, 3, 4}
	frame := []byte{0x81, 0x80 | byte(len(msg))}
	frame = append(frame, mask...)
	for i, b := range msg {
		frame = append(frame, b^mask[i%4])
	}
	c.Write(frame)
	echo := make([]byte, 2+len(msg))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo[2:]) != "hello" {
		t.Fatalf("echo %q", echo[2:])
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 && s[0].Frames >= 2 })
	if items[0].Kind != "websocket" || items[0].Status != 101 {
		t.Fatalf("bad ws summary %+v", items[0])
	}
	frames, err := e.mgr.Live().Frames(items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(frames[0].Payload) != "hello" || frames[0].Dir != capture.DirClientToServer ||
		string(frames[1].Payload) != "hello" || frames[1].Dir != capture.DirServerToClient {
		t.Fatalf("bad frames: %+v", frames)
	}
}

func TestTunnelWhenDenied(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MITMDeny = []string{"127.0.0.1"} })
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	tr := e.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	res, err := (&http.Client{Transport: tr}).Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	tr.CloseIdleConnections()
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 1 })
	if items[0].Kind != "tunnel" || items[0].RespSize == 0 {
		t.Fatalf("expected tunnel with bytes: %+v", items[0])
	}
}

func TestCaptureFileReopen(t *testing.T) {
	e := newEnv(t, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	defer up.Close()
	for i := 0; i < 5; i++ {
		res, err := e.client.Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	e.waitFor(func(s []capture.Summary) bool { return len(s) == 5 })
	live := e.mgr.Live()
	if err := e.rec.Rotate(); err != nil {
		t.Fatal(err)
	}
	// Corrupt the tail to simulate a crash mid-write; earlier records survive.
	f, _ := os.OpenFile(live.Path, os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte{0xff, 0xff, 0x00})
	f.Close()
	s, err := store.OpenSession(live.ID, live.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Count() != 5 {
		t.Fatalf("reopened count %d", s.Count())
	}
	items := s.List(store.Filter{})
	ex, err := s.Exchange(items[4].ID)
	if err != nil || string(ex.Response.Body) != "x" {
		t.Fatalf("reopen exchange: %v %+v", err, ex)
	}
}

func TestIgnoreMimeMetadata(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.rules.Set(rules.CaptureRules{IgnoreMime: []string{"image/*", "application/octet-stream"}}); err != nil {
		t.Fatal(err)
	}
	png := strings.Repeat("P", 500)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/img":
			w.Header().Set("Content-Type", "image/png")
			io.WriteString(w, png)
		default:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer up.Close()

	res, err := e.client.Get(up.URL + "/img")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != png {
		t.Fatal("client must still receive the full ignored body")
	}
	// Ignored request MIME type: upload body is not captured, response is.
	res, err = e.client.Post(up.URL+"/upload", "application/octet-stream", strings.NewReader("binarydata"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()

	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 2 })
	img, _ := e.mgr.Live().Exchange(items[0].ID)
	if !img.Response.Skipped || len(img.Response.Body) != 0 || img.Response.BodySize != int64(len(png)) || img.Response.Status != 200 {
		t.Fatalf("image response: skipped=%v body=%d size=%d", img.Response.Skipped, len(img.Response.Body), img.Response.BodySize)
	}
	if len(img.Response.Headers) == 0 {
		t.Fatal("headers must still be recorded in metadata mode")
	}
	up2, _ := e.mgr.Live().Exchange(items[1].ID)
	if !up2.Request.Skipped || len(up2.Request.Body) != 0 || up2.Request.BodySize != 10 {
		t.Fatalf("upload request: %+v", up2.Request.Message)
	}
	if up2.Response.Skipped || string(up2.Response.Body) != `{"ok":true}` {
		t.Fatalf("json response should be captured: %+v", up2.Response.Message)
	}
}

func TestIgnoreMimeDrop(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.rules.Set(rules.CaptureRules{IgnoreMime: []string{"text/css", "font/*"}, Mode: rules.ModeDrop}); err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case "/font":
			w.Header().Set("Content-Type", "font/woff2")
		default:
			w.Header().Set("Content-Type", "text/html")
		}
		io.WriteString(w, "content")
	}))
	defer up.Close()
	for _, path := range []string{"/style.css", "/font", "/page"} {
		res, err := e.client.Get(up.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != "content" {
			t.Fatalf("%s: client got %q", path, b)
		}
	}
	items := e.waitFor(func(s []capture.Summary) bool { return len(s) >= 1 })
	time.Sleep(100 * time.Millisecond)
	items = e.mgr.Live().List(store.Filter{})
	if len(items) != 1 || items[0].Path != "/page" {
		t.Fatalf("only /page should be recorded, got %+v", items)
	}
	if n := e.rules.Ignored(); n != 2 {
		t.Fatalf("ignored count %d, want 2", n)
	}
}

func TestScopeIncludeExclude(t *testing.T) {
	e := newEnv(t, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok:"+r.URL.Path)
	}))
	defer up.Close()
	host := strings.TrimPrefix(up.URL, "http://")
	if _, err := e.rules.SetScope(rules.Scope{
		Include: []string{"http://" + host + "/api"},
		Exclude: []string{host + "/api/health"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/users", "/api/health", "/web", "/api/orders?x=1"} {
		res, err := e.client.Get(up.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if !strings.HasPrefix(string(b), "ok:") {
			t.Fatalf("%s: out-of-scope requests must still be proxied, got %q", path, b)
		}
	}
	e.waitFor(func(s []capture.Summary) bool { return len(s) >= 2 })
	time.Sleep(100 * time.Millisecond)
	items := e.mgr.Live().List(store.Filter{})
	var paths []string
	for _, it := range items {
		paths = append(paths, it.Path)
	}
	if strings.Join(paths, ",") != "/api/users,/api/orders?x=1" {
		t.Fatalf("recorded %v", paths)
	}
	if n := e.rules.OutOfScope(); n != 2 {
		t.Fatalf("out-of-scope count %d, want 2", n)
	}
}

func TestScopeSkipsTLSInterception(t *testing.T) {
	e := newEnv(t, nil)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secret") }))
	defer up.Close()
	// 127.0.0.1 cannot match any include prefix, so the CONNECT is tunnelled.
	if _, err := e.rules.SetScope(rules.Scope{Include: []string{"*.example.com"}}); err != nil {
		t.Fatal(err)
	}
	tr := e.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	res, err := (&http.Client{Transport: tr}).Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	tr.CloseIdleConnections()
	if string(b) != "secret" {
		t.Fatalf("body %q", b)
	}
	issuer := res.TLS.PeerCertificates[0].Issuer.CommonName
	if strings.Contains(issuer, "ProxyScope") {
		t.Fatalf("out-of-scope host must not be intercepted (issuer %q)", issuer)
	}
	time.Sleep(150 * time.Millisecond)
	if n := e.mgr.Live().Count(); n != 0 {
		t.Fatalf("out-of-scope tunnel must not be recorded, have %d", n)
	}
	if e.rules.OutOfScope() != 1 {
		t.Fatalf("out-of-scope count %d", e.rules.OutOfScope())
	}
}

func buildModule(t *testing.T, name, outDir string) {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	cmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", filepath.Join(outDir, name+".wasm"), "./modules/examples/"+name)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building module %s: %v\n%s", name, err, out)
	}
}

func TestModules(t *testing.T) {
	if testing.Short() {
		t.Skip("builds wasm modules")
	}
	e := newEnv(t, nil)
	for _, m := range []string{"add-header", "block-hosts", "tag-errors"} {
		buildModule(t, m, e.cfg.ModulesDir)
	}
	e.mods.Scan(context.Background())
	if n := len(e.mods.Statuses()); n != 3 {
		t.Fatalf("loaded %d modules: %+v", n, e.mods.Statuses())
	}
	for _, s := range e.mods.Statuses() {
		if s.Error != "" {
			t.Fatalf("module error: %+v", s)
		}
	}

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		fmt.Fprintf(w, `{"error":"boom","hdr":%q}`, r.Header.Get("X-ProxyScope"))
	}))
	defer up.Close()

	res, err := e.client.Get(up.URL + "/api")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(b), `"hdr":"1"`) {
		t.Fatalf("add-header module did not modify request: %s", b)
	}

	// block-hosts answers without contacting upstream.
	res, err = e.client.Get("http://blocked.example/anything")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 from block-hosts, got %d", res.StatusCode)
	}

	items := e.waitFor(func(s []capture.Summary) bool { return len(s) == 2 })
	tags := map[string]bool{}
	for _, it := range items {
		for _, tg := range it.Tags {
			tags[tg] = true
		}
	}
	for _, want := range []string{"server-error", "json-error", "modified-by:add-header", "blocked", "responded-by:block-hosts"} {
		if !tags[want] {
			t.Errorf("missing tag %q in %v", want, tags)
		}
	}
}

func TestJSONCharsetModule(t *testing.T) {
	if testing.Short() {
		t.Skip("builds wasm modules")
	}
	e := newEnv(t, nil)
	buildModule(t, "json-charset", e.cfg.ModulesDir)
	e.mods.Scan(context.Background())

	// Answers with the content type in X-Reply-Type; the body is the one it received.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", r.Header.Get("X-Reply-Type"))
		io.WriteString(w, r.Header.Get("Content-Type"))
	}))
	defer up.Close()

	for in, want := range map[string]string{
		"application/json":                     "application/json; charset=utf-8",
		"Application/JSON;":                    "Application/JSON; charset=utf-8",
		"application/json; profile=x":          "application/json; profile=x; charset=utf-8",
		"application/json; Charset=iso-8859-1": "application/json; Charset=iso-8859-1",
		"application/json-seq":                 "application/json-seq",
		"text/plain":                           "text/plain",
	} {
		req, _ := http.NewRequest("POST", up.URL, strings.NewReader("{}"))
		req.Header.Set("Content-Type", in)
		req.Header.Set("X-Reply-Type", in)
		res, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != want {
			t.Errorf("request %q: upstream got %q, want %q", in, b, want)
		}
		if got := res.Header.Get("Content-Type"); got != want {
			t.Errorf("response %q: client got %q, want %q", in, got, want)
		}
	}
}

func BenchmarkProxyRoundTrip(b *testing.B) {
	t := &testing.T{}
	e := newEnv(t, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			res, err := e.client.Get(up.URL)
			if err != nil {
				b.Fatal(err)
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
	})
}

// Another machine that uses the proxy must not reach ProxyScope's own API, not even to read.
func TestOwnAPIIsClosedToOtherMachines(t *testing.T) {
	e := newEnv(t, nil)
	got := ""
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = "reached, header " + r.Header.Get("X-ProxyScope") })
	ui, other := httptest.NewServer(h), httptest.NewServer(h)
	defer ui.Close()
	defer other.Close()
	e.cfg.UIListen = strings.TrimPrefix(ui.URL, "http://")
	_, port, _ := net.SplitHostPort(e.cfg.UIListen)
	send := func(from, base string) int {
		got = ""
		req := httptest.NewRequest("GET", base+"/api/x", nil)
		req.RemoteAddr = from
		req.Header.Set("X-ProxyScope", "1")
		res := httptest.NewRecorder()
		e.proxy.ServeHTTP(res, req)
		return res.Code
	}
	const remote = "192.0.2.7:1234"
	for _, host := range []string{"127.0.0.1:", "127.0.0.1:0", "127.0.0.2:", "LocalHost:", "x.localhost:", "0.0.0.0:", "[::1]:", "[::ffff:127.0.0.1]:"} {
		if code := send(remote, "http://"+host+port); code != http.StatusForbidden || got != "" {
			t.Errorf("%s%s from another machine: %d %s", host, port, code, got)
		}
	}
	if send(remote, other.URL); got != "reached, header " {
		t.Errorf("another server on this machine: %q", got)
	}
	for _, from := range []string{"127.0.0.1:1234", "[::1]:1234"} {
		if send(from, ui.URL); got != "reached, header 1" {
			t.Errorf("from %s: %q", from, got)
		}
	}
	up, err := net.Dial("tcp", e.cfg.UIListen)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	if !e.proxy.isUI(up) {
		t.Error("a tunnel to the API is not recognized")
	}
}
