// Package proxy implements the intercepting forward proxy.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/abi"
	"proxyscope/internal/ca"
	"proxyscope/internal/capture"
	"proxyscope/internal/config"
	"proxyscope/internal/intercept"
	"proxyscope/internal/module"
	"proxyscope/internal/rules"
	"proxyscope/internal/store"
)

const wsMaxFramePayload = 64 << 10

// Proxy is the intercepting forward proxy.
type Proxy struct {
	cfg   *config.Config
	ca    *ca.CA
	rec   *store.Recorder
	mods  *module.Manager
	rules *rules.Store
	icpt  *intercept.Manager

	upstream *http.Transport
	rp       *httputil.ReverseProxy
	inner    *http.Server
	innerLn  *chanListener
	bufPool  *bufferPool
}

// New builds a proxy. mods and capture rules may be nil.
func New(cfg *config.Config, authority *ca.CA, rec *store.Recorder, mods *module.Manager, captureRules *rules.Store) *Proxy {
	p := &Proxy{cfg: cfg, ca: authority, rec: rec, mods: mods, rules: captureRules, bufPool: newBufferPool()}
	p.upstream = &http.Transport{
		Proxy:                 nil, // never chain to another proxy (prevents loops)
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          2048,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass encodings through untouched
		ReadBufferSize:        64 << 10,
		WriteBufferSize:       64 << 10,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: cfg.UpstreamInsecure},
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite:        func(*httputil.ProxyRequest) {}, // URL is already absolute; no X-Forwarded-*
		Transport:      roundTripper{p},
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler,
		BufferPool:     p.bufPool,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	p.innerLn = newChanListener()
	p.inner = &http.Server{
		Handler:           http.HandlerFunc(p.serveInner),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				c = tc.NetConn()
			}
			if pc, ok := c.(*peekConn); ok {
				return context.WithValue(ctx, connKey{}, pc)
			}
			return ctx
		},
	}
	go p.inner.Serve(p.innerLn)
	return p
}

// Serve accepts proxy clients on ln until it is closed.
func (p *Proxy) Serve(ln net.Listener) error {
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	return srv.Serve(ln)
}

// Close stops the internal server and idle upstream connections.
func (p *Proxy) Close() {
	p.innerLn.Close()
	p.inner.Close()
	p.upstream.CloseIdleConnections()
}

// ServeHTTP handles requests arriving at the proxy port.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.handleConnect(w, r)
	case r.URL.IsAbs():
		p.handleExchange(w, r, capture.TLSInfo{}, r.RemoteAddr)
	default:
		p.serveSelf(w, r)
	}
}

// serveSelf answers requests addressed to the proxy itself.
func (p *Proxy) serveSelf(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/ca.pem" || r.URL.Path == "/ca.crt" {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="proxyscope-ca.pem"`)
		w.Write(p.ca.CertPEM())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><title>ProxyScope</title><h1>ProxyScope proxy is running</h1>
<p>Configure your client to use this address as its HTTP and HTTPS proxy.</p>
<p><a href="/ca.pem">Download the ProxyScope root certificate</a> and trust it to inspect HTTPS traffic.</p>
<p>The web interface is available at <code>http://%s</code>.</p>`, p.cfg.UIListen)
}

// ---- connection plumbing ----

type connKey struct{}

// peekConn is a hijacked client connection with buffered (peekable) reads and
// the metadata of the CONNECT that created it.
type peekConn struct {
	net.Conn
	r      *bufio.Reader
	target string // host:port from CONNECT
	scheme string
	sni    string
}

func (c *peekConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

// ---- CONNECT / MITM ----

func (p *Proxy) shouldIntercept(host string) bool {
	if !p.cfg.MITM {
		return false
	}
	host = strings.ToLower(host)
	if matchAny(p.cfg.MITMDeny, host) {
		return false
	}
	if len(p.cfg.MITMAllow) > 0 && !matchAny(p.cfg.MITMAllow, host) {
		return false
	}
	return true
}

func matchAny(patterns []string, host string) bool {
	for _, pat := range patterns {
		if ok, _ := path.Match(pat, host); ok {
			return true
		}
		if strings.HasPrefix(pat, "*.") && host == pat[2:] {
			return true
		}
	}
	return false
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	host, port, _ := net.SplitHostPort(target)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	pc := &peekConn{Conn: conn, r: brw.Reader, target: target}

	// Hosts that no scope rule can bring into scope are passed through
	// opaquely: no decryption, no record.
	scheme := "https"
	if port == "80" {
		scheme = "http"
	}
	if !p.rules.HostMayBeInScope(scheme, host, port) {
		p.rules.CountOutOfScope()
		p.tunnel(pc, target, false)
		return
	}
	if !p.shouldIntercept(host) {
		p.tunnel(pc, target, true)
		return
	}
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	first, err := pc.r.Peek(1)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return
	}
	if first[0] != 0x16 { // not TLS: plain HTTP (or another protocol) inside the tunnel
		pc.scheme = "http"
		if !p.innerLn.push(pc) {
			conn.Close()
		}
		return
	}

	pc.scheme = "https"
	tlsConn := tls.Server(pc, &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = host
			}
			pc.sni = hello.ServerName
			return p.ca.CertFor(name)
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err = tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		p.recordFailure(pc, target, "TLS handshake with client failed (does the client trust the ProxyScope CA?): "+err.Error())
		conn.Close()
		return
	}
	if !p.innerLn.push(tlsConn) {
		conn.Close()
	}
}

func (p *Proxy) recordFailure(pc *peekConn, target, msg string) {
	ex := &capture.Exchange{
		ID: p.rec.NextID(), Kind: capture.KindTunnel, StartedAt: time.Now(),
		ClientAddr: pc.RemoteAddr().String(),
		Request:    capture.Request{Method: "CONNECT", URL: target, Proto: "HTTP/1.1"},
		Error:      msg,
	}
	p.rec.Submit(ex)
}

// isLocal reports whether a client is on this machine. Others may use the proxy, but not to reach ProxyScope's
// own API, which shows all captured traffic and can run programs. The API wants the X-ProxyScope header for
// every change, so that is removed as well, should a request get there in a way that isn't recognized.
func isLocal(addr string) bool {
	a, err := netip.ParseAddrPort(addr)
	return err == nil && a.Addr().Unmap().IsLoopback()
}

// toUI reports whether a request is for ProxyScope's own API. While only this machine can reach the UI, the API
// itself refuses all other host names, also those that resolve to this machine.
func (p *Proxy) toUI(u *url.URL) bool {
	_, port, _ := net.SplitHostPort(p.cfg.UIListen)
	ui, _ := strconv.Atoi(port)
	to, err := strconv.Atoi(u.Port()) // as numbers: 08081 is the same port
	if err != nil {
		to = 80
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	return to == ui && (host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && (ip.IsLoopback() || ip.IsUnspecified()))
}

// isUI reports whether an outgoing connection leads to ProxyScope's own API.
func (p *Proxy) isUI(up net.Conn) bool {
	_, port, _ := net.SplitHostPort(p.cfg.UIListen)
	to, ok := up.RemoteAddr().(*net.TCPAddr)
	from, _ := up.LocalAddr().(*net.TCPAddr)
	return ok && strconv.Itoa(to.Port) == port && (to.IP.IsLoopback() || from != nil && from.IP.Equal(to.IP))
}

// tunnel copies bytes opaquely between the client and target. When record
// is false the connection is not captured at all (out of scope).
func (p *Proxy) tunnel(pc *peekConn, target string, record bool) {
	ex := &capture.Exchange{
		Kind: capture.KindTunnel, StartedAt: time.Now(),
		ClientAddr: pc.RemoteAddr().String(),
		Request:    capture.Request{Method: "CONNECT", URL: target, Proto: "HTTP/1.1"},
	}
	up, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		ex.Error = err.Error()
		ex.Timing.Completed = time.Since(ex.StartedAt)
		pc.Close()
		if record {
			ex.ID = p.rec.NextID()
			p.rec.Submit(ex)
		}
		return
	}
	if !isLocal(ex.ClientAddr) && p.isUI(up) { // see isLocal
		up.Close()
		pc.Close()
		return
	}
	if record {
		ex.ID = p.rec.NextID()
	}
	ex.HasResponse = true
	ex.Response.Status = 200
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn, n *int64) {
		defer wg.Done()
		buf := p.bufPool.Get()
		*n, _ = io.CopyBuffer(dst, src, buf)
		p.bufPool.Put(buf)
		// Half-close if possible so the other direction can drain.
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(up, pc, &ex.BytesIn)
	go cp(pc.Conn, up, &ex.BytesOut)
	wg.Wait()
	up.Close()
	pc.Close()
	ex.Timing.Completed = time.Since(ex.StartedAt)
	if record {
		p.rec.Submit(ex)
	}
}

// serveInner handles requests on intercepted connections.
func (p *Proxy) serveInner(w http.ResponseWriter, r *http.Request) {
	pc, _ := r.Context().Value(connKey{}).(*peekConn)
	tlsInfo := capture.TLSInfo{}
	clientAddr := r.RemoteAddr
	scheme := "https"
	if pc != nil {
		scheme = pc.scheme
		tlsInfo.ServerName = pc.sni
	}
	if r.TLS != nil {
		tlsInfo.Intercepted = true
		tlsInfo.ALPN = r.TLS.NegotiatedProtocol
		if tlsInfo.ServerName == "" {
			tlsInfo.ServerName = r.TLS.ServerName
		}
	} else {
		scheme = "http"
	}
	host := r.Host
	if host == "" && pc != nil {
		host = pc.target
	}
	if pc != nil {
		// Keep the CONNECT port when the Host header omits a non-default one.
		if _, port, err := net.SplitHostPort(pc.target); err == nil {
			if _, _, err := net.SplitHostPort(host); err != nil {
				if (scheme == "https" && port != "443") || (scheme == "http" && port != "80") {
					host = net.JoinHostPort(host, port)
				}
			}
		}
	}
	r.URL.Scheme = scheme
	r.URL.Host = host
	if r.Host == "" {
		r.Host = host
	}
	p.handleExchange(w, r, tlsInfo, clientAddr)
}

// ---- exchange handling ----

type stateKey struct{}

type exState struct {
	ex     *capture.Exchange
	reqTee *capture.TeeBody
	chain  module.Chain
	once   sync.Once
	p      *Proxy
	drop   bool // excluded by capture rules: never recorded

	interceptResponse bool // hold the response for review
}

// markOutOfScope excludes the exchange because of the scope (counted once).
func (st *exState) markOutOfScope() {
	if !st.drop {
		st.drop = true
		st.p.rules.CountOutOfScope()
	}
}

// markDrop excludes the exchange because of capture rules (counted once).
func (st *exState) markDrop() {
	if !st.drop {
		st.drop = true
		if st.p.rules != nil {
			st.p.rules.CountIgnored()
		}
	}
}

// bodyLimit returns the capture limit for a message with the given
// Content-Type, applying capture rules. 0 means "count bytes only".
func (st *exState) bodyLimit(contentType string) int64 {
	switch st.p.rules.Check(contentType) {
	case rules.Drop:
		st.markDrop()
		return 0
	case rules.SkipBody:
		return 0
	}
	return st.p.cfg.MaxBody
}

func (st *exState) finish(errMsg string) {
	st.once.Do(func() {
		if st.drop {
			return
		}
		if st.reqTee != nil {
			st.reqTee.Fill(&st.ex.Request.Message)
		}
		if errMsg != "" && st.ex.Error == "" {
			st.ex.Error = errMsg
		}
		st.ex.Timing.Completed = time.Since(st.ex.StartedAt)
		st.p.rec.Submit(st.ex)
	})
}

func isWebSocket(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		headerHasToken(r.Header, "Connection", "upgrade")
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) handleExchange(w http.ResponseWriter, r *http.Request, tlsInfo capture.TLSInfo, clientAddr string) {
	if !isLocal(clientAddr) && p.toUI(r.URL) { // see isLocal
		http.Error(w, "ProxyScope's own interface can't be used through the proxy from another machine", http.StatusForbidden)
		return
	}
	ex := &capture.Exchange{
		ID: p.rec.NextID(), Kind: capture.KindHTTP, StartedAt: time.Now(),
		ClientAddr: clientAddr, TLS: tlsInfo,
	}
	st := &exState{ex: ex, p: p}
	r.Header.Del("Proxy-Connection")
	r.Header.Del("Proxy-Authorization")
	if !isLocal(clientAddr) {
		r.Header.Del("X-ProxyScope") // see isLocal
	}
	r.RequestURI = ""

	if isWebSocket(r) {
		ex.Kind = capture.KindWebSocket
		if p.cfg.WSStripExtensions {
			r.Header.Del("Sec-WebSocket-Extensions")
		}
	}

	inScope := p.rules.InScope(r.URL)
	if !inScope {
		st.markOutOfScope() // still proxied (and seen by modules), never recorded
	}

	if p.mods != nil {
		st.chain = p.mods.Chain()
	}
	if st.chain.Has(abi.HookRequest) {
		if done := p.runRequestModules(w, r, st); done {
			return
		}
	}

	// Live interception: in-scope HTTP requests matching the filters are
	// held for review after modules ran (so the user sees what will be sent).
	if p.icpt != nil && inScope && ex.Kind == capture.KindHTTP && p.icpt.Matches(r, r.URL.String()) {
		if done := p.interceptRequest(w, r, st); done {
			return
		}
	}

	ex.Request.Method = r.Method
	ex.Request.URL = r.URL.String()
	ex.Request.Proto = r.Proto
	hs := capture.HeadersFrom(r.Header)
	if r.Host != "" && r.Host != r.URL.Host {
		hs = append([]capture.Header{{Name: "Host", Value: r.Host}}, hs...)
	}
	ex.Request.Headers = hs

	limit := st.bodyLimit(r.Header.Get("Content-Type"))
	if r.Body != nil && r.Body != http.NoBody && !st.drop {
		st.reqTee = capture.NewTeeBody(r.Body, limit, nil)
		r.Body = st.reqTee
	}
	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
}

// readUpTo reads at most limit bytes. If the body fits it is returned in
// full (complete=true); otherwise rest replays the read prefix followed by
// the remaining stream.
func readUpTo(rc io.ReadCloser, limit int64) (data []byte, rest io.ReadCloser, complete bool, err error) {
	data, err = io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, nil, false, err
	}
	if int64(len(data)) <= limit {
		rc.Close()
		return data, io.NopCloser(bytes.NewReader(data)), true, nil
	}
	return nil, struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(data), rc), rc}, false, nil
}

func toABIHeaders(h http.Header) abi.Headers {
	out := make(abi.Headers, 0, len(h))
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, abi.Header{Name: k, Value: v})
		}
	}
	return out
}

func fromABIHeaders(hs abi.Headers) http.Header {
	h := make(http.Header, len(hs))
	for _, x := range hs {
		h.Add(x.Name, x.Value)
	}
	return h
}

// runRequestModules runs request hooks. It returns true if a module
// answered the request itself.
func (p *Proxy) runRequestModules(w http.ResponseWriter, r *http.Request, st *exState) bool {
	ex := st.ex
	areq := &abi.Request{
		ID: ex.ID, Method: r.Method, URL: r.URL.String(), Proto: r.Proto,
		ClientAddr: ex.ClientAddr, Headers: toABIHeaders(r.Header),
	}
	if r.Host != "" && r.Host != r.URL.Host {
		areq.Headers = append(areq.Headers, abi.Header{Name: "Host", Value: r.Host})
	}
	decoded := false
	if st.chain.Has(abi.HookRequest|abi.NeedRequestBody) && r.Body != nil && r.Body != http.NoBody {
		data, rest, complete, err := readUpTo(r.Body, p.cfg.MaxBody)
		if err == nil {
			r.Body = rest
			if complete {
				areq.Body, areq.HasBody = data, true
				if st.chain.Has(abi.DecodeBodies) {
					if d, err := capture.DecodeBody(data, r.Header.Get("Content-Encoding")); err == nil && r.Header.Get("Content-Encoding") != "" {
						areq.Body, decoded = d, true
					}
				}
			}
		}
	}
	origBody := areq.Body
	act, modified, tags := st.chain.RunRequest(r.Context(), areq)
	ex.Tags = append(ex.Tags, tags...)

	if act != nil { // synthetic response
		ex.Request.Method, ex.Request.URL, ex.Request.Proto = areq.Method, areq.URL, r.Proto
		reqHeaders := fromABIHeaders(areq.Headers)
		ex.Request.Headers = capture.HeadersFrom(reqHeaders)
		if areq.HasBody {
			ex.Request.BodySize = int64(len(areq.Body))
			if st.bodyLimit(reqHeaders.Get("Content-Type")) == 0 {
				ex.Request.Skipped = true
			} else {
				ex.Request.Body = areq.Body
			}
		}
		status := act.Status
		if status < 100 || status > 999 {
			status = http.StatusOK
		}
		h := fromABIHeaders(act.Headers)
		h.Set("Content-Length", strconv.Itoa(len(act.Body)))
		for k, v := range h {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		w.Write(act.Body)
		ex.HasResponse = true
		ex.Response = capture.Response{Status: status, Proto: r.Proto, Message: capture.Message{
			Headers: capture.HeadersFrom(h), Body: act.Body, BodySize: int64(len(act.Body)),
		}}
		if st.bodyLimit(h.Get("Content-Type")) == 0 && len(act.Body) > 0 {
			ex.Response.Body, ex.Response.Skipped = nil, true
		}
		ex.Timing.FirstByte = time.Since(ex.StartedAt)
		st.finish("")
		return true
	}
	if !modified {
		return false
	}
	r.Method = areq.Method
	if u, err := url.Parse(areq.URL); err == nil && u.IsAbs() {
		if u.Host != r.URL.Host {
			r.Host = u.Host
		}
		r.URL = u
	}
	hdr := fromABIHeaders(areq.Headers)
	if host := hdr.Get("Host"); host != "" {
		r.Host = host
		hdr.Del("Host")
	}
	r.Header = hdr
	bodyChanged := areq.HasBody && (!bytes.Equal(areq.Body, origBody) || decoded)
	if bodyChanged {
		r.Body = io.NopCloser(bytes.NewReader(areq.Body))
		r.ContentLength = int64(len(areq.Body))
		r.TransferEncoding = nil
		r.Header.Set("Content-Length", strconv.Itoa(len(areq.Body)))
		if decoded {
			r.Header.Del("Content-Encoding")
		}
	}
	return false
}

type roundTripper struct{ p *Proxy }

func (t roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	st, _ := req.Context().Value(stateKey{}).(*exState)
	if st != nil {
		st.ex.Timing.RequestSent = time.Since(st.ex.StartedAt)
	}
	res, err := t.p.upstream.RoundTrip(req)
	if st != nil {
		st.ex.Timing.FirstByte = time.Since(st.ex.StartedAt)
	}
	return res, err
}

func (p *Proxy) modifyResponse(res *http.Response) error {
	st, _ := res.Request.Context().Value(stateKey{}).(*exState)
	if st == nil {
		return nil
	}
	ex := st.ex

	if res.StatusCode != http.StatusSwitchingProtocols && st.chain.Has(abi.HookResponse) {
		p.runResponseModules(res, st)
	}
	if st.interceptResponse && res.StatusCode != http.StatusSwitchingProtocols && p.icpt != nil && p.icpt.Settings().Enabled {
		if err := p.interceptResponse(res, st); err != nil {
			return err
		}
	}

	ex.HasResponse = true
	ex.Response.Status = res.StatusCode
	ex.Response.Proto = res.Proto
	ex.Response.Headers = capture.HeadersFrom(res.Header)

	if res.StatusCode == http.StatusSwitchingProtocols {
		if rwc, ok := res.Body.(io.ReadWriteCloser); ok && ex.Kind == capture.KindWebSocket {
			res.Body = &capture.WSConn{
				ReadWriteCloser: rwc,
				FromServer:      capture.NewFrameParser(ex.ID, capture.DirServerToClient, wsMaxFramePayload, p.rec.SubmitFrame),
				FromClient:      capture.NewFrameParser(ex.ID, capture.DirClientToServer, wsMaxFramePayload, p.rec.SubmitFrame),
			}
		}
		st.finish("") // record the handshake now; frames follow as they arrive
		return nil
	}

	limit := st.bodyLimit(res.Header.Get("Content-Type"))
	if st.drop {
		st.finish("") // not recorded; skip capture work entirely
		return nil
	}
	res.Body = capture.NewTeeBody(res.Body, limit, func(t *capture.TeeBody, err error) {
		t.Fill(&ex.Response.Message)
		msg := ""
		if err != nil && !errors.Is(err, context.Canceled) {
			msg = "reading response body: " + err.Error()
		}
		st.finish(msg)
	})
	return nil
}

func (p *Proxy) runResponseModules(res *http.Response, st *exState) {
	ex := st.ex
	aresp := &abi.Response{
		ID: ex.ID, RequestMethod: ex.Request.Method, RequestURL: ex.Request.URL,
		Status: res.StatusCode, Proto: res.Proto, Headers: toABIHeaders(res.Header),
	}
	decoded := false
	if st.chain.Has(abi.HookResponse|abi.NeedResponseBody) && res.Body != nil && res.Body != http.NoBody {
		data, rest, complete, err := readUpTo(res.Body, p.cfg.MaxBody)
		if err == nil {
			res.Body = rest
			if complete {
				aresp.Body, aresp.HasBody = data, true
				if enc := res.Header.Get("Content-Encoding"); enc != "" && st.chain.Has(abi.DecodeBodies) {
					if d, err := capture.DecodeBody(data, enc); err == nil {
						aresp.Body, decoded = d, true
					}
				}
			}
		}
	}
	origBody := aresp.Body
	modified, bodyModified, tags := st.chain.RunResponse(res.Request.Context(), aresp)
	ex.Tags = append(ex.Tags, tags...)
	if !modified {
		return
	}
	if aresp.Status != res.StatusCode {
		res.StatusCode = aresp.Status
		res.Status = fmt.Sprintf("%d %s", aresp.Status, http.StatusText(aresp.Status))
	}
	res.Header = fromABIHeaders(aresp.Headers)
	if bodyModified && (decoded || !bytes.Equal(aresp.Body, origBody)) {
		res.Body = io.NopCloser(bytes.NewReader(aresp.Body))
		res.ContentLength = int64(len(aresp.Body))
		res.TransferEncoding = nil
		res.Header.Del("Transfer-Encoding")
		res.Header.Set("Content-Length", strconv.Itoa(len(aresp.Body)))
		if decoded {
			res.Header.Del("Content-Encoding")
		}
	}
}

func (p *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	st, _ := r.Context().Value(stateKey{}).(*exState)
	status := http.StatusBadGateway
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		status = http.StatusGatewayTimeout
	}
	if errors.Is(err, context.Canceled) {
		status = 499 // client closed request (not sent to anyone)
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-ProxyScope-Error", "1")
		w.WriteHeader(status)
		fmt.Fprintf(w, "proxyscope: upstream error: %v\n", err)
	}
	if st == nil {
		slog.Debug("proxy error", "err", err)
		return
	}
	if !st.ex.HasResponse {
		st.ex.HasResponse = true
		st.ex.Response.Status = status
	}
	st.finish(err.Error())
}

// ---- buffers ----

type bufferPool struct{ p sync.Pool }

func newBufferPool() *bufferPool {
	return &bufferPool{p: sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}}
}

func (b *bufferPool) Get() []byte  { return *(b.p.Get().(*[]byte)) }
func (b *bufferPool) Put(x []byte) { b.p.Put(&x) }
