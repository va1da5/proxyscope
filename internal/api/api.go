// Package api serves the REST + SSE API used by the web UI.
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"proxyscope/internal/ai"
	"proxyscope/internal/analytics"
	"proxyscope/internal/artifacts"
	"proxyscope/internal/ca"
	"proxyscope/internal/capture"
	"proxyscope/internal/config"
	"proxyscope/internal/har"
	"proxyscope/internal/intercept"
	"proxyscope/internal/module"
	"proxyscope/internal/repeater"
	"proxyscope/internal/rules"
	"proxyscope/internal/scratch"
	"proxyscope/internal/scripts"
	"proxyscope/internal/security"
	"proxyscope/internal/store"
)

const (
	maxInlineText   = 4 << 20
	maxInlineBinary = 2 << 20
	maxHARUpload    = 512 << 20
)

// Server is the API server.
type Server struct {
	Cfg       *config.Config
	CA        *ca.CA
	Mgr       *store.Manager
	Rec       *store.Recorder
	Hub       *store.Hub
	Modules   *module.Manager
	Rules     *rules.Store
	Repeater  *repeater.Sender
	Intercept *intercept.Manager
	Scripts   *scripts.Store
	Scratch   *scratch.Manager
	Security  *security.Scanner
	Version   string
	UI        http.Handler

	indexes analytics.Indexes
	links   linkChecks
	finds   artifacts.Sets
	aiOnce  sync.Once
	aiChat  *ai.Chat

	auditOnce sync.Once

	scriptMu   sync.Mutex
	scriptRuns map[string]*scriptRun // launched by the assistant and not finished
	scriptOut  map[int][]string      // output by run number
	scriptSeq  int
	scriptWait time.Duration

	audit *ai.Audit
}

// Handler returns the HTTP handler for the API and UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("GET /api/sessions", s.sessions)
	mux.HandleFunc("POST /api/sessions/live/rotate", s.rotate)
	mux.HandleFunc("DELETE /api/sessions/{sid}", s.deleteSession)
	mux.HandleFunc("POST /api/sessions/{sid}/resume", s.resumeSession)
	mux.HandleFunc("PUT /api/sessions/{sid}/name", s.renameSession)
	mux.HandleFunc("POST /api/sessions/{sid}/links/{action}", s.checkLinks)
	mux.HandleFunc("GET /api/sessions/{sid}/exchanges", s.exchanges)
	mux.HandleFunc("GET /api/sessions/{sid}/exchanges/{id}", s.exchange)
	mux.HandleFunc("GET /api/sessions/{sid}/exchanges/{id}/body/{part}", s.body)
	mux.HandleFunc("GET /api/sessions/{sid}/exchanges/{id}/frames", s.frames)
	mux.HandleFunc("PUT /api/sessions/{sid}/marks", s.putMarks)
	mux.HandleFunc("GET /api/sessions/{sid}/har", s.exportHAR)
	mux.HandleFunc("GET /api/sessions/{sid}/analytics", s.analytics)
	mux.HandleFunc("GET /api/sessions/{sid}/security", s.securityReport)
	mux.HandleFunc("POST /api/sessions/{sid}/security/{action}", s.securityAction)
	mux.HandleFunc("GET /api/settings/security", s.getSecuritySettings)
	mux.HandleFunc("PUT /api/settings/security", s.putSecuritySettings)
	mux.HandleFunc("POST /api/import/har", s.importHAR)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/modules", s.modules)
	mux.HandleFunc("POST /api/modules/{name}/enabled", s.setModuleEnabled)
	mux.HandleFunc("GET /api/ca.pem", s.caCert)
	mux.HandleFunc("GET /api/settings/capture", s.getCaptureRules)
	mux.HandleFunc("PUT /api/settings/capture", s.putCaptureRules)
	mux.HandleFunc("GET /api/intercept", s.interceptState)
	mux.HandleFunc("PUT /api/intercept/settings", s.interceptSettings)
	mux.HandleFunc("GET /api/intercept/items/{id}", s.interceptItem)
	mux.HandleFunc("POST /api/intercept/items/{id}", s.interceptDecide)
	mux.HandleFunc("POST /api/intercept/forward-all", s.interceptForwardAll)
	mux.HandleFunc("POST /api/intercept/drop-all", s.interceptDropAll)
	mux.HandleFunc("POST /api/repeat/send", s.repeatSend)
	mux.HandleFunc("POST /api/repeat/raw", s.repeatRaw)
	mux.HandleFunc("GET /api/scripts", s.listScripts)
	mux.HandleFunc("GET /api/scripts/{name}", s.getScript)
	mux.HandleFunc("PUT /api/scripts/{name}", s.putScript)
	mux.HandleFunc("DELETE /api/scripts/{name}", s.deleteScript)
	mux.HandleFunc("GET /api/scratchpad", s.scratchpad)
	mux.HandleFunc("GET /api/scratchpad/manual", s.scratchManual)
	mux.HandleFunc("GET /api/scratchpad/scripts/{name}", s.getScratch)
	mux.HandleFunc("PUT /api/scratchpad/scripts/{name}", s.putScratch)
	mux.HandleFunc("DELETE /api/scratchpad/scripts/{name}", s.deleteScratch)
	mux.HandleFunc("POST /api/scratchpad/scripts/{name}/run", s.runScratch)
	mux.HandleFunc("GET /api/scratchpad/scripts/{name}/files/{path...}", s.scratchFile)
	mux.HandleFunc("PUT /api/scratchpad/scripts/{name}/files/{path...}", s.putScratchFile)
	mux.HandleFunc("DELETE /api/scratchpad/scripts/{name}/files/{path...}", s.deleteScratchFile)
	mux.HandleFunc("POST /api/scratchpad/scripts/{name}/folder", s.scratchFolder)
	mux.HandleFunc("POST /api/scratchpad/scripts/{name}/move", s.scratchMove)
	mux.HandleFunc("GET /api/scratchpad/runs/{id}", s.scratchRun)
	mux.HandleFunc("POST /api/scratchpad/runs/{id}/stop", s.stopScratch)
	mux.HandleFunc("GET /api/settings/scope", s.getScope)
	mux.HandleFunc("PUT /api/settings/scope", s.putScope)
	mux.HandleFunc("POST /api/settings/scope/test", s.testScope)
	mux.HandleFunc("GET /api/ai", s.aiState)
	mux.HandleFunc("PUT /api/ai/settings", s.putAISettings)
	mux.HandleFunc("GET /api/ai/models", s.aiModels)
	mux.HandleFunc("GET /api/ai/chats", s.aiChats)
	mux.HandleFunc("GET /api/ai/agents/{id}", s.aiAgent)
	mux.HandleFunc("POST /api/ai/scripts/{id}/run", s.aiScriptRun)
	mux.HandleFunc("POST /api/ai/scripts/{id}/result", s.aiScriptResult)
	mux.HandleFunc("GET /api/sessions/{sid}/artifacts", s.listArtifacts)
	mux.HandleFunc("POST /api/sessions/{sid}/artifacts", s.setArtifact)
	mux.HandleFunc("GET /api/settings/artifacts", s.getPatterns)
	mux.HandleFunc("POST /api/settings/artifacts", s.setPattern)
	mux.HandleFunc("GET /api/sessions/{sid}/notes", s.notes)
	mux.HandleFunc("POST /api/sessions/{sid}/notes", s.setNote)
	mux.HandleFunc("GET /api/ai/audit", s.aiAudit)
	mux.HandleFunc("GET /api/ai/audit/{id}", s.aiAuditRecord)
	mux.HandleFunc("GET /api/ai/audit/file", s.aiAuditFile)
	mux.HandleFunc("POST /api/ai/{action}", s.aiAction)
	if s.UI != nil {
		mux.Handle("/", s.UI)
	}
	return s.securityHeaders(mux)
}

// securityHeaders protects the local API from web pages open in the
// user's browser: cross-site requests are rejected, and state-changing
// requests must carry the X-ProxyScope header. A custom header cannot be
// sent cross-origin without a CORS preflight, which this server never
// approves, so pages on other origins cannot drive the API (for example to
// use the repeater as an open relay).
//
// A page can also point its own host name at this machine (DNS rebinding) and then counts as same-origin.
// Its requests still name that host, so only addresses that can't be rebound are accepted.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if s.Cfg.LocalUI() && !unboundHost(r.Host) {
				http.Error(w, "open ProxyScope as http://"+s.Cfg.UIListen, http.StatusForbidden)
				return
			}
			if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
				http.Error(w, "cross-site requests are not allowed", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-ProxyScope") != "1" {
				http.Error(w, "missing X-ProxyScope header", http.StatusForbidden)
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// unboundHost reports whether a Host header can't come from a page on a rebound host name.
func unboundHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host) != nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	if err := enc.Encode(v); err != nil {
		slog.Debug("json encode", "err", err)
	}
}

func writeErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, store.ErrNotFound) {
		status = http.StatusNotFound
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	live := s.Mgr.Live()
	resp := map[string]any{
		"version":    s.Version,
		"proxy":      s.Cfg.Listen,
		"ui":         s.Cfg.UIListen,
		"mitm":       s.Cfg.MITM,
		"maxBody":    s.Cfg.MaxBody,
		"modulesDir": s.Modules.Dir(),
		"captureDir": s.Mgr.Dir(),
		"scriptsDir": s.Scripts.Dir(),
		"recorder":   s.Rec.Stats(),
		"ignored":    s.Rules.Ignored(),
		"outOfScope": s.Rules.OutOfScope(),
	}
	if live != nil {
		resp["live"] = live.ID
		resp["liveCount"] = live.Count()
		resp["liveSize"] = live.Size()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	list, err := s.Mgr.List()
	if err != nil {
		writeErr(w, err)
		return
	}
	if list == nil {
		list = []store.SessionInfo{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	if err := s.Rec.Rotate(); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"live": s.Mgr.Live().ID})
}

// resumeSession continues recording into an older capture file.
func (s *Server) resumeSession(w http.ResponseWriter, r *http.Request) {
	if err := s.Rec.Resume(r.PathValue("sid")); err != nil {
		if errors.Is(err, store.ErrInUse) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"live": s.Mgr.Live().ID})
}

func (s *Server) renameSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	if err == nil {
		err = s.Mgr.Rename(r.PathValue("sid"), req.Name)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, err)
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	if err := s.Mgr.Delete(r.PathValue("sid")); err != nil {
		writeErr(w, err)
		return
	}
	sid := r.PathValue("sid")
	s.links.stop(sid)
	s.indexes.Drop(sid, store.IndexPath(filepath.Join(s.Mgr.Dir(), sid)))
	s.finds.Drop(sid, store.ArtifactsPath(filepath.Join(s.Mgr.Dir(), sid)))
	s.Security.Forget(sid)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) (*store.Session, bool) {
	sess, err := s.Mgr.Get(r.PathValue("sid"))
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	return sess, true
}

// parseFilter reads the filter query; on an invalid regex it writes a 400 and returns false.
func (s *Server) parseFilter(w http.ResponseWriter, r *http.Request) (store.Filter, bool) {
	f := parseFilter(r)
	if err := f.Compile(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid regular expression: " + err.Error()})
		return f, false
	}
	if r.URL.Query().Get("scope") == "1" && s.Rules.ScopeActive() {
		f.InScope = s.Rules.SummaryInScope
	}
	return f, true
}

func parseFilter(r *http.Request) store.Filter {
	q := r.URL.Query()
	f := store.Filter{
		Text: q.Get("q"), Method: q.Get("method"), Status: q.Get("status"),
		Host: q.Get("host"), Type: q.Get("type"), Body: q.Get("body") == "1", Regex: q.Get("regex") == "1",
		Highlight: q.Get("highlight"),
	}
	f.After, _ = strconv.ParseUint(q.Get("after"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	return f
}

func (s *Server) exchanges(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	f, ok := s.parseFilter(w, r)
	if !ok {
		return
	}
	items := sess.List(f)
	writeJSON(w, http.StatusOK, map[string]any{"session": sess.ID, "items": items})
}

func (s *Server) loadExchange(w http.ResponseWriter, r *http.Request) (*store.Session, *capture.Exchange, bool) {
	sess, ok := s.session(w, r)
	if !ok {
		return nil, nil, false
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, store.ErrNotFound)
		return nil, nil, false
	}
	ex, err := sess.Exchange(id)
	if err != nil {
		writeErr(w, err)
		return nil, nil, false
	}
	return sess, ex, true
}

// BodyView is a body prepared for display.
type BodyView struct {
	Size            int64  `json:"size"`
	Captured        int    `json:"captured"`
	Truncated       bool   `json:"truncated"`
	ContentType     string `json:"contentType"`
	ContentEncoding string `json:"contentEncoding,omitempty"`
	Decoded         bool   `json:"decoded"`
	Skipped         bool   `json:"skipped,omitempty"`
	DecodeError     string `json:"decodeError,omitempty"`
	IsText          bool   `json:"isText"`
	Text            string `json:"text,omitempty"`
	Base64          string `json:"base64,omitempty"`
	TooLarge        bool   `json:"tooLarge,omitempty"`
}

func viewBody(m *capture.Message) BodyView {
	v := BodyView{
		Size: m.BodySize, Captured: len(m.Body), Truncated: m.Truncated, Skipped: m.Skipped,
		ContentType:     capture.Get(m.Headers, "Content-Type"),
		ContentEncoding: capture.Get(m.Headers, "Content-Encoding"),
	}
	b := m.Body
	if v.ContentEncoding != "" && len(b) > 0 {
		if m.Truncated {
			v.DecodeError = "body truncated; cannot decode " + v.ContentEncoding
		} else if d, err := capture.DecodeBody(b, v.ContentEncoding); err != nil {
			v.DecodeError = err.Error()
		} else {
			b, v.Decoded = d, true
		}
	}
	if len(b) == 0 {
		v.IsText = true
		return v
	}
	if utf8.Valid(b) || (m.Truncated && utf8.Valid(trimPartialRune(b))) {
		v.IsText = true
		if len(b) > maxInlineText {
			v.TooLarge = true
			v.Text = string(trimPartialRune(b[:maxInlineText]))
		} else {
			v.Text = string(b)
		}
		return v
	}
	if len(b) > maxInlineBinary {
		v.TooLarge = true
		b = b[:maxInlineBinary]
	}
	v.Base64 = base64.StdEncoding.EncodeToString(b)
	return v
}

func trimPartialRune(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

func us(d time.Duration) int64 { return d.Microseconds() }

func (s *Server) exchange(w http.ResponseWriter, r *http.Request) {
	sess, ex, ok := s.loadExchange(w, r)
	if !ok {
		return
	}
	tags := ex.Tags
	if tags == nil {
		tags = []string{}
	}
	out := map[string]any{
		"session":    sess.ID,
		"id":         ex.ID,
		"kind":       ex.Kind.String(),
		"startedAt":  ex.StartedAt.UnixMilli(),
		"clientAddr": ex.ClientAddr,
		"error":      ex.Error,
		"tags":       tags,
		"highlight":  "",
		"note":       "",
		"tls":        map[string]any{"intercepted": ex.TLS.Intercepted, "serverName": ex.TLS.ServerName, "alpn": ex.TLS.ALPN},
		"timing": map[string]int64{
			"requestSentUs": us(ex.Timing.RequestSent),
			"firstByteUs":   us(ex.Timing.FirstByte),
			"completedUs":   us(ex.Timing.Completed),
		},
		"bytesIn":  ex.BytesIn,
		"bytesOut": ex.BytesOut,
		"request": map[string]any{
			"method": ex.Request.Method, "url": ex.Request.URL, "proto": ex.Request.Proto,
			"headers": nonNil(ex.Request.Headers), "body": viewBody(&ex.Request.Message),
		},
		"response": nil,
	}
	if m, ok := sess.Mark(ex.ID); ok {
		out["highlight"], out["note"] = m.Color, m.Note
	}
	if ex.HasResponse {
		out["response"] = map[string]any{
			"status": ex.Response.Status, "statusText": http.StatusText(ex.Response.Status),
			"proto": ex.Response.Proto, "headers": nonNil(ex.Response.Headers),
			"body": viewBody(&ex.Response.Message),
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func nonNil(h []capture.Header) []capture.Header {
	if h == nil {
		return []capture.Header{}
	}
	return h
}

func (s *Server) body(w http.ResponseWriter, r *http.Request) {
	_, ex, ok := s.loadExchange(w, r)
	if !ok {
		return
	}
	var m *capture.Message
	switch r.PathValue("part") {
	case "request":
		m = &ex.Request.Message
	case "response":
		m = &ex.Response.Message
	default:
		writeErr(w, store.ErrNotFound)
		return
	}
	b := m.Body
	if r.URL.Query().Get("decode") == "1" {
		if d, err := capture.DecodeBody(b, capture.Get(m.Headers, "Content-Encoding")); err == nil {
			b = d
		}
	}
	ct := capture.Get(m.Headers, "Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	// Never let captured content execute in the UI origin.
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="exchange-%d-%s.bin"`, ex.ID, r.PathValue("part")))
	w.Write(b)
}

type frameView struct {
	Time      int64  `json:"time"`
	Dir       string `json:"dir"`
	Opcode    uint8  `json:"opcode"`
	Fin       bool   `json:"fin"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
	Text      string `json:"text,omitempty"`
	Base64    string `json:"base64,omitempty"`
}

// putMarks highlights, re-colors, annotates or clears exchanges. The
// changed summaries are broadcast so every open UI updates its list.
func (s *Server) putMarks(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	var req struct {
		IDs   []uint64 `json:"ids"`
		Color *string  `json:"color"`
		Note  *string  `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	changed, err := sess.SetMarks(store.MarkUpdate{IDs: req.IDs, Color: req.Color, Note: req.Note})
	if errors.Is(err, store.ErrInvalidMark) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	if changed == nil {
		changed = []capture.Summary{}
	}
	if len(changed) > 0 {
		s.Hub.Publish(store.Event{Type: "exchanges", Data: store.ExchangesEvent{Session: sess.ID, Items: changed}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": sess.ID, "items": changed})
}

func (s *Server) frames(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	fs, err := sess.Frames(id)
	if err != nil && len(fs) == 0 {
		writeErr(w, err)
		return
	}
	out := make([]frameView, 0, len(fs))
	for _, f := range fs {
		v := frameView{Time: f.Time.UnixMicro(), Dir: "send", Opcode: f.Opcode, Fin: f.Fin, Size: f.Size, Truncated: f.Truncated}
		if f.Dir == capture.DirServerToClient {
			v.Dir = "receive"
		}
		switch {
		case f.Opcode == 8 && len(f.Payload) >= 2: // close: code + reason
			v.Text = fmt.Sprintf("close %d %s", int(f.Payload[0])<<8|int(f.Payload[1]), f.Payload[2:])
		case f.Opcode != 2 && utf8.Valid(f.Payload):
			v.Text = string(f.Payload)
		default:
			v.Base64 = base64.StdEncoding.EncodeToString(f.Payload)
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) exportHAR(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	f, ok := s.parseFilter(w, r)
	if !ok {
		return
	}
	items := sess.List(f)
	name := strings.TrimSuffix(sess.ID, ".pxc") + ".har"
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	if err := har.Export(w, sess, items, s.Version); err != nil {
		slog.Warn("har export", "err", err)
	}
}

func (s *Server) importHAR(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, maxHARUpload)
	name, n, err := har.Import(body, s.Mgr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid HAR file: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": name, "count": n})
}

func (s *Server) modules(w http.ResponseWriter, r *http.Request) {
	st := s.Modules.Statuses()
	if st == nil {
		st = []module.Status{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"dir": s.Modules.Dir(), "modules": st})
}

func (s *Server) setModuleEnabled(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !s.Modules.SetEnabled(r.PathValue("name"), req.Enabled) {
		writeErr(w, store.ErrNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) caCert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="proxyscope-ca.pem"`)
	w.Write(s.CA.CertPEM())
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, unsub := s.Hub.Subscribe()
	defer unsub()

	send := func(typ string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", typ, b); err != nil {
			return err
		}
		fl.Flush()
		return nil
	}
	if live := s.Mgr.Live(); live != nil {
		send("hello", map[string]string{"live": live.ID})
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			if send(e.Type, e.Data) != nil {
				return
			}
		case <-tick.C:
			live := s.Mgr.Live()
			st := map[string]any{"recorder": s.Rec.Stats(), "ignored": s.Rules.Ignored(), "outOfScope": s.Rules.OutOfScope()}
			if live != nil {
				st["live"] = live.ID
				st["liveCount"] = live.Count()
				st["liveSize"] = live.Size()
			}
			if send("stats", st) != nil {
				return
			}
		}
	}
}

type captureRulesResponse struct {
	rules.CaptureRules
	Ignored uint64 `json:"ignored"`
}

func (s *Server) getCaptureRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, captureRulesResponse{s.Rules.Get(), s.Rules.Ignored()})
}

func (s *Server) putCaptureRules(w http.ResponseWriter, r *http.Request) {
	var req rules.CaptureRules
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	n, err := s.Rules.Set(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.Hub.Publish(store.Event{Type: "settings", Data: n})
	writeJSON(w, http.StatusOK, captureRulesResponse{n, s.Rules.Ignored()})
}

type scopeResponse struct {
	rules.Scope
	OutOfScope uint64 `json:"outOfScope"`
}

func (s *Server) getScope(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, scopeResponse{s.Rules.Scope(), s.Rules.OutOfScope()})
}

func (s *Server) putScope(w http.ResponseWriter, r *http.Request) {
	var req rules.Scope
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	n, err := s.Rules.SetScope(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.Hub.Publish(store.Event{Type: "scope", Data: n})
	writeJSON(w, http.StatusOK, scopeResponse{n, s.Rules.OutOfScope()})
}

// testScope evaluates an unsaved scope against a URL for the UI's tester.
func (s *Server) testScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		rules.Scope
		URL string `json:"url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	in, err := rules.TestScope(req.Scope, req.URL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"inScope": in})
}

// repeatSend performs a batch of repeater requests concurrently and streams
// results back as NDJSON ({"i": index, "result": {...}}) in completion
// order. Batching lets the GUI exceed the browser's per-host connection limit.
func (s *Server) repeatSend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Requests []struct {
			repeater.Request
			From uint64 `json:"from"` // only for scripts of the assistant
		} `json:"requests"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if len(req.Requests) == 0 || len(req.Requests) > repeater.MaxBatch() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("requests must contain 1..%d items", repeater.MaxBatch())})
		return
	}
	id := r.URL.Query().Get("script")
	run := s.script(id)
	if id != "" && run == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "this script run has ended"})
		return
	}
	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	type line struct {
		I      int             `json:"i"`
		Result repeater.Result `json:"result"`
	}
	results := make(chan line, len(req.Requests))
	for i, rq := range req.Requests {
		go func() {
			switch {
			case run != nil:
				results <- line{i, run.send(s, rq.Request, rq.From)}
			case rq.From != 0:
				results <- line{i, repeater.Result{Headers: []capture.Header{}, Error: "send({from}) works only in scripts launched by the assistant"}}
			default:
				results <- line{i, s.Repeater.Send(r.Context(), rq.Request)}
			}
		}()
	}
	enc := json.NewEncoder(w)
	for range req.Requests {
		select {
		case l := <-results:
			if err := enc.Encode(l); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) listScripts(w http.ResponseWriter, r *http.Request) {
	list, err := s.Scripts.List()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func scriptErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scripts.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, scripts.ErrInvalidName):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
}

func (s *Server) getScript(w http.ResponseWriter, r *http.Request) {
	doc, err := s.Scripts.Get(r.PathValue("name"))
	if err != nil {
		scriptErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(doc)
}

func (s *Server) putScript(w http.ResponseWriter, r *http.Request) {
	var doc json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, scripts.MaxSize)).Decode(&doc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	info, err := s.Scripts.Put(r.PathValue("name"), doc)
	if err != nil {
		scriptErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) deleteScript(w http.ResponseWriter, r *http.Request) {
	if err := s.Scripts.Delete(r.PathValue("name")); err != nil {
		scriptErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// repeatRaw writes a byte-exact HTTP/1.x request to a new connection.
func (s *Server) repeatRaw(w http.ResponseWriter, r *http.Request) {
	var req repeater.RawRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.Repeater.SendRaw(r.Context(), req))
}

// InterceptState is the queue snapshot sent to the UI.
type InterceptState struct {
	Settings intercept.Settings `json:"settings"`
	Items    []intercept.Item   `json:"items"`
}

// InterceptSnapshot returns the current interception state (also used for
// "intercept" SSE events).
func InterceptSnapshot(m *intercept.Manager) InterceptState {
	return InterceptState{Settings: m.Settings(), Items: m.List()}
}

func (s *Server) interceptState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, InterceptSnapshot(s.Intercept))
}

func (s *Server) interceptSettings(w http.ResponseWriter, r *http.Request) {
	var req intercept.Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if _, err := s.Intercept.SetSettings(req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, InterceptSnapshot(s.Intercept))
}

func (s *Server) interceptItem(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	it, ok := s.Intercept.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": intercept.ErrNotFound.Error()})
		return
	}
	writeJSON(w, http.StatusOK, it)
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	var d intercept.Decision
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<20)).Decode(&d); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	it, ok := s.Intercept.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": intercept.ErrNotFound.Error()})
		return
	}
	if err := intercept.Validate(it.Phase, d); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.Intercept.Decide(id, d); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) interceptForwardAll(w http.ResponseWriter, r *http.Request) {
	n := s.Intercept.ReleaseAll(intercept.Decision{Action: "forward", Reason: "bulk"})
	writeJSON(w, http.StatusOK, map[string]int{"released": n})
}

func (s *Server) interceptDropAll(w http.ResponseWriter, r *http.Request) {
	n := s.Intercept.ReleaseAll(intercept.Decision{Action: "drop", Reason: "bulk"})
	writeJSON(w, http.StatusOK, map[string]int{"released": n})
}
