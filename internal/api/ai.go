package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"proxyscope/internal/ai"
	"proxyscope/internal/store"
)

func (s *Server) aiSettings() ai.Settings {
	set, _ := ai.ParseSettings(s.Rules.AI()) // hand-edited file: fall back to defaults, which can't reach a model
	return set
}

func (s *Server) chat() *ai.Chat {
	s.aiOnce.Do(func() {
		s.aiChat = &ai.Chat{Tools: s.aiTools(), Scripts: s.scriptTools, Roles: aiRoles, Own: []string{"add_note"}, Settings: s.aiSettings, Audit: s.auditLog().Append, Notes: s.caseNotes, Dir: filepath.Join(s.Cfg.DataDir, "ai-chats"),
			Changed: func() { s.Hub.Publish(store.Event{Type: "ai", Data: nil}) },
			Notify: func(title, text string) {
				s.Hub.Publish(store.Event{Type: "ai-notice", Data: map[string]string{"title": title, "text": text}})
			}}
		if err := s.aiChat.Open(""); err != nil {
			slog.Warn("the last AI chat can't be continued", "err", err)
		}
	})
	return s.aiChat
}

func (s *Server) auditLog() *ai.Audit {
	s.auditOnce.Do(func() { s.audit = &ai.Audit{Path: filepath.Join(s.Cfg.DataDir, "ai-audit.jsonl")} })
	return s.audit
}

type aiSettingsView struct {
	ai.Settings
	HasKey bool `json:"hasKey"` // the key itself never leaves the server
}

type aiToolView struct {
	ai.Tool
	On bool `json:"on"`
}

func (s *Server) aiState(w http.ResponseWriter, r *http.Request) {
	set := s.aiSettings()
	tools := []aiToolView{}
	for _, t := range append(s.scriptTools(), s.chat().Tools...) {
		tools = append(tools, aiToolView{t, set.Enabled(t)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"chat": s.chat().State(), "settings": viewSettings(set), "tools": tools, "roles": aiRoles, "rules": ai.Rules})
}

func viewSettings(set ai.Settings) aiSettingsView {
	view := aiSettingsView{set, set.APIKey != ""}
	view.APIKey = ""
	return view
}

func sameServer(a, b string) bool {
	x, err1 := url.Parse(a)
	y, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && x.Scheme == y.Scheme && strings.EqualFold(x.Host, y.Host)
}

// putAISettings stores settings. An empty key keeps the saved one, unless the provider changed: a key
// must not reach a server it wasn't entered for.
func (s *Server) putAISettings(w http.ResponseWriter, r *http.Request) {
	var set ai.Settings
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&set)
	if err == nil {
		set.BaseURL, set.APIKey = strings.TrimSpace(set.BaseURL), strings.TrimSpace(set.APIKey)
		err = set.Validate()
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if old := s.aiSettings(); set.APIKey == "" && sameServer(old.BaseURL, set.BaseURL) {
		set.APIKey = old.APIKey
	}
	// Logged first, so no change takes effect unrecorded.
	b, _ := json.Marshal(viewSettings(set))
	if err := s.auditLog().Append(ai.Record{Type: "settings", Model: set.Model, URL: set.BaseURL, Text: string(b)}); err != nil {
		writeErr(w, err)
		return
	}
	raw, err := json.Marshal(set)
	if err == nil {
		err = s.Rules.SetAI(raw)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	s.Hub.Publish(store.Event{Type: "ai", Data: nil}) // other tabs
	s.aiState(w, r)
}

func (s *Server) aiModels(w http.ResponseWriter, r *http.Request) {
	names, _, err := ai.Models(r.Context(), s.aiSettings(), s.auditLog().Append)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, names)
}

func (s *Server) aiAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Session   string   `json:"session"`
		Text      string   `json:"text"`
		Exchanges []uint64 `json:"exchanges"` // attached by the user
		Note      string   `json:"note"`      // other attached data, e.g. a security finding
		N         int      `json:"n"`         // approval or question
		ID        string   `json:"id"`        // saved chat
		Decision  string   `json:"decision"`
		Task      *ai.Task `json:"task"` // carry it out autonomously
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	chat, err := s.chat(), error(nil)
	switch r.PathValue("action") {
	case "send":
		var sess *store.Session
		if sess, err = s.Mgr.Get(req.Session); err != nil {
			break
		}
		if strings.TrimSpace(req.Text) == "" {
			err = fmt.Errorf("the message is empty")
			break
		}
		attached := req.Note
		for _, id := range req.Exchanges[:min(len(req.Exchanges), 5)] {
			ex, xerr := sess.Exchange(id)
			if xerr != nil {
				err = fmt.Errorf("exchange #%d: %w", id, xerr)
				break
			}
			attached += "\n" + s.exchangeText(ex, sess, aiBodyPreview)
		}
		if err == nil {
			// The real ID: "live" may mean another capture by the time a tool runs.
			if attached = strings.TrimSpace(attached); req.Task != nil {
				err = chat.Work(sess.ID, req.Text, attached, *req.Task)
			} else {
				err = chat.Send(sess.ID, req.Text, attached)
			}
		}
	case "stop":
		chat.Stop()
	case "reset":
		err = chat.Reset()
	case "open":
		err = chat.Open(req.ID)
	case "delete":
		err = chat.Delete(req.ID)
	case "branch":
		err = chat.Branch(req.N)
	case "leave-out":
		err = chat.LeaveOut(req.N, true)
	case "put-back":
		err = chat.LeaveOut(req.N, false)
	case "decide":
		err = chat.Decide(req.N, req.Decision, req.Text)
	default:
		writeErr(w, store.ErrNotFound)
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, chat.State())
}

func (s *Server) aiChats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.chat().List())
}

// aiAgent returns the steps of one agent; the chat's state has only the coordinator's.
func (s *Server) aiAgent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	entries, ok := s.chat().AgentEntries(id)
	if err != nil || !ok {
		writeErr(w, store.ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) notes(w http.ResponseWriter, r *http.Request) {
	sess, err := s.Mgr.Get(r.PathValue("sid"))
	if err != nil {
		writeErr(w, err)
		return
	}
	notes, err := sess.Notes()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, notes)
}

func (s *Server) setNote(w http.ResponseWriter, r *http.Request) {
	sess, err := s.Mgr.Get(r.PathValue("sid"))
	if err != nil {
		writeErr(w, err)
		return
	}
	var n store.Note
	if err = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&n); err == nil {
		n.AI = false
		var notes []store.Note
		if notes, err = sess.SetNote(n); err == nil {
			s.Hub.Publish(store.Event{Type: "ai", Data: nil})
			writeJSON(w, http.StatusOK, notes)
			return
		}
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
}

// aiAudit searches the audit log.
func (s *Server) aiAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	res, err := s.auditLog().Search(ai.AuditQuery{Text: q.Get("q"), Type: q.Get("type"), Chat: q.Get("chat"), Limit: limit})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) aiAuditRecord(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, store.ErrNotFound)
		return
	}
	rec, err := s.auditLog().Get(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) aiAuditFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="ai-audit.jsonl"`)
	http.ServeFile(w, r, s.auditLog().Path)
}
