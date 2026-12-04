package api

import (
	"encoding/json"
	"net/http"

	"proxyscope/internal/security"
)

func (s *Server) securitySettings() security.Settings {
	set, err := security.ParseSettings(s.Rules.Security())
	if err != nil { // hand-edited file: report what we can, with defaults
		return security.Settings{}
	}
	return set
}

func (s *Server) securityReport(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.Security.Report(sess, s.securitySettings()))
}

func (s *Server) securityAction(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(w, r)
	if !ok {
		return
	}
	if err := s.Security.Do(sess, r.PathValue("action")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.Security.Report(sess, s.securitySettings()))
}

func (s *Server) getSecuritySettings(w http.ResponseWriter, r *http.Request) {
	set, err := security.ParseSettings(s.Rules.Security())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, set)
}

func (s *Server) putSecuritySettings(w http.ResponseWriter, r *http.Request) {
	var set security.Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&set); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if err := set.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	raw, err := json.Marshal(set)
	if err == nil {
		err = s.Rules.SetSecurity(raw)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, set)
}
