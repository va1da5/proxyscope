package api

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"proxyscope/internal/ai"
	"proxyscope/internal/store"
)

// aiRoles are the assistant's specialists. A tool that no role lists can't be used at all.
var aiRoles = []ai.Role{
	{Name: "traffic", Label: "Traffic", About: "finds, reads, counts and compares captured requests and responses; highlights them; artifacts (reusable usernames, IDs, tokens…) and the patterns that capture them; other capture sessions",
		Tools: []string{"search_traffic", "get_exchange", "compare_exchanges", "list_sessions", "decode", "highlight", "find_artifacts", "add_artifact", "save_pattern", "add_note"}},
	{Name: "security", Label: "Security", About: "security findings, checking them against the traffic, passive and active scans",
		Tools: []string{"security_findings", "search_traffic", "get_exchange", "compare_exchanges", "decode", "highlight", "passive_scan", "active_scan", "find_artifacts", "add_note"}},
	{Name: "repeater", Label: "Repeater", About: "sends requests, writes and runs scripts that send many requests and check the answers; can use artifacts, also hidden ones, as {{artifact:ID}}",
		Tools: []string{"scripts", "run_script", "script_output", "save_script", "delete_script", "send_request", "send_raw", "search_traffic", "get_exchange", "decode", "find_artifacts", "add_note"}},
	{Name: "analytics", Label: "Analytics", About: "site tree, domains, parameters, content types, technologies, broken and unvisited links",
		Tools: []string{"analytics", "check_links", "search_traffic", "get_exchange", "add_note"}},
	{Name: "scripting", Label: "Scripting", Scripts: true, About: "the scratchpad: writes and runs programs on the user's machine (bash, Python, Node…), for what no other agent can do: files, installed command line tools, bulk processing, own checks. Also runs the user's saved scripts, which it knows by name",
		Tools: []string{"scratch_read", "scratch_save", "scratch_run", "scratch_delete", "search_traffic", "get_exchange", "add_note"}},
	{Name: "control", Label: "Proxy control", About: "ProxyScope itself: settings, scope, capture rules, modules, held requests, starting, renaming and deleting sessions",
		Tools: []string{"get_settings", "set_scope", "set_capture_rules", "set_security_settings", "set_module", "intercept_queue", "intercept_decide", "set_intercept", "list_sessions", "session_control", "delete_session"}},
}

func (s *Server) aiAddNote(_ context.Context, sid string, a struct {
	Text      string
	Replaces  int
	Important bool
}) (string, error) {
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Text) == "" {
		return "", errors.New("the note is empty")
	}
	notes, err := sess.SetNote(store.Note{ID: a.Replaces, Text: a.Text, AI: true, Important: a.Important})
	if err != nil {
		return "", err
	}
	id := a.Replaces
	if id == 0 {
		id = notes[len(notes)-1].ID
	}
	return fmt.Sprintf("saved as note %d", id), nil
}

func (s *Server) caseNotes(sid string) ([]store.Note, error) {
	sess, err := s.Mgr.Get(sid)
	if err != nil {
		return nil, err
	}
	return sess.Notes()
}
