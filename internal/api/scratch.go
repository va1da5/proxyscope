package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"proxyscope/internal/ai"
	"proxyscope/internal/scratch"
)

// The scratchpad: scripts that run on this machine. Package scratch does the work; here are its API and
// the assistant's tools.

func scratchErr(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, scratch.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, scratch.ErrConflict), errors.Is(err, scratch.ErrRunning), errors.Is(err, scratch.ErrFile):
		status = http.StatusConflict
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) scratchpad(w http.ResponseWriter, _ *http.Request) {
	list := s.Scratch.List()
	for i := range list {
		list[i].Code = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"off": s.Scratch.Off, "scripts": list, "runs": s.Scratch.Runs()})
}

func (s *Server) scratchManual(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	io.WriteString(w, scratch.Manual)
}

func (s *Server) getScratch(w http.ResponseWriter, r *http.Request) {
	sc, err := s.Scratch.Get(r.PathValue("name"))
	if err != nil {
		scratchErr(w, err)
		return
	}
	files, err := s.Scratch.Files(sc.Name)
	if err != nil {
		scratchErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"script": sc, "workspace": s.Scratch.Workspace(sc.Name), "files": files})
}

// putScratch saves a script; its modified time says which version it replaces.
func (s *Server) putScratch(w http.ResponseWriter, r *http.Request) {
	var sc scratch.Script
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*scratch.MaxCode)).Decode(&sc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	sc.Name, sc.AI = r.PathValue("name"), false
	sc, err := s.Scratch.Save(sc, sc.Modified)
	if err != nil {
		scratchErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) deleteScratch(w http.ResponseWriter, r *http.Request) {
	if err := s.Scratch.Delete(r.PathValue("name")); err != nil {
		scratchErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) runScratch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Session string            `json:"session"`
		Params  map[string]string `json:"params"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	sess, err := s.Mgr.Get(cmp.Or(req.Session, "live"))
	if err != nil {
		writeErr(w, err)
		return
	}
	sc, err := s.Scratch.Get(r.PathValue("name"))
	if err != nil {
		scratchErr(w, err)
		return
	}
	id, err := s.Scratch.Start(context.WithoutCancel(r.Context()), sc, scratch.Request{By: "You", Session: sess.ID, Params: req.Params})
	if err != nil {
		scratchErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"id": id})
}

func (s *Server) scratchRun(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	run, out, err := s.Scratch.Output(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "output": out})
}

func (s *Server) stopScratch(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	if err := s.Scratch.Stop(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// scratchFile downloads a workspace file. It is never shown as a page: one made by a script could use this API.
func (s *Server) scratchFile(w http.ResponseWriter, r *http.Request) {
	f, err := s.Scratch.Open(r.PathValue("name"), r.PathValue("path"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		w.Header().Set("X-Modified", strconv.FormatInt(fi.ModTime().UnixMilli(), 10)) // to save it again
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename*=UTF-8''%s", url.PathEscape(path.Base(r.PathValue("path")))))
	io.Copy(w, f)
}

// putScratchFile stores the body as a workspace file; ?modified= says which version it replaces.
func (s *Server) putScratchFile(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scratch.MaxFile))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the file could not be read, or is larger than 64 MiB: " + err.Error()})
		return
	}
	base, _ := strconv.ParseInt(r.URL.Query().Get("modified"), 10, 64)
	f, err := s.Scratch.WriteFile(r.PathValue("name"), r.PathValue("path"), data, base)
	if err != nil {
		scratchErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// deleteScratchFile deletes a file, or with ?dir=1 a folder and everything in it.
func (s *Server) deleteScratchFile(w http.ResponseWriter, r *http.Request) {
	remove := s.Scratch.DeleteFile
	if r.URL.Query().Get("dir") == "1" {
		remove = s.Scratch.DeleteDir
	}
	if err := remove(r.PathValue("name"), r.PathValue("path")); err != nil {
		scratchErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) scratchFolder(w http.ResponseWriter, r *http.Request) {
	s.scratchChange(w, r, func(name, path, _ string) error { return s.Scratch.MakeDir(name, path) })
}

func (s *Server) scratchMove(w http.ResponseWriter, r *http.Request) {
	s.scratchChange(w, r, s.Scratch.Move)
}

func (s *Server) scratchChange(w http.ResponseWriter, r *http.Request, change func(name, path, to string) error) {
	var a struct{ Path, To string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&a); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if err := change(r.PathValue("name"), a.Path, a.To); err != nil {
		scratchErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const (
	runsPrograms = "Runs a program on your machine with your rights: it can read, change and send anything you can, and use ProxyScope without asking."
	scratchTail  = 3000 // characters of the output returned after a run
)

// scriptTools are the scripts that the user offers to the assistant as tools.
func (s *Server) scriptTools() []ai.Tool {
	if s.Scratch.Off != "" {
		return nil
	}
	out := []ai.Tool{}
	for _, sc := range s.Scratch.List() {
		if !sc.Tool {
			continue
		}
		props, required := map[string]any{}, []string{}
		for _, p := range sc.Params {
			props[p.Name] = map[string]string{"type": "string", "description": p.Description}
			if p.Required {
				required = append(required, p.Name)
			}
		}
		params, _ := json.Marshal(map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false})
		out = append(out, ai.Tool{Name: "tool_" + sc.Name, Label: "Script " + sc.Name, Risky: true, Risk: runsPrograms, On: true, CoveredBy: "scratch_run",
			Desc: sc.Description, Params: params,
			Prepare: func(sid string, raw json.RawMessage) (string, func(context.Context) (string, error), error) {
				var given map[string]string
				if err := json.Unmarshal(raw, &given); err != nil {
					return "", nil, fmt.Errorf("bad arguments: %w", err)
				}
				return s.prepareScratch(sid, sc.Name, given)
			}})
	}
	return out
}

// prepareScratch fixes the version of the script, so that what the user approves is what runs.
func (s *Server) prepareScratch(sid, name string, params map[string]string) (string, func(context.Context) (string, error), error) {
	if s.Scratch.Off != "" {
		return "", nil, errors.New(s.Scratch.Off)
	}
	sc, err := s.Scratch.Get(name)
	if err != nil {
		return "", nil, err
	}
	text := "Runs script " + name
	for _, p := range sc.Params {
		if v, ok := params[p.Name]; ok {
			text += fmt.Sprintf("\n%s = %s", p.Name, v)
		}
	}
	return text + "\n\n" + sc.Code, func(ctx context.Context) (string, error) {
		id, err := s.Scratch.Start(ctx, sc, scratch.Request{By: "AI", Session: sid, Params: params})
		if err != nil {
			return "", err
		}
		s.Scratch.Wait(id)
		run, out, err := s.Scratch.Output(id)
		if err != nil {
			return "", err
		}
		return runText(run, out, 0, scratchTail), nil
	}, nil
}

// runText describes a run. Without an offset it shows the end of the output, where the result and errors are.
func runText(run scratch.Run, out string, offset, limit int) string {
	head := fmt.Sprintf("run %d of %s: %s, exit code %d, %.1f s", run.ID, run.Script, run.Status, run.Exit, float64(run.Ms)/1000)
	if run.Error != "" {
		head += ", " + run.Error
	}
	switch {
	case out == "":
		return head + "\nno output"
	case offset == 0 && len(out) > limit:
		return fmt.Sprintf("%s\n[the last %d of %d characters; scratch_read with run and offset for others]\n%s", head, limit, len(out), strings.ToValidUTF8(out[len(out)-limit:], ""))
	}
	return head + "\n" + pageText(out, offset, limit)
}

func (s *Server) scratchTools() []ai.Tool {
	return []ai.Tool{
		{Name: "scratch_read", Label: "Read scratchpad scripts", Desc: "List scripts; or read one by name with its workspace files, a file of it, the output of a run, or the manual. Read the manual before your first script.",
			Params: schema("name; file:string path in its workspace; run:integer; manual:boolean; offset:integer characters; limit:integer default 4000, max 10000"),
			Run:    tool(s.aiScratchRead)},
		{Name: "scratch_save", Label: "Write scratchpad scripts", Risky: true, Risk: "Changes programs that you or the AI may run later. Triggers of a changed script are turned off.",
			Desc: "Create or replace a script. Its first line names the interpreter (#!/usr/bin/env bash). It runs in a workspace of its own, which keeps files between runs. A parameter host is $PARAM_HOST. Python packages are declared in a # /// script block.",
			Params: schema("name:string* lower case, digits, - and _; code:string* the whole script; replace:boolean needed if it exists, settings you leave out stay as they are; description:string what it does and prints, max 300 characters; " +
				"params:[]string each \"name: description\", or \"name*: description\" if required; tool:boolean offer it as a tool of its own; timeout:integer seconds, default 600"),
			Prepare: s.prepareScratchSave},
		{Name: "scratch_run", Label: "Run scratchpad scripts", Risky: true, Risk: runsPrograms, Desc: "Run a saved script to its end and get the last of its output.",
			Params: schema("name:string*; params:object values by name, as strings"),
			Prepare: func(sid string, raw json.RawMessage) (string, func(context.Context) (string, error), error) {
				var a struct {
					Name   string
					Params map[string]string
				}
				if err := json.Unmarshal(raw, &a); err != nil {
					return "", nil, fmt.Errorf("bad arguments: %w", err)
				}
				return s.prepareScratch(sid, a.Name, a.Params)
			}},
		{Name: "scratch_delete", Label: "Delete scratchpad scripts", Risky: true, Risk: "Deletes a script and all files in its workspace for good.", Desc: "Delete a script and its workspace.",
			Params: schema("name:string*"),
			Run: tool(func(_ context.Context, _ string, a struct{ Name string }) (string, error) {
				return "", s.Scratch.Delete(a.Name)
			})},
	}
}

func (s *Server) aiScratchRead(_ context.Context, _ string, a struct {
	Name, File         string
	Run, Offset, Limit int
	Manual             bool
}) (string, error) {
	limit := limitOr(a.Limit, 4000, aiPage)
	switch {
	case a.Manual:
		return pageText(scratch.Manual, a.Offset, limitOr(a.Limit, aiPage, aiPage)), nil
	case a.Run != 0:
		run, out, err := s.Scratch.Output(a.Run)
		return runText(run, s.redact(out), a.Offset, limit), err
	case a.Name == "" && a.File != "":
		return "", errors.New("give the name of the script whose file you want")
	case a.Name == "":
		var b strings.Builder
		for _, sc := range s.Scratch.List() {
			fmt.Fprintf(&b, "%s: %s\n", sc.Name, cmp.Or(sc.Description, "(no description)"))
		}
		return pageText(cmp.Or(b.String(), "there are no scripts yet"), a.Offset, limit), nil
	case a.File != "":
		f, err := s.Scratch.Open(a.Name, a.File)
		if err != nil {
			return "", err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, aiBodyScan))
		return pageText(s.redact(string(b)), a.Offset, limit), err
	}
	sc, err := s.Scratch.Get(a.Name)
	if err != nil {
		return "", err
	}
	files, err := s.Scratch.Files(a.Name)
	if err != nil {
		return "", err
	}
	files = slices.DeleteFunc(files, func(f scratch.File) bool { return f.Dir || f.Main })
	b, _ := json.Marshal(struct {
		scratch.Script
		Code string `json:"code,omitempty"` // hides the one of the script, which follows as text
	}{Script: sc})
	text := string(b) + "\nfiles:"
	for _, f := range files[:min(len(files), 50)] {
		text += fmt.Sprintf(" %s (%d bytes)", f.Path, f.Size)
	}
	if len(files) > 50 {
		text += fmt.Sprintf(" and %d more", len(files)-50)
	}
	return text + "\ncode:\n" + pageText(s.redact(sc.Code), a.Offset, limit), nil
}

// unmask puts back what was hidden from the AI when it read the old code, in the lines that it left alone.
func unmask(code, old string) (string, error) {
	was, seen := strings.Split(old, "\n"), strings.Split(ai.Redact(old), "\n")
	real := map[string]string{}
	if len(was) == len(seen) { // otherwise a hidden value had several lines
		for i, line := range seen {
			if r, ok := real[line]; ok && r != was[i] {
				was[i] = line // can't tell which one is meant: refused below
			}
			real[line] = was[i]
		}
	}
	lines := strings.Split(code, "\n")
	for i, line := range lines {
		if !strings.Contains(line, ai.Masked) {
			continue
		}
		r, ok := real[line]
		if !ok || r == line && !strings.Contains(old, line) {
			return "", fmt.Errorf("line %d has a value that is hidden from you, and saving it would destroy the real one. Copy such lines exactly as you read them, or ask the user to make this change", i+1)
		}
		lines[i] = r
	}
	return strings.Join(lines, "\n"), nil
}

func (s *Server) prepareScratchSave(_ string, raw json.RawMessage) (string, func(context.Context) (string, error), error) {
	var a struct {
		Name, Code, Description string
		Replace, Tool           bool
		Params                  []string
		Timeout                 int
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", nil, fmt.Errorf("bad arguments: %w", err)
	}
	if s.Scratch.Off != "" {
		return "", nil, errors.New(s.Scratch.Off)
	}
	old, err := s.Scratch.Get(a.Name)
	exists := err == nil
	if exists {
		if !a.Replace {
			return "", nil, fmt.Errorf("%s exists already; read it, then give replace, or choose another name", a.Name)
		}
		// Again, over the old settings: what isn't given stays as it is.
		a.Description, a.Tool, a.Timeout = old.Description, old.Tool, old.Timeout
		if err := json.Unmarshal(raw, &a); err != nil {
			return "", nil, fmt.Errorf("bad arguments: %w", err)
		}
	}
	sc := scratch.Script{Name: a.Name, Code: a.Code, Description: a.Description, Tool: a.Tool, Timeout: a.Timeout, AI: true}
	for _, p := range a.Params {
		name, desc, _ := strings.Cut(p, ":")
		name, required := strings.CutSuffix(strings.TrimSpace(name), "*")
		sc.Params = append(sc.Params, scratch.Param{Name: name, Description: strings.TrimSpace(desc), Required: required})
	}
	text := "Creates script " + a.Name
	if exists {
		if a.Params == nil {
			sc.Params = old.Params
		}
		if sc.Code, err = unmask(a.Code, old.Code); err != nil {
			return "", nil, err
		}
		text = "Replaces script " + a.Name
		if old.Trigger.On && old.Code != sc.Code {
			text += " and turns its trigger off"
		}
	}
	if sc.Tool {
		text += "\nThe AI gets it as a tool of its own"
	}
	if sc.Description != "" {
		text += "\n" + sc.Description
	}
	if len(a.Params) > 0 {
		text += "\nParameters: " + strings.Join(a.Params, "; ")
	}
	if sc.Code != a.Code {
		text += "\nLines with " + ai.Masked + " keep the values they have now"
	}
	return text + "\n\n" + a.Code, func(context.Context) (string, error) {
		_, err := s.Scratch.Save(sc, old.Modified)
		return "", err
	}, nil
}
