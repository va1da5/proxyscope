package security

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// WriteText prints a report for people reading CI logs.
func (rep *Report) WriteText(w io.Writer) error {
	fmt.Fprintf(w, "ProxyScope security scan: %d exchanges, %d issues", rep.Scanned, len(rep.Issues))
	for s := Critical; s >= Info; s-- {
		if n := rep.Counts[s]; n > 0 {
			fmt.Fprintf(w, ", %d %s", n, s)
		}
	}
	fmt.Fprintln(w)
	if rep.VulnError != "" {
		fmt.Fprintln(w, "\nWARNING: component vulnerability checks are incomplete: "+rep.VulnError)
	}
	for _, x := range rep.Warnings {
		fmt.Fprintln(w, "note: "+x)
	}
	for _, is := range rep.Issues {
		mark := ""
		if is.Suppressed {
			mark = " (suppressed)"
		} else if !is.New {
			mark = " (in baseline)"
		}
		where := is.Host
		if is.Path != "" {
			where += " " + is.Method + " " + is.Path
		}
		if is.Where != "" {
			where += " [" + is.Where + "]"
		}
		fmt.Fprintf(w, "\n%-8s %s%s\n         %s  (%d×)\n         %s\n", strings.ToUpper(is.Severity.String()), is.Title, mark, where, is.Count,
			strings.ReplaceAll(is.Evidence, "\n", "\n         "))
	}
	return nil
}

// securitySeverity is the score GitHub code scanning uses to label a result.
var securitySeverity = map[Severity]string{Critical: "9.5", High: "8.0", Medium: "5.5", Low: "3.0", Info: "0.0"}

func sarifLevel(s Severity) string {
	switch {
	case s >= High:
		return "error"
	case s == Medium:
		return "warning"
	}
	return "note"
}

// WriteSARIF writes the report as SARIF 2.1.0 (GitHub/GitLab code scanning, most CI dashboards).
func (rep *Report) WriteSARIF(w io.Writer, version string) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID         string         `json:"id"`
		Name       string         `json:"name"`
		Short      msg            `json:"shortDescription"`
		Full       msg            `json:"fullDescription"`
		Help       msg            `json:"help"`
		HelpURI    string         `json:"helpUri,omitempty"`
		Default    map[string]any `json:"defaultConfiguration"`
		Properties map[string]any `json:"properties"`
	}
	type result struct {
		RuleID       string            `json:"ruleId"`
		Level        string            `json:"level"`
		Message      msg               `json:"message"`
		Locations    []map[string]any  `json:"locations"`
		Fingerprints map[string]string `json:"partialFingerprints"`
		Properties   map[string]any    `json:"properties"`
	}
	rules := []rule{}
	index := map[string]int{}
	results := []result{}
	for _, is := range rep.Issues {
		if is.Suppressed {
			continue
		}
		r := rep.Rules[is.Rule]
		if _, ok := index[r.ID]; !ok {
			index[r.ID] = len(rules)
			cwe := "CWE-" + strconv.Itoa(r.CWE)
			rules = append(rules, rule{
				ID: r.ID, Name: r.ID, Short: msg{r.Title}, Full: msg{r.Description}, Help: msg{r.Fix},
				HelpURI: "https://cwe.mitre.org/data/definitions/" + strconv.Itoa(r.CWE) + ".html",
				Default: map[string]any{"level": sarifLevel(is.Severity)},
				Properties: map[string]any{
					"tags":              []string{"security", cwe, strings.SplitN(r.OWASP, " ", 2)[0]},
					"security-severity": securitySeverity[is.Severity],
				},
			})
		}
		text := is.Title + " on " + is.Host
		if is.Path != "" {
			text += " " + is.Method + " " + is.Path
		}
		if is.Where != "" {
			text += " (" + is.Where + ")"
		}
		text += ". Evidence: " + is.Evidence
		results = append(results, result{
			RuleID: is.Rule, Level: sarifLevel(is.Severity), Message: msg{text},
			Locations:    []map[string]any{{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": is.URL}}}},
			Fingerprints: map[string]string{"proxyscope/v1": is.Key},
			Properties:   map[string]any{"severity": is.Severity.String(), "occurrences": is.Count, "new": is.New},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "ProxyScope", "version": version, "rules": rules}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
