package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Helpers that let the assistant take exactly the piece of data it needs.

// aiPage is the most characters of data in one result, below the limit at which results are cut.
const aiPage = 10_000

// maxMatches is where grep stops counting.
const maxMatches = 10_000

// limitOr applies the default and maximum of a limit argument.
func limitOr(limit, def, most int) int {
	if limit <= 0 {
		return def
	}
	return min(limit, most)
}

// pageRows renders rows offset… and says what comes next. Fewer than limit are returned when they are long.
func pageRows(n, offset, limit int, row func(int) string) string {
	var b strings.Builder
	start := min(max(offset, 0), n)
	end := start
	for end < n && end-start < limit {
		r := clipText(row(end), aiPage)
		if end > start && b.Len()+len(r) > aiPage {
			break
		}
		b.WriteString(r + "\n")
		end++
	}
	switch {
	case end < n:
		fmt.Fprintf(&b, "[%d-%d of %d; next offset=%d]", start+1, end, n, end)
	case start == n && n > 0:
		fmt.Fprintf(&b, "[offset is past the end: %d in all]", n)
	default:
		fmt.Fprintf(&b, "[%d-%d of %d, the end]", min(start+1, n), end, n)
	}
	return b.String()
}

// pageText is pageRows for characters of a text.
func pageText(text string, offset, limit int) string {
	start := min(max(offset, 0), len(text))
	end := min(start+limit, len(text))
	out := strings.ToValidUTF8(text[start:end], "")
	switch {
	case end < len(text):
		out += fmt.Sprintf("\n[characters %d-%d of %d; next offset=%d]", start, end, len(text), end)
	case start > 0:
		out += fmt.Sprintf("\n[characters %d-%d of %d, the end]", start, end, len(text))
	}
	return out
}

// grepText lists matches of a regular expression with the text around them.
func grepText(text, pattern string, context, offset, limit int) (string, error) {
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return "", err
	}
	found := re.FindAllStringIndex(text, maxMatches)
	if len(found) == 0 {
		return "no matches", nil
	}
	out := pageRows(len(found), offset, limit, func(i int) string {
		m := found[i]
		around := text[max(0, m[0]-context):min(len(text), m[1]+context)]
		return fmt.Sprintf("@%d: %s", m[0], strings.Join(strings.Fields(strings.ToValidUTF8(around, "")), " "))
	})
	if len(found) == maxMatches {
		out += "\n[counting stopped here; there may be more matches]"
	}
	return out, nil
}

func parseJSON(text string) (any, error) {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, fmt.Errorf("the body is not complete JSON (%w); use grep or offset", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("the body has more after its first JSON value, such as one value per line; use grep or offset")
	}
	return v, nil
}

func jsonText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v) // came from JSON
	return strings.TrimSpace(b.String())
}

var jsonStep = regexp.MustCompile(`[^.\[\]]+|\[\d*(?::\d*)?\]`)

// jsonPick returns the value at a path such as items[0].name, items[].id (of every item) or items[10:20].
func jsonPick(v any, path string) (any, error) {
	return pickSteps(v, jsonStep.FindAllString(strings.TrimPrefix(path, "$"), -1))
}

func pickSteps(v any, steps []string) (any, error) {
	if len(steps) == 0 {
		return v, nil
	}
	step := steps[0]
	if step[0] != '[' {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%q: not an object but %s", step, jsonOutline(v, 1))
		}
		c, ok := m[step]
		if !ok {
			keys := slices.Sorted(maps.Keys(m))
			return nil, fmt.Errorf("no key %q; there are: %s", step, strings.Join(keys[:min(len(keys), 40)], ", "))
		}
		return pickSteps(c, steps[1:])
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: not an array but %s", step, jsonOutline(v, 1))
	}
	from, to, many := strings.Cut(step[1:len(step)-1], ":")
	if from != "" && !many {
		i, err := strconv.Atoi(from)
		if err != nil || i >= len(list) {
			return nil, fmt.Errorf("%s: the array has %d items", step, len(list))
		}
		return pickSteps(list[i], steps[1:])
	}
	start, end := 0, len(list)
	if n, err := strconv.Atoi(from); err == nil {
		start = min(n, len(list))
	}
	if n, err := strconv.Atoi(to); err == nil {
		end = max(start, min(n, len(list)))
	}
	out := []any{}
	var failed error
	for _, c := range list[start:end] {
		x, err := pickSteps(c, steps[1:])
		if err != nil { // items may differ: null where the value is missing
			failed = err
		}
		out = append(out, x)
	}
	if failed != nil && !slices.ContainsFunc(out, func(x any) bool { return x != nil }) {
		return nil, failed
	}
	return out, nil
}

// jsonOutline describes the shape of a value: keys, types and array lengths, but no data.
func jsonOutline(v any, depth int) string {
	switch t := v.(type) {
	case map[string]any:
		if depth == 0 {
			return fmt.Sprintf("{%d keys}", len(t))
		}
		const most = 60
		parts := []string{}
		for i, k := range slices.Sorted(maps.Keys(t)) {
			if i == most {
				parts = append(parts, fmt.Sprintf("+%d keys", len(t)-most))
				break
			}
			parts = append(parts, k+":"+jsonOutline(t[k], depth-1))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		if len(t) == 0 {
			return "[]"
		}
		if len(t) > 1 { // others may have different keys
			return fmt.Sprintf("[%d items, first: %s]", len(t), jsonOutline(t[0], depth))
		}
		return "[1 item: " + jsonOutline(t[0], depth) + "]"
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "boolean"
	}
	return "null"
}

// flattenJSON lists the leaves of a value by path.
func flattenJSON(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			out[prefix] = "{}"
		}
		for k, c := range t {
			flattenJSON(strings.TrimPrefix(prefix+"."+k, "."), c, out)
		}
	case []any:
		if len(t) == 0 {
			out[prefix] = "[]"
		}
		for i, c := range t {
			flattenJSON(fmt.Sprintf("%s[%d]", prefix, i), c, out)
		}
	default:
		out[prefix] = jsonText(v)
	}
}

// diffValues lists what differs between two sets of named values.
func diffValues(what string, a, b map[string]string) (lines []string) {
	keys := maps.Clone(a)
	maps.Copy(keys, b)
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		x, inA := a[k]
		y, inB := b[k]
		switch {
		case !inB:
			lines = append(lines, fmt.Sprintf("%s %s: only in a: %s", what, k, clipText(x, 200)))
		case !inA:
			lines = append(lines, fmt.Sprintf("%s %s: only in b: %s", what, k, clipText(y, 200)))
		case x != y:
			from := 0 // of long values, show the part that differs
			if len(x) > 200 || len(y) > 200 {
				for from < min(len(x), len(y)) && x[from] == y[from] {
					from++
				}
				from = max(from-40, 0)
			}
			part := func(s string) string {
				if from > 0 {
					return "…" + clipText(strings.ToValidUTF8(s[from:], ""), 200)
				}
				return clipText(s, 200)
			}
			lines = append(lines, fmt.Sprintf("%s %s: %s → %s", what, k, part(x), part(y)))
		}
	}
	return lines
}

// diffBodies compares JSON by value and other text line by line, ignoring moved lines.
func diffBodies(a, b string) []string {
	x, err1 := parseJSON(a)
	y, err2 := parseJSON(b)
	if errors.Join(err1, err2) == nil {
		fa, fb := map[string]string{}, map[string]string{}
		flattenJSON("", x, fa)
		flattenJSON("", y, fb)
		return diffValues("body", fa, fb)
	}
	count := map[string]int{}
	for _, l := range strings.Split(b, "\n") {
		count[l]++
	}
	var gone, added []string
	for _, l := range strings.Split(a, "\n") {
		if count[l]--; count[l] < 0 {
			gone = append(gone, "body only in a: "+clipText(strings.TrimSpace(l), 300))
		}
	}
	for _, l := range strings.Split(b, "\n") {
		if count[l] > 0 {
			count[l]--
			added = append(added, "body only in b: "+clipText(strings.TrimSpace(l), 300))
		}
	}
	return append(gone, added...)
}
