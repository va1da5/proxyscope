package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"proxyscope/internal/capture"
	"proxyscope/internal/repeater"
	"proxyscope/internal/store"
)

// apiOp is one operation taken from an OpenAPI or GraphQL schema, ready to probe.
type apiOp struct {
	method, url string
	headers     []capture.Header
	body        string
	findings    []Finding // schema-level findings for this operation
	noProbe     bool      // destructive path (/logout, /delete…): record findings, send nothing
}

const (
	maxSchemaBytes = 20 << 20
	maxSchemaOps   = 500
	maxSampleDepth = 4
)

// exchange turns an operation into a request-only exchange the endpoint probes can replay.
func (op apiOp) exchange() *capture.Exchange {
	ex := &capture.Exchange{Kind: capture.KindHTTP}
	ex.Request.Method, ex.Request.URL, ex.Request.Headers, ex.Request.Body = op.method, op.url, op.headers, []byte(op.body)
	return ex
}

// specPath matches captured or probed URLs that may hold an API description.
var specPath = regexp.MustCompile(`(?i)openapi|swagger|api-docs|graphql`)

// loadSchemas reads every schema source and returns its operations. URL sources go through
// the prober (so they must be inside the targets); notes tell the user what was loaded or failed.
func (p *prober) loadSchemas(ctx context.Context, sess *store.Session, sources []string) (ops []apiOp, notes []string, err error) {
	type doc struct {
		source string // shown to the user
		base   string // URL the document came from ("" for files)
		body   []byte
	}
	var docs []doc
	seen := map[string]bool{}
	for _, src := range sources {
		if src == "" || seen[src] {
			continue
		}
		seen[src] = true
		if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
			rq := repeater.Request{Method: "GET", URL: src, Headers: []capture.Header{{Name: "Accept", Value: "application/json"}}}
			if u, err := url.Parse(src); err == nil && strings.Contains(strings.ToLower(u.Path), "graphql") {
				rq = p.introspection(src) // a GraphQL endpoint: ask it for its schema
			}
			r, err := p.do(ctx, rq, "schema")
			switch {
			case errors.Is(err, errSkip):
				notes = append(notes, "schema "+src+" skipped: not inside the active targets (or GET is not allowed)")
			case err != nil:
				return ops, notes, err
			case r.Error != "" || r.Status != 200:
				notes = append(notes, fmt.Sprintf("schema %s could not be fetched: %s", src, describe(repeater.Request{Method: "GET", URL: src}, r)))
			default:
				docs = append(docs, doc{src, src, []byte(r.Body)})
			}
			continue
		}
		b, err := os.ReadFile(src)
		if err == nil && len(b) > maxSchemaBytes {
			err = fmt.Errorf("larger than %d MiB", maxSchemaBytes>>20)
		}
		if err != nil {
			notes = append(notes, "schema "+src+" could not be read: "+err.Error())
			continue
		}
		docs = append(docs, doc{src, "", b})
	}
	// Schemas the app served during the captured session.
	for _, su := range sess.List(store.Filter{}) {
		if su.Status != 200 || !specPath.MatchString(su.Path) || !strings.Contains(su.ContentType, "json") || seen[su.URL] {
			continue
		}
		if ex, err := sess.Exchange(su.ID); err == nil {
			if b := []byte(bodyText(&ex.Response.Message)); isSchema(b) {
				seen[su.URL] = true
				docs = append(docs, doc{su.URL + " (captured)", su.URL, b})
			}
		}
	}

	for _, d := range docs {
		var got []apiOp
		var err error
		switch {
		case isGraphQL(d.body):
			endpoint := d.base
			if endpoint == "" {
				err = errors.New("a GraphQL introspection result from a file needs the endpoint URL; list the endpoint URL instead")
				break
			}
			got, err = graphQLOps(d.body, endpoint, p.methods["POST"], p.schemaAuth())
		case isOpenAPI(d.body):
			got, err = p.openAPIOps(d.body, d.base)
		default:
			err = errors.New("not an OpenAPI/Swagger JSON document or GraphQL introspection result (YAML is not supported)")
		}
		if err != nil {
			notes = append(notes, "schema "+d.source+": "+err.Error())
			continue
		}
		allowed := 0
		for _, op := range got {
			if p.allowed(op.method, op.url) {
				allowed++
			}
		}
		notes = append(notes, fmt.Sprintf("schema %s: %d operations, %d inside the targets and allowed methods", d.source, len(got), allowed))
		ops = append(ops, got...)
	}
	return ops, notes, nil
}

// introspection is the request that asks a GraphQL endpoint for its schema: POST when allowed, else GET.
func (p *prober) introspection(endpoint string) repeater.Request {
	hs := []capture.Header{{Name: "Accept", Value: "application/json"}}
	for k, v := range p.schemaAuth() {
		hs = append(hs, capture.Header{Name: k, Value: v})
	}
	if p.methods["POST"] {
		b, _ := json.Marshal(map[string]string{"query": introspectionQuery})
		return repeater.Request{Method: "POST", URL: endpoint, Body: string(b), Headers: append(hs, capture.Header{Name: "Content-Type", Value: "application/json"})}
	}
	u, _ := url.Parse(endpoint)
	q := u.Query()
	q.Set("query", introspectionQuery)
	u.RawQuery = q.Encode()
	return repeater.Request{Method: "GET", URL: u.String(), Headers: hs}
}

func isSchema(b []byte) bool { return isOpenAPI(b) || isGraphQL(b) }

func isOpenAPI(b []byte) bool {
	var d struct{ OpenAPI, Swagger string }
	return json.Unmarshal(b, &d) == nil && (d.OpenAPI != "" || d.Swagger != "")
}

func isGraphQL(b []byte) bool {
	var d struct {
		Data struct {
			Schema json.RawMessage `json:"__schema"`
		} `json:"data"`
	}
	return json.Unmarshal(b, &d) == nil && len(d.Data.Schema) > 0
}

// ---------- OpenAPI / Swagger ----------

type oaSchema struct {
	Ref        string               `json:"$ref"`
	Type       any                  `json:"type"` // string, or a list in OpenAPI 3.1
	Format     string               `json:"format"`
	Properties map[string]*oaSchema `json:"properties"`
	Items      *oaSchema            `json:"items"`
	AllOf      []*oaSchema          `json:"allOf"`
	OneOf      []*oaSchema          `json:"oneOf"`
	AnyOf      []*oaSchema          `json:"anyOf"`
	Example    any                  `json:"example"`
	Default    any                  `json:"default"`
	Enum       []any                `json:"enum"`
}

type oaParam struct {
	Ref      string    `json:"$ref"`
	Name     string    `json:"name"`
	In       string    `json:"in"`
	Required bool      `json:"required"`
	Schema   *oaSchema `json:"schema"`
	oaSchema           // Swagger 2 puts type/format/example on the parameter itself
}

type oaContent map[string]struct {
	Schema  *oaSchema `json:"schema"`
	Example any       `json:"example"`
}

type oaOp struct {
	Parameters  []oaParam `json:"parameters"`
	RequestBody *struct {
		Ref     string    `json:"$ref"`
		Content oaContent `json:"content"`
	} `json:"requestBody"`
	Security  *[]map[string][]string `json:"security"`
	Consumes  []string               `json:"consumes"`
	Responses map[string]struct {
		Content oaContent `json:"content"`
		Schema  *oaSchema `json:"schema"` // Swagger 2
	} `json:"responses"`
}

type oaDoc struct {
	OpenAPI string `json:"openapi"`
	Swagger string `json:"swagger"`
	Servers []struct {
		URL       string `json:"url"`
		Variables map[string]struct {
			Default string `json:"default"`
		} `json:"variables"`
	} `json:"servers"`
	Host       string                                `json:"host"`
	BasePath   string                                `json:"basePath"`
	Schemes    []string                              `json:"schemes"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas         map[string]*oaSchema       `json:"schemas"`
		Parameters      map[string]*oaParam        `json:"parameters"`
		SecuritySchemes map[string]json.RawMessage `json:"securitySchemes"`
	} `json:"components"`
	Definitions         map[string]*oaSchema       `json:"definitions"`
	Parameters          map[string]*oaParam        `json:"parameters"`
	SecurityDefinitions map[string]json.RawMessage `json:"securityDefinitions"`
	Security            []map[string][]string      `json:"security"`
}

func (d *oaDoc) schemaRef(ref string) *oaSchema {
	name := path.Base(ref)
	switch {
	case strings.HasPrefix(ref, "#/components/schemas/"):
		return d.Components.Schemas[name]
	case strings.HasPrefix(ref, "#/definitions/"):
		return d.Definitions[name]
	}
	return nil
}

func (d *oaDoc) paramRef(ref string) *oaParam {
	name := path.Base(ref)
	switch {
	case strings.HasPrefix(ref, "#/components/parameters/"):
		return d.Components.Parameters[name]
	case strings.HasPrefix(ref, "#/parameters/"):
		return d.Parameters[name]
	}
	return nil
}

func (s *oaSchema) typ() string {
	switch t := s.Type.(type) {
	case string:
		return t
	case []any:
		for _, x := range t {
			if v, ok := x.(string); ok && v != "null" {
				return v
			}
		}
	}
	if s.Properties != nil {
		return "object"
	}
	return ""
}

// sample builds an example value: example → default → enum → generated from the type.
func (d *oaDoc) sample(s *oaSchema, depth int) any {
	if s == nil || depth > maxSampleDepth {
		return nil
	}
	if s.Ref != "" {
		return d.sample(d.schemaRef(s.Ref), depth+1)
	}
	switch {
	case s.Example != nil:
		return s.Example
	case s.Default != nil:
		return s.Default
	case len(s.Enum) > 0:
		return s.Enum[0]
	case len(s.AllOf) > 0:
		out := map[string]any{}
		for _, part := range s.AllOf {
			if m, ok := d.sample(part, depth+1).(map[string]any); ok {
				for k, v := range m {
					out[k] = v
				}
			}
		}
		return out
	case len(s.OneOf) > 0:
		return d.sample(s.OneOf[0], depth+1)
	case len(s.AnyOf) > 0:
		return d.sample(s.AnyOf[0], depth+1)
	}
	switch s.typ() {
	case "integer", "number":
		return 1
	case "boolean":
		return true
	case "array":
		if v := d.sample(s.Items, depth+1); v != nil {
			return []any{v}
		}
		return []any{}
	case "object":
		out := map[string]any{}
		for k, ps := range s.Properties {
			if v := d.sample(ps, depth+1); v != nil {
				out[k] = v
			}
		}
		return out
	}
	switch s.Format {
	case "uuid":
		return "00000000-0000-4000-8000-000000000001"
	case "email":
		return "probe@example.com"
	case "date-time":
		return "2026-01-01T00:00:00Z"
	case "date":
		return "2026-01-01"
	case "uri", "url":
		return "https://example.com/"
	}
	return "test"
}

var sensitiveField = regexp.MustCompile(`(?i)^(password|passwd|pwd|password_?hash|secret|client_?secret|api_?secret|private_?key|ssn|social_?security(_?number)?|credit_?card(_?number)?|card_?number|cvv|cvc|pin)$`)

// sensitiveFields lists property paths in s whose names look secret.
func (d *oaDoc) sensitiveFields(s *oaSchema, prefix string, depth int, out *[]string) {
	if s == nil || depth > maxSampleDepth {
		return
	}
	if s.Ref != "" {
		d.sensitiveFields(d.schemaRef(s.Ref), prefix, depth+1, out)
		return
	}
	for _, part := range append(append(append([]*oaSchema{}, s.AllOf...), s.OneOf...), s.AnyOf...) {
		d.sensitiveFields(part, prefix, depth+1, out)
	}
	d.sensitiveFields(s.Items, prefix+"[]", depth+1, out)
	for k, ps := range s.Properties {
		if sensitiveField.MatchString(k) {
			*out = append(*out, strings.TrimPrefix(prefix+"."+k, "."))
		}
		d.sensitiveFields(ps, prefix+"."+k, depth+1, out)
	}
}

func (d *oaDoc) servers(base string, fallback []string) []string {
	var out []string
	for _, s := range d.Servers {
		u := s.URL
		for k, v := range s.Variables {
			u = strings.ReplaceAll(u, "{"+k+"}", v.Default)
		}
		out = append(out, u)
	}
	if d.Swagger != "" && (d.Host != "" || d.BasePath != "") {
		scheme := "https"
		if len(d.Schemes) > 0 {
			scheme = d.Schemes[0]
		}
		if d.Host != "" {
			out = append(out, scheme+"://"+d.Host+d.BasePath)
		} else {
			out = append(out, d.BasePath)
		}
	}
	if len(out) == 0 {
		out = []string{"/"}
	}
	// Relative server URLs resolve against where the document came from, or the targets' origins.
	var res []string
	for _, s := range out {
		su, err := url.Parse(s)
		if err != nil {
			continue
		}
		if su.IsAbs() {
			res = append(res, strings.TrimRight(s, "/"))
			continue
		}
		bases := fallback
		if base != "" {
			bases = []string{base}
		}
		for _, b := range bases {
			if bu, err := url.Parse(b); err == nil && bu.IsAbs() {
				res = append(res, strings.TrimRight(bu.ResolveReference(su).String(), "/"))
			}
		}
	}
	return res
}

var methodsInSpec = []string{"get", "head", "options", "post", "put", "patch", "delete"}

// openAPIOps turns an OpenAPI 3 or Swagger 2 document into operations against its servers.
func (p *prober) openAPIOps(b []byte, base string) ([]apiOp, error) {
	var d oaDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var origins []string
	for _, t := range p.targets.Include {
		if u, err := url.Parse(t); err == nil && u.IsAbs() {
			origins = append(origins, u.Scheme+"://"+u.Host)
		}
	}
	servers := d.servers(base, origins)
	if len(servers) == 0 {
		return nil, errors.New("no usable server URL (add an absolute servers[].url, or list the schema by URL)")
	}
	usesAuth := len(d.Components.SecuritySchemes)+len(d.SecurityDefinitions) > 0
	authHdrs := p.schemaAuth()

	paths := make([]string, 0, len(d.Paths))
	for k := range d.Paths {
		paths = append(paths, k)
	}
	sort.Strings(paths)
	var ops []apiOp
	for _, pth := range paths {
		item := d.Paths[pth]
		var shared []oaParam
		if raw, ok := item["parameters"]; ok {
			json.Unmarshal(raw, &shared)
		}
		for _, m := range methodsInSpec {
			raw, ok := item[m]
			if !ok {
				continue
			}
			var op oaOp
			if json.Unmarshal(raw, &op) != nil {
				continue
			}
			for _, srv := range servers {
				if len(ops) >= maxSchemaOps {
					return ops, nil
				}
				ops = append(ops, d.buildOp(strings.ToUpper(m), srv, pth, op, shared, usesAuth, authHdrs))
			}
		}
	}
	return ops, nil
}

func (d *oaDoc) buildOp(method, server, pth string, op oaOp, shared []oaParam, usesAuth bool, authHdrs map[string]string) apiOp {
	params := map[string]oaParam{}
	for _, list := range [][]oaParam{shared, op.Parameters} { // operation parameters override path-level ones
		for _, pa := range list {
			if pa.Ref != "" {
				if r := d.paramRef(pa.Ref); r != nil {
					pa = *r
				}
			}
			params[pa.In+":"+pa.Name] = pa
		}
	}
	q := url.Values{}
	full := pth
	var body any
	var form url.Values
	for _, pa := range params {
		s := pa.Schema
		if s == nil {
			s = &pa.oaSchema
		}
		v := d.sample(s, 0)
		str := fmt.Sprint(v)
		if bs, err := json.Marshal(v); err == nil && (strings.HasPrefix(string(bs), "{") || strings.HasPrefix(string(bs), "[")) {
			str = string(bs)
		}
		switch pa.In {
		case "path":
			full = strings.ReplaceAll(full, "{"+pa.Name+"}", url.PathEscape(str))
		case "query":
			q.Set(pa.Name, str)
		case "body": // Swagger 2
			body = v
		case "formData":
			if form == nil {
				form = url.Values{}
			}
			form.Set(pa.Name, str)
		}
	}
	out := apiOp{method: method, url: server + full}
	if len(q) > 0 {
		out.url += "?" + q.Encode()
	}
	if op.RequestBody != nil {
		for ct, c := range op.RequestBody.Content {
			if strings.Contains(ct, "json") {
				body = c.Example
				if body == nil {
					body = d.sample(c.Schema, 0)
				}
				break
			}
			if ct == "application/x-www-form-urlencoded" {
				if m, ok := d.sample(c.Schema, 0).(map[string]any); ok {
					form = url.Values{}
					for k, v := range m {
						form.Set(k, fmt.Sprint(v))
					}
				}
			}
		}
	}
	switch {
	case body != nil:
		b, _ := json.Marshal(body)
		out.body = string(b)
		out.headers = append(out.headers, capture.Header{Name: "Content-Type", Value: "application/json"})
	case form != nil:
		out.body = form.Encode()
		out.headers = append(out.headers, capture.Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
	}

	sec := d.Security
	if op.Security != nil {
		sec = *op.Security
	}
	open := len(sec) == 0
	for _, req := range sec {
		open = open || len(req) == 0 // {} means "no auth" is one of the options
	}
	if usesAuth && open {
		out.findings = append(out.findings, Finding{Rule: "schema-operation-no-auth", Evidence: method + " " + pth + " declares no security requirement, although the API defines security schemes"})
	}
	if !open {
		for k, v := range authHdrs {
			out.headers = append(out.headers, capture.Header{Name: k, Value: v})
		}
	}
	if u, err := url.Parse(server); err == nil && u.Scheme == "http" && !isLocal(u.Hostname()) {
		out.findings = append(out.findings, Finding{Rule: "schema-cleartext-server", Evidence: "server " + server})
	}
	var fields []string
	for code, r := range op.Responses {
		if !strings.HasPrefix(code, "2") {
			continue
		}
		d.sensitiveFields(r.Schema, "", 0, &fields)
		for _, c := range r.Content {
			d.sensitiveFields(c.Schema, "", 0, &fields)
		}
	}
	sort.Strings(fields)
	for i, f := range fields {
		if i == 0 || f != fields[i-1] {
			out.findings = append(out.findings, Finding{Rule: "schema-sensitive-field", Where: f, Evidence: method + " " + pth + " returns field " + f})
		}
	}
	return out
}

// schemaAuth is the identity generated requests use: the primary profile, else the first one.
func (p *prober) schemaAuth() map[string]string {
	profiles, primary := p.identity()
	if hs, ok := profiles[primary]; ok {
		return hs
	}
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > 0 {
		return profiles[names[0]]
	}
	return nil
}

// ---------- GraphQL ----------

// introspectionQuery asks for what operation generation needs (query fields, arguments, types).
const introspectionQuery = `{__schema{queryType{name} types{kind name fields{name args{name type{...T}} type{...T}} enumValues{name}}}} fragment T on __Type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}`

type gqlType struct {
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	OfType *gqlType `json:"ofType"`
}

func (t *gqlType) String() string {
	switch {
	case t == nil:
		return ""
	case t.Kind == "NON_NULL":
		return t.OfType.String() + "!"
	case t.Kind == "LIST":
		return "[" + t.OfType.String() + "]"
	}
	return t.Name
}

func (t *gqlType) named() *gqlType {
	for t != nil && t.OfType != nil {
		t = t.OfType
	}
	return t
}

// graphQLOps builds one query per root query field, with every scalar argument passed as a
// variable so the parameter probes can inject into it. Mutations are never generated: they write data.
func graphQLOps(b []byte, endpoint string, post bool, auth map[string]string) ([]apiOp, error) {
	var d struct {
		Data struct {
			Schema struct {
				QueryType struct{ Name string } `json:"queryType"`
				Types     []struct {
					Kind   string `json:"kind"`
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string   `json:"name"`
							Type *gqlType `json:"type"`
						} `json:"args"`
						Type *gqlType `json:"type"`
					} `json:"fields"`
					EnumValues []struct{ Name string } `json:"enumValues"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	types := map[string]int{}
	for i, t := range d.Data.Schema.Types {
		types[t.Name] = i
	}
	qi, ok := types[d.Data.Schema.QueryType.Name]
	if !ok {
		return nil, errors.New("introspection result has no query type")
	}
	scalarValue := func(t *gqlType) (any, bool) {
		n := t.named()
		if n == nil {
			return nil, false
		}
		switch n.Kind {
		case "ENUM":
			if i, ok := types[n.Name]; ok && len(d.Data.Schema.Types[i].EnumValues) > 0 {
				return d.Data.Schema.Types[i].EnumValues[0].Name, true
			}
			return nil, false
		case "SCALAR":
			switch n.Name {
			case "Int", "Float":
				return 1, true
			case "Boolean":
				return true, true
			case "ID":
				return "1", true
			}
			return "test", true
		}
		return nil, false
	}
	selection := func(t *gqlType) string {
		n := t.named()
		i, ok := types[n.Name]
		if !ok || (n.Kind != "OBJECT" && n.Kind != "INTERFACE") {
			return ""
		}
		var fs []string
		for _, f := range d.Data.Schema.Types[i].Fields {
			if k := f.Type.named(); k != nil && (k.Kind == "SCALAR" || k.Kind == "ENUM") && len(f.Args) == 0 && len(fs) < 10 {
				fs = append(fs, f.Name)
			}
		}
		if len(fs) == 0 {
			fs = []string{"__typename"}
		}
		return " { " + strings.Join(fs, " ") + " }"
	}

	var ops []apiOp
	for _, f := range d.Data.Schema.Types[qi].Fields {
		if strings.HasPrefix(f.Name, "__") || len(ops) >= maxSchemaOps {
			continue
		}
		var decls, args []string
		vars := map[string]any{}
		usable := true
		for _, a := range f.Args {
			v, ok := scalarValue(a.Type)
			if !ok {
				usable = usable && a.Type.Kind != "NON_NULL" // a required input object can't be generated
				continue
			}
			if a.Type.Kind == "LIST" || (a.Type.OfType != nil && a.Type.OfType.Kind == "LIST") {
				v = []any{v}
			}
			decls = append(decls, "$"+a.Name+": "+a.Type.String())
			args = append(args, a.Name+": $"+a.Name)
			vars[a.Name] = v
		}
		if !usable {
			continue
		}
		q := "query ProxyScope"
		if len(decls) > 0 {
			q += "(" + strings.Join(decls, ", ") + ")"
		}
		q += " { " + f.Name
		if len(args) > 0 {
			q += "(" + strings.Join(args, ", ") + ")"
		}
		q += selection(f.Type) + " }"
		op := apiOp{method: "POST", url: endpoint}
		for k, v := range auth {
			op.headers = append(op.headers, capture.Header{Name: k, Value: v})
		}
		if post {
			b, _ := json.Marshal(map[string]any{"query": q, "variables": vars})
			op.body = string(b)
			op.headers = append(op.headers, capture.Header{Name: "Content-Type", Value: "application/json"})
		} else {
			vb, _ := json.Marshal(vars)
			u, err := url.Parse(endpoint)
			if err != nil {
				return nil, err
			}
			qs := u.Query()
			qs.Set("query", q)
			qs.Set("variables", string(vb))
			u.RawQuery = qs.Encode()
			op.method, op.url = "GET", u.String()
		}
		ops = append(ops, op)
	}
	return ops, nil
}
