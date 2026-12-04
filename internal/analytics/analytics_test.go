package analytics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"proxyscope/internal/capture"
)

func TestBuild(t *testing.T) {
	bodies := map[uint64]capture.Message{
		2: {Headers: []capture.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}, Body: []byte("user=bob&pass=x")},
		3: {Headers: []capture.Header{{Name: "Content-Type", Value: "application/json; charset=utf-8"}}, Body: []byte(`{"a":{"b":1},"tags":["x","y"]}`)},
		4: {Headers: []capture.Header{{Name: "Content-Type", Value: "multipart/form-data; boundary=XX"}},
			Body: []byte("--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\r\n--XX\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--XX--\r\n")},
	}
	load := func(id uint64) (*capture.Exchange, error) {
		m, ok := bodies[id]
		if !ok {
			return nil, errors.New("missing")
		}
		return &capture.Exchange{Request: capture.Request{Message: m}}, nil
	}
	items := []capture.Summary{
		{ID: 1, Kind: "http", Host: "www.example.com", Path: "/a/b?id=1&id=2&q=a+b%40c", Status: 200, ContentType: "text/html", RespSize: 10},
		{ID: 2, Kind: "http", Host: "api.example.com:8443", Path: "/login", Status: 200, ContentType: "application/json", RespSize: 5, ReqSize: 15},
		{ID: 3, Kind: "http", Host: "api.example.com", Path: "/a/c", Status: 200, ContentType: "application/json", RespSize: 5, ReqSize: 30},
		{ID: 4, Kind: "http", Host: "api.example.com", Path: "/up", Status: 201, ReqSize: 100},
		{ID: 5, Kind: "tunnel", Host: "other.co.uk:443"},
	}

	r := Build(context.Background(), items, "", 0, load)
	if len(r.Domains) != 2 || r.Domains[0].Name != "example.com" || r.Domains[0].Count != 4 || r.Domains[1].Name != "other.co.uk" {
		t.Fatalf("domains: %+v", r.Domains)
	}
	if r.Total != 5 || r.BodyScanned != 3 {
		t.Fatalf("total %d scanned %d", r.Total, r.BodyScanned)
	}
	if r.GetParams[0].Name != "id" || r.GetParams[0].Count != 2 || r.GetParams[0].Distinct != 2 {
		t.Fatalf("get: %+v", r.GetParams)
	}
	if r.GetParams[1].Values[0].Name != "a+b%40c" { // raw, so drilling can find it in the URL
		t.Fatalf("get value not raw: %+v", r.GetParams[1])
	}
	post := map[string]Param{}
	for _, p := range r.PostParams {
		post[p.Name] = p
	}
	for _, k := range []string{"user", "pass", "a.b", "tags[]", "f", "n"} {
		if _, ok := post[k]; !ok {
			t.Errorf("missing post param %q in %+v", k, r.PostParams)
		}
	}
	if post["tags[]"].Count != 2 || post["f"].Values[0].Name != "<file: a.txt>" {
		t.Errorf("post values: %+v %+v", post["tags[]"], post["f"])
	}
	if len(r.Mime) != 3 || r.Mime[0].Type != "application/json" || r.Mime[0].Bytes != 10 {
		t.Fatalf("mime: %+v", r.Mime)
	}
	if len(r.Tree) != 2 || r.Tree[0].Name != "api.example.com" || r.Tree[0].Count != 3 || len(r.Tree[0].Children) != 3 {
		t.Fatalf("tree: %+v", r.Tree[0])
	}

	r = Build(context.Background(), items, "API.example.com", 0, load)
	if r.Total != 3 || len(r.Domains) != 2 || len(r.GetParams) != 0 || len(r.Tree) != 1 {
		t.Fatalf("scoped: total %d domains %d get %d tree %d", r.Total, len(r.Domains), len(r.GetParams), len(r.Tree))
	}
}

func TestEmptyIsNotNull(t *testing.T) {
	b, _ := json.Marshal(Build(context.Background(), nil, "", 0, nil))
	if bytes.Contains(b, []byte("null")) {
		t.Fatalf("empty report has null: %s", b)
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.com": "example.com", "example.com": "example.com", "x.example.co.uk": "example.co.uk",
		"localhost": "localhost", "10.0.0.1": "10.0.0.1", "::1": "::1",
	} {
		if got := Registrable(in); got != want {
			t.Errorf("Registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncateKeepsUTF8(t *testing.T) {
	m := map[string]*Param{}
	add(m, "k", strings.Repeat("a", maxValueLen-1)+"é") // é straddles the cut
	for v := range m["k"].vals {
		if !utf8.ValidString(v) || v != strings.Repeat("a", maxValueLen-1)+"…" {
			t.Fatalf("bad truncation: %q", v)
		}
	}
}

func TestBuildStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	load := func(uint64) (*capture.Exchange, error) { called = true; return nil, errors.New("x") }
	Build(ctx, []capture.Summary{{ID: 1, Kind: "http", Host: "a.com", ReqSize: 1}}, "", 0, load)
	if called {
		t.Fatal("loaded a body after cancel")
	}
}

func TestScanLimit(t *testing.T) {
	var items []capture.Summary
	for i := uint64(1); i <= 10; i++ {
		host := "big.com"
		if i == 1 {
			host = "small.com" // oldest exchange, on its own host
		}
		items = append(items, capture.Summary{ID: i, Kind: "http", Host: host, Path: "/", Status: 200, ReqSize: 1})
	}
	var loaded []uint64
	load := func(id uint64) (*capture.Exchange, error) {
		loaded = append(loaded, id)
		return &capture.Exchange{ID: id}, nil
	}
	r := Build(context.Background(), items, "", 3, load)
	if r.BodyScanned != 3 || r.BodySkipped != 7 || r.TechScanned != 3 || r.TechSkipped != 7 || r.Limit != 3 {
		t.Fatalf("limit 3: %+v", r)
	}
	// bodies: newest 3 (8,9,10); responses: round-robin starting with each host's newest.
	if want := []uint64{8, 9, 10, 10, 1, 9}; !slices.Equal(loaded, want) {
		t.Fatalf("loaded %v, want %v", loaded, want)
	}
	loaded = nil
	r = Build(context.Background(), items, "", 0, load)
	if r.BodyScanned != 10 || r.TechScanned != 10 || r.TechSkipped != 0 || len(loaded) != 20 {
		t.Fatalf("unlimited: %+v loaded %d", r, len(loaded))
	}
}
