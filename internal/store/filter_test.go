package store

import (
	"testing"
	"time"

	"proxyscope/internal/capture"
)

func TestFilterRegexAndBodies(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	rec, err := NewRecorder(mgr, NewHub(), 16)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	add := func(url, body string) {
		ex := &capture.Exchange{ID: rec.NextID(), Kind: capture.KindHTTP, Request: capture.Request{Method: "POST", URL: url}}
		ex.Request.Body = []byte(body)
		rec.Submit(ex)
	}
	add("https://a.example/users/42", `{"token":"abc"}`)
	add("https://b.example/orders", `{"email":"Bob@Example.com"}`)
	s := mgr.Live()
	for deadline := time.Now().Add(5 * time.Second); s.Count() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("exchanges never committed")
		}
	}
	ids := func(f Filter) (out []uint64) {
		for _, su := range s.List(f) {
			out = append(out, su.ID)
		}
		return out
	}
	cases := []struct {
		f    Filter
		want []uint64
	}{
		{Filter{Text: `users/\d+`, Regex: true}, []uint64{1}},
		{Filter{Text: `users/\d+`}, nil}, // not a regex: literal substring
		{Filter{Text: `bob@example\.com`, Regex: true}, nil},
		{Filter{Text: `bob@example\.com`, Regex: true, Body: true}, []uint64{2}}, // case-insensitive, in body
		{Filter{Text: `"token":"[a-z]+"`, Regex: true, Body: true}, []uint64{1}},
		{Filter{Text: `EXAMPLE`, Body: true}, []uint64{1, 2}},
	}
	for _, c := range cases {
		if got := ids(c.f); len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%+v: got %v, want %v", c.f, got, c.want)
		}
	}
	bad := Filter{Text: `(`, Regex: true}
	if bad.Compile() == nil {
		t.Fatal("invalid regex compiled")
	}
	if got := s.List(bad); len(got) != 0 {
		t.Fatalf("invalid regex matched %v", got)
	}
}
