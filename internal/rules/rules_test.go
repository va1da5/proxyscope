package rules

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalize(t *testing.T) {
	r, err := Normalize(CaptureRules{IgnoreMime: []string{" Image/* ", "font/woff2; charset=x", "image/*", ""}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != ModeMetadata || len(r.IgnoreMime) != 2 || r.IgnoreMime[0] != "font/woff2" || r.IgnoreMime[1] != "image/*" {
		t.Fatalf("got %+v", r)
	}
	for _, bad := range []string{"image", "/png", "image/", "*/png", "im*/png", "image/p*", "a/b/c", "image/png,font/woff"} {
		if _, err := Normalize(CaptureRules{IgnoreMime: []string{bad}}); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	if _, err := Normalize(CaptureRules{Mode: "bogus"}); err == nil {
		t.Error("expected error for bad mode")
	}
}

func TestCheck(t *testing.T) {
	s, err := Load("", LoadOptions{Capture: &CaptureRules{IgnoreMime: []string{"image/*", "application/javascript"}}})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]Decision{
		"":                                      Keep,
		"image/png":                             SkipBody,
		"IMAGE/SVG+XML":                         SkipBody,
		"application/javascript; charset=utf-8": SkipBody,
		"application/json":                      Keep,
		"text/html":                             Keep,
		"garbage":                               Keep,
	}
	for ct, want := range cases {
		if got := s.Check(ct); got != want {
			t.Errorf("Check(%q) = %d, want %d", ct, got, want)
		}
	}
	s.Set(CaptureRules{IgnoreMime: []string{"*/*"}, Mode: ModeDrop})
	if s.Check("text/plain") != Drop {
		t.Error("*/* in drop mode should drop")
	}
	var nilStore *Store
	if nilStore.Check("image/png") != Keep {
		t.Error("nil store must keep")
	}
}

func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, err := Load(path, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(CaptureRules{IgnoreMime: []string{"video/*"}, Mode: ModeDrop}); err != nil {
		t.Fatal(err)
	}
	s2, err := Load(path, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r := s2.Get(); r.Mode != ModeDrop || len(r.IgnoreMime) != 1 || r.IgnoreMime[0] != "video/*" {
		t.Fatalf("reloaded %+v", r)
	}
}

func TestSecuritySettingsSurviveOtherSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	os.WriteFile(path, []byte(`{"security":{"failOn":"medium"}}`), 0o600)
	s, err := Load(path, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(CaptureRules{IgnoreMime: []string{"image/*"}}); err != nil {
		t.Fatal(err)
	}
	s2, err := Load(path, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := compact(s2.Security()); got != `{"failOn":"medium"}` {
		t.Fatalf("security settings after capture-rule save: %q", got)
	}
	if err := s2.SetSecurity([]byte(`{"failOn":"low"}`)); err != nil {
		t.Fatal(err)
	}
	if s3, _ := Load(path, LoadOptions{}); compact(s3.Security()) != `{"failOn":"low"}` || len(s3.Get().IgnoreMime) != 1 {
		t.Fatal("SetSecurity lost settings")
	}
}

func compact(b []byte) string {
	var buf bytes.Buffer
	json.Compact(&buf, b)
	return buf.String()
}
