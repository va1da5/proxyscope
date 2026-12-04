package store

import (
	"testing"
	"time"

	"proxyscope/internal/capture"
)

// A rotated-out session must still load full exchanges (its writer closed the live file handle).
func TestRotatedSessionStillReadable(t *testing.T) {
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
	old := mgr.Live()
	rec.Submit(&capture.Exchange{ID: rec.NextID(), Kind: capture.KindHTTP, Request: capture.Request{Method: "GET", URL: "https://example.com/"}})
	for deadline := time.Now().Add(5 * time.Second); old.Count() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("exchange never committed")
		}
	}
	if err := rec.Rotate(); err != nil {
		t.Fatal(err)
	}
	s, err := mgr.Get(old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Live {
		t.Fatal("rotated session still marked live")
	}
	if _, err := s.Exchange(1); err != nil {
		t.Fatalf("exchange of rotated session: %v", err)
	}
}
