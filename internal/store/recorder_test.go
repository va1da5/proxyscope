package store

import (
	"os"
	"sync"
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
	if s == mgr.Live() {
		t.Fatal("rotated session still marked live")
	}
	if _, err := s.Exchange(1); err != nil {
		t.Fatalf("exchange of rotated session: %v", err)
	}
}

func record(t *testing.T, rec *Recorder, mgr *Manager, id uint64, url string) {
	t.Helper()
	n := mgr.Live().Count()
	rec.Submit(&capture.Exchange{ID: id, Kind: capture.KindHTTP, Request: capture.Request{Method: "GET", URL: url}})
	for deadline := time.Now().Add(5 * time.Second); mgr.Live().Count() == n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s was not recorded as a new exchange", url)
		}
	}
}

func urls(s *Session) (out []string) {
	for _, su := range s.List(Filter{}) {
		out = append(out, su.URL)
	}
	return out
}

func TestResume(t *testing.T) {
	dir := t.TempDir()
	mgr, _ := NewManager(dir)
	rec, err := NewRecorder(mgr, NewHub(), 16)
	if err != nil {
		t.Fatal(err)
	}
	first := mgr.Live().ID
	record(t, rec, mgr, rec.NextID(), "https://a/1")
	record(t, rec, mgr, rec.NextID(), "https://a/2")
	if err := mgr.Rename(first, " login flow "); err != nil {
		t.Fatal(err)
	}
	rec.Close()
	mgr.Close()

	// A crash left half a record at the end.
	path := dir + "/" + first
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte{200, 0, 0, 0, 1, 9, 9, 9, 9, 5, 0, 0, 0, 'x'})
	f.Close()

	mgr, _ = NewManager(dir)
	last := mgr.Last()
	if last != first {
		t.Fatalf("Last() = %q, want %q", last, first)
	}
	rec, err = NewRecorder(mgr, NewHub(), 16)
	if err != nil {
		t.Fatal(err)
	}
	unused, inFlight := mgr.Live().ID, rec.NextID() // same ID as https://a/1
	if err := rec.Resume(first); err != nil {
		t.Fatal(err)
	}
	record(t, rec, mgr, inFlight, "https://a/3")
	record(t, rec, mgr, rec.NextID(), "https://a/4")
	if got := urls(mgr.Live()); len(got) != 4 || got[0] != "https://a/1" || got[2] != "https://a/3" {
		t.Fatalf("resumed capture has %v", got)
	}
	list, _ := mgr.List()
	if len(list) != 1 || list[0].Name != "login flow" || !list[0].Live {
		t.Fatalf("sessions %+v (unused %s should be gone)", list, unused)
	}

	// Another instance must not write to, or delete, the file being recorded.
	other, _ := NewManager(dir)
	if _, _, err := other.Resume(first); err != ErrInUse {
		t.Fatalf("second instance resumed: %v", err)
	}
	if err := other.Delete(first); err != ErrInUse {
		t.Fatalf("second instance deleted: %v", err)
	}
	other.Close()
	rec.Close()
	mgr.Close()

	s, err := OpenSession(first, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, su := range s.List(Filter{}) {
		if _, err := s.Exchange(su.ID); err != nil {
			t.Errorf("exchange %d: %v", su.ID, err)
		}
	}
	if len(urls(s)) != 4 {
		t.Fatalf("reopened capture has %v", urls(s))
	}
}

func TestResumeRefusesDamagedFile(t *testing.T) {
	mgr, _ := NewManager(t.TempDir())
	defer mgr.Close()
	rec, _ := NewRecorder(mgr, NewHub(), 16)
	defer rec.Close()
	old := mgr.Live()
	record(t, rec, mgr, rec.NextID(), "https://a/1")
	if err := rec.Rotate(); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(old.Path, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(make([]byte, 100)) // not a cut-off record
	f.Close()
	before, _ := os.Stat(old.Path)
	if err := rec.Resume(old.ID); err == nil {
		t.Fatal("resumed a damaged capture")
	}
	if after, _ := os.Stat(old.Path); after.Size() != before.Size() {
		t.Fatal("damaged capture was changed")
	}
	record(t, rec, mgr, rec.NextID(), "https://a/2") // still recording to the current file
}

// Requests that finish while the program shuts down must not crash it, nor lose what was queued before.
func TestSubmitDuringAndAfterClose(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	rec, err := NewRecorder(mgr, NewHub(), 4096)
	if err != nil {
		t.Fatal(err)
	}
	live := mgr.Live()
	submit := func() {
		rec.Submit(&capture.Exchange{ID: rec.NextID(), Kind: capture.KindHTTP, Request: capture.Request{Method: "GET", URL: "https://example.com/"}})
	}
	for range 100 {
		submit()
	}
	started, stop := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		close(started)
		for {
			select {
			case <-stop:
				return
			default:
				submit()
				rec.SubmitFrame(capture.Frame{ExchangeID: 1})
			}
		}
	})
	<-started
	rec.Close()
	close(stop)
	wg.Wait()
	submit()
	if n := live.Count(); n < 100 {
		t.Errorf("%d of 100 queued exchanges saved", n)
	}
	errc := make(chan error, 1)
	go func() { errc <- rec.Rotate() }()
	select {
	case err := <-errc:
		if err == nil {
			t.Error("rotated a closed recorder")
		}
	case <-time.After(5 * time.Second):
		t.Error("Rotate hangs after Close")
	}
}
