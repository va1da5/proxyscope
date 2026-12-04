package security

import (
	"os"
	"testing"
	"time"

	"proxyscope/internal/store"
)

func TestScannerSavesAndResumes(t *testing.T) {
	mgr, err := store.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	rec, err := store.NewRecorder(mgr, store.NewHub(), 16)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	add := func(url string) {
		x := ex{url: url, status: 200, respH: []string{"Content-Type: text/html"}, body: "<p>"}.build()
		x.ID = rec.NextID()
		rec.Submit(x)
	}
	sess := mgr.Live()
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for " + what)
			}
		}
	}
	add("https://a.example/1")
	add("https://a.example/2")
	waitFor("commit", func() bool { return sess.Count() == 2 })

	sc := &Scanner{}
	if err := sc.Do(sess, "start"); err != nil {
		t.Fatal(err)
	}
	waitFor("scan", func() bool { return sc.Report(sess, Settings{}).State == StateDone })
	rep := sc.Report(sess, Settings{})
	if rep.Scanned != 2 || len(rep.Issues) == 0 {
		t.Fatalf("report: %+v", rep)
	}
	if _, err := os.Stat(store.FindingsPath(sess.Path)); err != nil {
		t.Fatalf("findings not saved: %v", err)
	}

	// A new scanner (app restart) reads the saved findings instead of rescanning.
	sc2 := &Scanner{}
	if got := sc2.Report(sess, Settings{}); got.State != StateDone || len(got.Issues) != len(rep.Issues) {
		t.Fatalf("reloaded: %+v", got)
	}

	// The live capture grows: the scan continues from where it stopped.
	add("https://b.example/3")
	waitFor("commit", func() bool { return sess.Count() == 3 })
	if got := sc2.Report(sess, Settings{}); got.State != StateIdle {
		t.Fatalf("grown capture should be idle, got %s", got.State)
	}
	sc2.Do(sess, "start")
	waitFor("rescan", func() bool { r := sc2.Report(sess, Settings{}); return r.State == StateDone && r.Scanned == 3 })
	hosts := map[string]bool{}
	for _, is := range sc2.Report(sess, Settings{}).Issues {
		hosts[is.Host] = true
	}
	if !hosts["a.example"] || !hosts["b.example"] {
		t.Fatalf("incremental scan lost or missed hosts: %v", hosts)
	}

	// Pause, resume and stop never hang.
	if err := sc2.Do(sess, "rescan"); err != nil {
		t.Fatal(err)
	}
	sc2.Do(sess, "pause")
	sc2.Do(sess, "resume")
	sc2.Do(sess, "stop")
	if err := sc2.Do(sess, "explode"); err == nil {
		t.Fatal("unknown action accepted")
	}
	sc2.Forget(sess.ID)
}
