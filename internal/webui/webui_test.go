package webui

import (
	"io/fs"
	"net/http/httptest"
	"testing"
)

// The policy is matched by file name, so a renamed worker would silently lose it.
func TestScriptWorkerHasNoNetwork(t *testing.T) {
	if _, err := fs.Stat(dist, "dist/index.html"); err != nil {
		t.Skip("the UI is not built")
	}
	files, _ := fs.Glob(dist, "dist/assets/worker-*.js")
	if len(files) != 1 {
		t.Fatalf("worker files: %v", files)
	}
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest("GET", files[0][len("dist"):], nil))
	if got := w.Header().Get("Content-Security-Policy"); w.Code != 200 || got != "default-src 'none'; script-src 'unsafe-eval'" {
		t.Errorf("%d %q", w.Code, got)
	}
}
