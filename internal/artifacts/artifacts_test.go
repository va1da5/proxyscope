package artifacts

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyscope/internal/capture"
	"proxyscope/internal/store"
)

const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnbmF0dXJl"

func login() *capture.Exchange {
	ex := &capture.Exchange{ID: 1, Kind: capture.KindHTTP, HasResponse: true}
	ex.Request.Method, ex.Request.URL = "POST", "https://shop.example/api/users/42/login?ref=1"
	ex.Request.Headers = []capture.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}, {Name: "Cookie", Value: "theme=dark; SESSID=abcdef123456"},
		{Name: "X-Request-Id", Value: "11111111-2222-3333-4444-555555555555"}}
	ex.Request.Body = []byte("username=bob&password=p%26ss+w%22rd&remember=true")
	ex.Response.Status = 200
	ex.Response.Headers = []capture.Header{{Name: "Content-Type", Value: "application/json"}}
	ex.Response.Body = []byte(`{"user":{"id":42,"email":"bob@shop.example","icon":"logo@2x.png","orderRef":"ORD-77"},"access_token":"` + jwt + `","apiKey":null}`)
	return ex
}

func TestFind(t *testing.T) {
	custom := Pattern{Name: "Order", Kind: "order", Regex: `ORD-\d+`}
	sly := Pattern{Name: "Sly", Kind: "id", Regex: `password=(?<value>.)(?<name>.*)`, AI: true}
	got := map[string]hit{}
	for _, h := range find(login(), compile(append(Settings{}.All(), custom, sly))) {
		got[h.by+"|"+h.value] = h
	}
	for want, secret := range map[string]bool{
		"Username field|bob": false, `Password field|p&ss w"rd`: true, "Email address|bob@shop.example": false, "ID field|42": false, "ID in URL path|42": false,
		"Session cookie|abcdef123456": true, "JWT|" + jwt: true, "Token field or header|" + jwt: true, "Order|ORD-77": false, "Sly|p": true,
	} {
		if h, ok := got[want]; !ok || h.secret != secret {
			t.Errorf("%s: found %v, secret %v", want, ok, h.secret)
		}
		delete(got, want)
	}
	if len(got) > 0 {
		t.Errorf("unexpected: %v", got)
	}
	for _, h := range find(login(), compile([]Pattern{sly})) {
		if h.name != "" {
			t.Errorf("a pattern of the AI shows the password as the name %q", h.name)
		}
	}
	html := &capture.Exchange{}
	html.Response.Headers = []capture.Header{{Name: "Content-Type", Value: "text/html"}}
	html.Response.Body = []byte(`<input type="hidden" name="csrf_token" value="abcd1234efgh"><p>mail ann@x.example</p><script>
user.id=other
password=form
</script>`)
	if h := find(html, compile(Settings{}.All())); len(h) != 2 {
		t.Errorf("html: %+v", h)
	}
}

func TestFindPersonalData(t *testing.T) {
	patterns := compile(Settings{}.All())
	for _, c := range []struct{ typ, body, want string }{
		{"json", `{"phone":"555-010-9999"}`, "phone 555-010-9999"},
		{"json", `{"contact":{"mobileNumber":"+370 612 34567"}}`, "phone +370 612 34567"},
		{"html", `<a href="tel:+15550109999">`, "phone +15550109999"},
		{"html", `call (555) 010-9999 now`, "phone (555) 010-9999"},
		{"html", `a+15550109999 +0200 x/+15550109999`, ""},
		{"json", `{"is_mobile":"1"}`, ""},
		{"json", `{"n":"4111 1111 1111 1111"}`, "card 4111 1111 1111 1111 secret"},
		{"json", `{"n":378282246310005}`, "card 378282246310005 secret"},
		{"json", `{"n":"4111111111111112","random":0.4111111111111111}`, ""},
		{"html", `pay GB82 WEST 1234 5698 7654 32 now`, "iban GB82 WEST 1234 5698 7654 32 secret"},
		{"html", `pay GB83WEST12345698765432`, ""},
		{"json", `{"ssn":"123-45-6789"}`, "identity 123-45-6789 secret"},
		{"json", `{"dateOfBirth":"1990-01-31"}`, "birth date 1990-01-31"},
		{"json", `{"shipping_address":"1 Main St"}`, "location 1 Main St"},
		{"json", `{"user":{"postalCode":"LT-01100"}}`, "location LT-01100"},
		{"json", `{"mac_address":"aa:bb"}`, ""},
		{"json", `{"geo":{"lat":54.6872}}`, "location 54.6872"},
		{"json", `{"coordinates":[-25.2797]}`, "location -25.2797"},
		{"json", `{"at":"54.6872, 25.2797"}`, "location 54.6872, 25.2797"},
		{"json", `{"flat":1.5}`, ""},
		{"html", `http://10.0.0.12:80/`, "ip 10.0.0.12"},
		{"html", `10.0.0.300 v1.2.3.4`, ""},
	} {
		ex := &capture.Exchange{}
		ex.Response.Headers = []capture.Header{{Name: "Content-Type", Value: map[string]string{"json": "application/json", "html": "text/html"}[c.typ]}}
		ex.Response.Body = []byte(c.body)
		got := map[string]bool{}
		for _, h := range find(ex, patterns) {
			s := h.kind + " " + h.value
			if h.secret {
				s += " secret"
			}
			got[s] = true
		}
		if c.want == "" && len(got) > 0 || c.want != "" && (len(got) != 1 || !got[c.want]) {
			t.Errorf("%s: got %v, want %q", c.body, got, c.want)
		}
	}
}

func TestLongSecretsStayHidden(t *testing.T) {
	token := strings.Repeat("QWERTYUIOPASDFGHJKLZXCVBNM", 50)
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A1b2", 16) + "\n-----END PRIVATE KEY-----"
	piece := compile([]Pattern{{Name: "Piece", Kind: "x", Regex: `(?<value>[A-Za-z0-9]{25})(?<name>[A-Za-z0-9]{25})`, AI: true}})
	for typ, body := range map[string]string{"application/json": `{"access_token":"` + token + `"}`, "text/html": `<script>x={"access_token":"` + token + `"}</script>`, "text/plain": key} {
		ex := &capture.Exchange{}
		ex.Request.Headers = []capture.Header{{Name: "Cookie", Value: "x=" + token}}
		ex.Response.Headers = []capture.Header{{Name: "Content-Type", Value: typ}}
		ex.Response.Body = []byte(body)
		hits := find(ex, piece)
		if len(hits) < 27 { // 26 in the cookie
			t.Errorf("%s: only %d hits", typ, len(hits))
		}
		for _, h := range hits {
			if !h.secret || h.name != "" {
				t.Errorf("%s: the AI would see part of a secret: %+v", typ, h)
			}
		}
	}
}

func TestSetKeepsIDs(t *testing.T) {
	dir := t.TempDir()
	mgr, err := store.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	rec, err := store.NewRecorder(mgr, store.NewHub(), 64)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	rec.Submit(login())
	sess := mgr.Live()
	for i := 0; sess.Count() == 0 && i < 500; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	var sets Sets
	look := func(p []Pattern) map[string]Item {
		t.Helper()
		x, err := sets.Get(sess)
		if err != nil {
			t.Fatal(err)
		}
		x.Update(sess, p, true)
		x.Wait(5 * time.Second)
		items, pending := x.List(sess)
		if pending != 0 {
			t.Fatalf("%d pending", pending)
		}
		out := map[string]Item{}
		for _, it := range items {
			out[it.Kind+" "+it.Value] = it
		}
		return out
	}
	var set Settings
	first := look(set.All())
	bob := first["username bob"]
	if bob.ID == 0 || bob.Count != 1 || bob.Last != 1 || bob.Hosts[0] != "shop.example" || len(first["id 42"].Names) != 2 {
		t.Fatalf("%+v", first)
	}
	x, _ := sets.Get(sess)
	if err := x.Remove(first["email bob@shop.example"].ID); err != nil {
		t.Fatal(err)
	}
	mine, err := x.Add("username", "", "ann", ByUser, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a\nb", strings.Repeat("x", maxValue+1)} {
		if _, err := x.Add("username", "", bad, ByUser, 0, ""); err == nil {
			t.Errorf("accepted %.10q", bad)
		}
	}

	// Other patterns, in a new process: everything is searched again and known values keep their IDs.
	if err := set.Set(Pattern{Name: "Order", Kind: "order", Regex: `ORD-\d+`}); err != nil {
		t.Fatal(err)
	}
	if err := set.Set(Pattern{Name: "Session cookie", Off: true}); err != nil {
		t.Fatal(err)
	}
	sets = Sets{}
	x, err = sets.Get(sess)
	if err != nil {
		t.Fatal(err)
	}
	x.mu.Lock()
	x.key = "other patterns" // as Update leaves it until the search starts
	x.mu.Unlock()
	if _, pending := x.List(sess); pending != 1 {
		t.Errorf("%d pending after the patterns changed", pending)
	}
	next := look(set.All())
	if next["username bob"].ID != bob.ID || next["username bob"].Count != 1 || next["username ann"].ID != mine.ID || next["order ORD-77"].ID <= mine.ID {
		t.Fatalf("%+v", next)
	}
	for _, gone := range []string{"email bob@shop.example", "session abcdef123456"} {
		if _, ok := next[gone]; ok {
			t.Errorf("%s is back", gone)
		}
	}
	path := store.ArtifactsPath(sess.Path)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	x, _ = sets.Get(sess)
	sets.Drop(sess.ID, path)
	if _, err := x.Add("username", "", "late", ByUser, 0, ""); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.artifacts.json")); len(left) > 0 {
		t.Error("written again after the session was deleted")
	}
}

func TestLimitsAndPatternRules(t *testing.T) {
	x := &Set{at: map[[2]string]*Item{}}
	for i := range maxPerFind + 20 {
		x.put(hit{kind: "id", value: fmt.Sprint(i), by: "P"}, uint64(i+1), "")
	}
	if len(x.f.Items) != maxPerFind || len(x.at) != maxPerFind || x.f.Items[0].Value != "20" {
		t.Errorf("%d items, first %s", len(x.f.Items), x.f.Items[0].Value)
	}
	x.f.Items[0].Gone = true // removed by the user
	for i := range maxPerFind + 1 {
		x.put(hit{kind: "id", value: fmt.Sprint("new", i), by: "P"}, uint64(i+1000), "")
	}
	x.put(hit{kind: "id", value: "20", by: "P"}, 5000, "")
	if !x.at[[2]string{"id", "20"}].Gone {
		t.Error("a removed value came back")
	}
	var set Settings
	for _, bad := range []Pattern{{Name: "", Kind: "id", Regex: "a"}, {Name: "a", Kind: "", Regex: "a"}, {Name: "a", Kind: "id", Regex: "("}, {Name: "a", Kind: "id", Regex: "a*"},
		{Name: "JWT", Kind: "id", Regex: "a", AI: true}, {Name: " JWT", Kind: "id", Regex: "a", AI: true}} {
		if set.Set(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := set.Set(Pattern{Name: "mine", Kind: "id", Regex: "a"}); err != nil {
		t.Fatal(err)
	}
	if set.Set(Pattern{Name: "mine", Kind: "id", Regex: "b", AI: true}) == nil {
		t.Error("the AI replaced a pattern of the user")
	}
}
