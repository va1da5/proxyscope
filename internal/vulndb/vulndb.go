// Package vulndb downloads and caches public vulnerability data: retire.js (JavaScript
// libraries), NVD (CVEs by CPE), CISA KEV (exploited CVEs) and endoflife.date (support status).
// Everything is cached on disk; a failed refresh falls back to the stale copy.
package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"proxyscope/internal/store"
)

// DB fetches and caches vulnerability data. The zero value is not usable; call New.
type DB struct {
	Dir    string
	TTL    time.Duration
	Client *http.Client

	RetireURL      string
	KEVURL         string
	EOLProductsURL string
	EOLProductURL  string // fmt pattern with one %s (product slug)
	NVDURL         string
	NVDDelay       time.Duration // spacing between NVD requests (keyless limit: 5 per 30 s)

	mu      sync.Mutex // serializes NVD requests
	lastNVD time.Time
}

// New returns a DB caching in dir with the public endpoints.
func New(dir string) *DB {
	return &DB{
		Dir:            dir,
		TTL:            24 * time.Hour,
		Client:         &http.Client{Timeout: 60 * time.Second},
		RetireURL:      "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json",
		KEVURL:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EOLProductsURL: "https://endoflife.date/api/v1/products",
		EOLProductURL:  "https://endoflife.date/api/v1/products/%s",
		NVDURL:         "https://services.nvd.nist.gov/rest/json/cves/2.0",
		NVDDelay:       6 * time.Second,
	}
}

// ErrNotFound means the source has no entry (cached, so it isn't asked again until the TTL passes).
var ErrNotFound = errors.New("not found")

// fetch returns url's body via the cache file name. warn is set when a stale copy is used
// because the refresh failed; err when there is no data at all.
func (d *DB) fetch(ctx context.Context, name, rawURL string) (data []byte, warn string, err error) {
	path := filepath.Join(d.Dir, name)
	st, statErr := os.Stat(path)
	if statErr == nil && time.Since(st.ModTime()) < d.TTL {
		return readCached(path)
	}
	data, status, err := d.get(ctx, rawURL)
	if err == nil && (status == http.StatusOK || status == http.StatusNotFound) {
		if status == http.StatusNotFound {
			data = nil // an empty cache file records "not found"
		}
		if mkErr := os.MkdirAll(d.Dir, 0o700); mkErr == nil {
			store.WriteFileAtomic(path, data)
		}
		if data == nil {
			return nil, "", ErrNotFound
		}
		return data, "", nil
	}
	if err == nil {
		err = fmt.Errorf("HTTP %d", status)
	}
	err = fmt.Errorf("%s: %w", hostOf(rawURL), err)
	if statErr == nil {
		data, _, cerr := readCached(path)
		if cerr == nil || errors.Is(cerr, ErrNotFound) {
			return data, fmt.Sprintf("using cached %s from %s (refresh failed: %v)", name, st.ModTime().Format("2006-01-02"), err), cerr
		}
	}
	return nil, "", err
}

func readCached(path string) ([]byte, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	if len(b) == 0 {
		return nil, "", ErrNotFound
	}
	return b, "", nil
}

func (d *DB) get(ctx context.Context, rawURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "ProxyScope")
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return b, resp.StatusCode, err
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// ---------- CISA KEV ----------

// KEV returns the set of CVE IDs known to be exploited in the wild.
func (d *DB) KEV(ctx context.Context) (map[string]bool, string, error) {
	b, warn, err := d.fetch(ctx, "kev.json", d.KEVURL)
	if err != nil {
		return nil, warn, err
	}
	var f struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, warn, fmt.Errorf("KEV: %w", err)
	}
	out := make(map[string]bool, len(f.Vulnerabilities))
	for _, v := range f.Vulnerabilities {
		out[v.CVE] = true
	}
	return out, warn, nil
}

// ---------- endoflife.date ----------

// Products returns the set of product slugs endoflife.date knows.
func (d *DB) Products(ctx context.Context) (map[string]bool, string, error) {
	b, warn, err := d.fetch(ctx, "eol-products.json", d.EOLProductsURL)
	if err != nil {
		return nil, warn, err
	}
	var f struct {
		Result []struct {
			Name    string   `json:"name"`
			Aliases []string `json:"aliases"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, warn, fmt.Errorf("endoflife.date products: %w", err)
	}
	out := map[string]bool{}
	for _, p := range f.Result {
		out[p.Name] = true
	}
	return out, warn, nil
}

// Release is one release cycle of a product.
type Release struct {
	Name    string `json:"name"`
	IsEol   bool   `json:"isEol"`
	EolFrom string `json:"eolFrom"`
	Latest  struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// Product is an endoflife.date product.
type Product struct {
	Name     string
	CPE      string // "cpe:2.3:a:vendor:product", or "" when unknown
	Releases []Release
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// EOL returns a product's release cycles; ErrNotFound when endoflife.date doesn't track it.
func (d *DB) EOL(ctx context.Context, slug string) (*Product, string, error) {
	if !slugRe.MatchString(slug) {
		return nil, "", ErrNotFound
	}
	b, warn, err := d.fetch(ctx, "eol-"+slug+".json", fmt.Sprintf(d.EOLProductURL, url.PathEscape(slug)))
	if err != nil {
		return nil, warn, err
	}
	var f struct {
		Result struct {
			Name        string `json:"name"`
			Identifiers []struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"identifiers"`
			Releases []Release `json:"releases"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, warn, fmt.Errorf("endoflife.date %s: %w", slug, err)
	}
	p := &Product{Name: f.Result.Name, Releases: f.Result.Releases}
	for _, id := range f.Result.Identifiers {
		if id.Type == "cpe" && strings.HasPrefix(id.ID, "cpe:2.3:") && p.CPE == "" {
			p.CPE = id.ID
		}
	}
	return p, warn, nil
}

// Release returns the release cycle version belongs to (the longest cycle name that is the
// version or a dotted prefix of it), or nil.
func (p *Product) Release(version string) *Release {
	var best *Release
	for i := range p.Releases {
		r := &p.Releases[i]
		if (version == r.Name || strings.HasPrefix(version, r.Name+".")) && (best == nil || len(r.Name) > len(best.Name)) {
			best = r
		}
	}
	return best
}

// ---------- NVD ----------

// CVE is a compact NVD record.
type CVE struct {
	ID       string  `json:"id"`
	Score    float64 `json:"score"` // CVSS base score (v4, v3.1, v3.0 or v2, first found); 0 when unscored
	Summary  string  `json:"summary"`
	FixedIn  string  `json:"fixedIn,omitempty"` // versionEndExcluding of the matching CPE range, when given
	Severity string  `json:"severity,omitempty"`
}

var cpeRe = regexp.MustCompile(`^cpe:2\.3:[aho]:[^:\s]+:[^:\s]+$`)

// NVD returns the CVEs affecting version of the product cpe ("cpe:2.3:a:vendor:product").
// shortcut: reads the first 2000 results only; very old, very buggy versions may have more.
func (d *DB) NVD(ctx context.Context, cpe, version string) ([]CVE, string, error) {
	if !cpeRe.MatchString(cpe) || version == "" || strings.ContainsAny(version, ": */") {
		return nil, "", ErrNotFound
	}
	match := cpe + ":" + version
	path := filepath.Join(d.Dir, "nvd", strings.NewReplacer(":", "_", "/", "_").Replace(strings.TrimPrefix(match, "cpe:2.3:"))+".json")
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < d.TTL {
		return readCVEs(path, "")
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if wait := d.NVDDelay - time.Since(d.lastNVD); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, "", ctx.Err()
		case <-t.C:
		}
	}
	q := url.Values{"virtualMatchString": {match}, "resultsPerPage": {"2000"}}
	b, status, err := d.get(ctx, d.NVDURL+"?"+q.Encode())
	d.lastNVD = time.Now()
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("HTTP %d", status)
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", hostOf(d.NVDURL), err)
		if _, serr := os.Stat(path); serr == nil {
			return readCVEs(path, fmt.Sprintf("using cached NVD data for %s (refresh failed: %v)", match, err))
		}
		return nil, "", err
	}
	cves, err := parseNVD(b, cpe)
	if err != nil {
		return nil, "", err
	}
	if out, err := json.Marshal(cves); err == nil && os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		store.WriteFileAtomic(path, out)
	}
	return cves, "", nil
}

func readCVEs(path, warn string) ([]CVE, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, warn, err
	}
	var cves []CVE
	if err := json.Unmarshal(b, &cves); err != nil {
		return nil, warn, err
	}
	return cves, warn, nil
}

func parseNVD(b []byte, cpe string) ([]CVE, error) {
	type metric struct {
		CVSSData struct {
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvssData"`
		BaseSeverity string `json:"baseSeverity"` // v2 keeps it here
	}
	var f struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics map[string][]metric `json:"metrics"`
				Configs []struct {
					Nodes []struct {
						CPEMatch []struct {
							Vulnerable bool   `json:"vulnerable"`
							Criteria   string `json:"criteria"`
							EndExcl    string `json:"versionEndExcluding"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("NVD: %w", err)
	}
	cves := []CVE{}
	for _, v := range f.Vulnerabilities {
		c := CVE{ID: v.CVE.ID}
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				c.Summary = d.Value
				break
			}
		}
		for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
			if ms := v.CVE.Metrics[k]; len(ms) > 0 {
				c.Score = ms[0].CVSSData.BaseScore
				c.Severity = strings.ToLower(ms[0].CVSSData.BaseSeverity + ms[0].BaseSeverity)
				break
			}
		}
		for _, cfg := range v.CVE.Configs {
			for _, n := range cfg.Nodes {
				for _, m := range n.CPEMatch {
					if m.Vulnerable && m.EndExcl != "" && strings.HasPrefix(m.Criteria, cpe+":") && c.FixedIn == "" {
						c.FixedIn = m.EndExcl
					}
				}
			}
		}
		cves = append(cves, c)
	}
	return cves, nil
}
