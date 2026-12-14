// Package registry looks up packages on public registries (npm, PyPI,
// crates.io). It answers: does the name exist, when was it first published,
// and does it run install scripts. Results are cached on disk so repeat
// checks are fast and work offline.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Eco is a package ecosystem.
type Eco string

const (
	NPM    Eco = "npm"
	PyPI   Eco = "pypi"
	Crates Eco = "crates"
	Go     Eco = "go"
	Gems   Eco = "gems"
)

// Info is what a registry says about one package.
type Info struct {
	Found bool `json:"found"`
	// Created is the first publish time. Zero means unknown: the record was
	// too large to read, which only happens for old, busy packages.
	Created time.Time `json:"created,omitzero"`
	// InstallScripts: the latest npm version runs preinstall, install or
	// postinstall scripts.
	InstallScripts bool `json:"install_scripts,omitempty"`
	// Downloads is the all-time download count, or -1 when the registry
	// does not give it in the same answer (npm, PyPI).
	Downloads int64 `json:"downloads"`
	// WeeklyDownloads is npm's count for the last week, or -1 when unknown
	// (other registries, or the downloads API did not answer).
	WeeklyDownloads int64     `json:"weekly_downloads"`
	Checked         time.Time `json:"checked"`
}

// Default cache lifetimes. A missing name is checked again sooner, so a
// package the user just published is soon allowed.
const (
	TTL         = 24 * time.Hour
	NotFoundTTL = time.Hour
	maxBody     = 16 << 20 // bigger records are old, busy packages
	userAgent   = "provguard (+https://github.com/durgavarapraveen/provguard)"
)

// Client looks up packages. The zero value works with no cache.
type Client struct {
	HTTP *http.Client
	// Dir is the cache folder. "" turns the cache off.
	Dir string
	Now func() time.Time
	// Base overrides a registry's base URL (tests).
	Base map[Eco]string
}

// npmDownloads and pypiDownloads key the download-count APIs in Client.Base.
// They are not ecosystems: Lookup refuses them.
const (
	npmDownloads  Eco = "npm-downloads"
	pypiDownloads Eco = "pypi-downloads"
)

// NPMDownloads and PyPIDownloads are the Client.Base keys for the
// download-count APIs (tests).
const (
	NPMDownloads  = npmDownloads
	PyPIDownloads = pypiDownloads
)

// downloadAPIs are Base keys that name a download-count API, not a registry.
var downloadAPIs = map[Eco]bool{npmDownloads: true, pypiDownloads: true}

var defaultBase = map[Eco]string{
	NPM:           "https://registry.npmjs.org",
	PyPI:          "https://pypi.org",
	Crates:        "https://crates.io",
	Go:            "https://proxy.golang.org",
	Gems:          "https://rubygems.org",
	npmDownloads:  "https://api.npmjs.org",
	pypiDownloads: "https://pypistats.org",
}

// ErrUnknownEco is returned for an ecosystem this package cannot look up.
var ErrUnknownEco = errors.New("registry: unknown ecosystem")

// Lookup returns what the registry says about name. A fresh cache entry is
// used without a request. When the registry cannot be reached, a stale
// cache entry is returned with a nil error; with no cache entry, the error
// is returned and the caller decides (provguard allows and logs).
func (c *Client) Lookup(ctx context.Context, eco Eco, name string) (Info, error) {
	if _, ok := defaultBase[eco]; !ok || downloadAPIs[eco] {
		return Info{}, ErrUnknownEco
	}
	now := c.now()
	cached, haveCache := c.readCache(eco, name)
	if haveCache && now.Sub(cached.Checked) < ttl(cached) && !cached.Checked.After(now) {
		return cached, nil
	}
	info, err := c.fetch(ctx, eco, name)
	if !info.Found || !(eco == NPM || eco == PyPI) {
		info.WeeklyDownloads = -1
	}
	if err != nil {
		if haveCache {
			return cached, nil
		}
		return Info{}, err
	}
	info.Checked = now
	c.writeCache(eco, name, info)
	return info, nil
}

func ttl(i Info) time.Duration {
	if i.Found {
		return TTL
	}
	return NotFoundTTL
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().UTC()
}

func (c *Client) base(eco Eco) string {
	if b, ok := c.Base[eco]; ok {
		return b
	}
	return defaultBase[eco]
}

func (c *Client) fetch(ctx context.Context, eco Eco, name string) (Info, error) {
	switch eco {
	case NPM:
		return c.npm(ctx, name)
	case PyPI:
		return c.pypi(ctx, name)
	case Go:
		return c.goMod(ctx, name)
	case Gems:
		return c.gem(ctx, name)
	default:
		return c.crates(ctx, name)
	}
}

// get fetches u and decodes JSON into v. found is false on 404.
// truncated is true when the body was larger than maxBody.
func (c *Client) get(ctx context.Context, u, accept string, v any) (found, truncated bool, err error) {
	body, found, truncated, err := c.body(ctx, u, accept)
	if err != nil || !found || truncated {
		return found, truncated, err
	}
	return true, false, json.Unmarshal(body, v)
}

// body fetches u and returns its bytes. found is false on 404; truncated is
// true when the body was larger than maxBody, and then body is nil.
func (c *Client) body(ctx context.Context, u, accept string) (body []byte, found, truncated bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, false, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, false, fmt.Errorf("registry: %s: %s", u, resp.Status)
	}
	if body, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1)); err != nil {
		return nil, false, false, err
	}
	if len(body) > maxBody {
		return nil, true, true, nil
	}
	return body, true, false, nil
}

// getText fetches u as plain text: the Go module proxy answers /@v/list
// with one version per line, not JSON.
func (c *Client) getText(ctx context.Context, u string, out *string) (found, truncated bool, err error) {
	body, found, truncated, err := c.body(ctx, u, "text/plain")
	if err != nil || !found || truncated {
		return found, truncated, err
	}
	*out = string(body)
	return true, false, nil
}

// npm reads the small "abbreviated" record first (versions and install
// scripts). Only a package with few versions needs the full record for its
// first publish time; that keeps busy packages to one small request.
func (c *Client) npm(ctx context.Context, name string) (Info, error) {
	u := c.base(NPM) + "/" + url.PathEscape(name)
	var abbr struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			HasInstallScript bool `json:"hasInstallScript"`
		} `json:"versions"`
	}
	found, trunc, err := c.get(ctx, u, "application/vnd.npm.install-v1+json", &abbr)
	if err != nil || !found {
		return Info{Found: found, Downloads: -1}, err
	}
	info := Info{Found: true, Downloads: -1, WeeklyDownloads: c.npmWeekly(ctx, name)}
	if trunc {
		return info, nil
	}
	if v, ok := abbr.Versions[abbr.DistTags["latest"]]; ok {
		info.InstallScripts = v.HasInstallScript
	}
	if len(abbr.Versions) > 50 {
		return info, nil // many versions: not a new package
	}
	var full struct {
		Time map[string]string `json:"time"`
	}
	if _, trunc, err = c.get(ctx, u, "application/json", &full); err != nil {
		return Info{}, err
	}
	if !trunc {
		info.Created = parseTime(full.Time["created"])
	}
	return info, nil
}

// npmWeekly asks npm's downloads API for last week's count; -1 when it
// does not answer. A missing count never fails the lookup.
func (c *Client) npmWeekly(ctx context.Context, name string) int64 {
	var rec struct {
		Downloads *int64 `json:"downloads"`
	}
	found, trunc, err := c.get(ctx, c.base(npmDownloads)+"/downloads/point/last-week/"+url.PathEscape(name), "", &rec)
	if err != nil || !found || trunc || rec.Downloads == nil {
		return -1
	}
	return *rec.Downloads
}

// goMod asks the Go module proxy. The proxy has no "first published"
// field, so the version list gives it: a module with few versions is young
// enough to be worth one request per version, and a module with many is not
// new by definition. A module path is case-escaped for the proxy (!a for A).
//
// `go install` takes a package path, which may sit below the module root
// (golang.org/x/tools/cmd/goimports), so a path the proxy does not know is
// retried one element shorter, as the go command does.
func (c *Client) goMod(ctx context.Context, path string) (Info, error) {
	var u, list string
	for {
		u = c.base(Go) + "/" + escapeModule(path)
		found, trunc, err := c.getText(ctx, u+"/@v/list", &list)
		if err != nil {
			return Info{Downloads: -1}, err
		}
		if found {
			return c.goVersions(ctx, u, list, trunc), nil
		}
		i := strings.LastIndexByte(path, '/')
		if i < 0 || strings.Count(path[:i], "/") < 1 {
			return Info{Downloads: -1}, nil // host/x is the shortest module path
		}
		path = path[:i]
	}
}

// goVersions reads the first publish time from a module's version list.
func (c *Client) goVersions(ctx context.Context, u, list string, trunc bool) Info {
	info := Info{Found: true, Downloads: -1}
	versions := strings.Fields(list)
	if trunc || len(versions) == 0 || len(versions) > goVersionInfoMax {
		// An empty list means a module with only pseudo-versions; the proxy
		// still serves it, so it exists.
		return info
	}
	for _, v := range versions {
		var rec struct{ Time string }
		if ok, tr, err := c.get(ctx, u+"/@v/"+url.PathEscape(v)+".info", "", &rec); err != nil || !ok || tr {
			continue
		}
		if t := parseTime(rec.Time); !t.IsZero() && (info.Created.IsZero() || t.Before(info.Created)) {
			info.Created = t
		}
	}
	return info
}

// goVersionInfoMax caps the per-version requests for one module. More
// versions than this means the module is not new.
const goVersionInfoMax = 5

// escapeModule encodes a module path for the proxy: an upper-case letter
// becomes "!" and the lower-case letter (golang.org/ref/mod).
func escapeModule(path string) string {
	var b strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// gem asks RubyGems. One request gives every version with its publish time
// and download count, so the first publish time and the total come from it.
func (c *Client) gem(ctx context.Context, name string) (Info, error) {
	var versions []struct {
		Created   string `json:"created_at"`
		Downloads int64  `json:"downloads_count"`
	}
	found, trunc, err := c.get(ctx, c.base(Gems)+"/api/v1/versions/"+url.PathEscape(name)+".json", "", &versions)
	if err != nil || !found || trunc {
		return Info{Found: found, Downloads: -1}, err
	}
	info := Info{Found: true, Downloads: 0}
	for _, v := range versions {
		info.Downloads += v.Downloads
		if t := parseTime(v.Created); !t.IsZero() && (info.Created.IsZero() || t.Before(info.Created)) {
			info.Created = t
		}
	}
	return info, nil
}

// pypiWeekly asks pypistats.org for last week's count; -1 when it does not
// answer. PyPI itself does not give download counts, and a missing count
// never fails the lookup.
func (c *Client) pypiWeekly(ctx context.Context, name string) int64 {
	var rec struct {
		Data struct {
			LastWeek *int64 `json:"last_week"`
		} `json:"data"`
	}
	u := c.base(pypiDownloads) + "/api/packages/" + url.PathEscape(name) + "/recent"
	found, trunc, err := c.get(ctx, u, "", &rec)
	if err != nil || !found || trunc || rec.Data.LastWeek == nil {
		return -1
	}
	return *rec.Data.LastWeek
}

// pypi takes the earliest file upload as the first publish time.
func (c *Client) pypi(ctx context.Context, name string) (Info, error) {
	var rec struct {
		Releases map[string][]struct {
			Upload string `json:"upload_time_iso_8601"`
		} `json:"releases"`
	}
	found, trunc, err := c.get(ctx, c.base(PyPI)+"/pypi/"+url.PathEscape(name)+"/json", "", &rec)
	if err != nil || !found || trunc {
		return Info{Found: found, Downloads: -1}, err
	}
	info := Info{Found: true, Downloads: -1, WeeklyDownloads: c.pypiWeekly(ctx, name)}
	for _, files := range rec.Releases {
		for _, f := range files {
			if t := parseTime(f.Upload); !t.IsZero() && (info.Created.IsZero() || t.Before(info.Created)) {
				info.Created = t
			}
		}
	}
	return info, nil
}

func (c *Client) crates(ctx context.Context, name string) (Info, error) {
	var rec struct {
		Crate struct {
			Created   string `json:"created_at"`
			Downloads int64  `json:"downloads"`
		} `json:"crate"`
	}
	found, trunc, err := c.get(ctx, c.base(Crates)+"/api/v1/crates/"+url.PathEscape(name), "", &rec)
	if err != nil || !found || trunc {
		return Info{Found: found, Downloads: -1}, err
	}
	return Info{Found: true, Created: parseTime(rec.Crate.Created), Downloads: rec.Crate.Downloads}, nil
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// cachePath hashes the name: npm scoped names hold "/" and "@".
func (c *Client) cachePath(eco Eco, name string) string {
	h := sha256.Sum256([]byte(name))
	return filepath.Join(c.Dir, "registry", string(eco), hex.EncodeToString(h[:16])+".json")
}

func (c *Client) readCache(eco Eco, name string) (Info, bool) {
	if c.Dir == "" {
		return Info{}, false
	}
	b, err := os.ReadFile(c.cachePath(eco, name))
	if err != nil {
		return Info{}, false
	}
	var i Info
	if json.Unmarshal(b, &i) != nil || i.Checked.IsZero() {
		return Info{}, false
	}
	return i, true
}

// writeCache is best effort: a failed write only costs a request later.
func (c *Client) writeCache(eco Eco, name string, i Info) {
	if c.Dir == "" {
		return
	}
	p := c.cachePath(eco, name)
	if os.MkdirAll(filepath.Dir(p), 0o700) != nil {
		return
	}
	b, err := json.Marshal(i)
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) != nil {
		return
	}
	if os.Rename(tmp, p) != nil {
		os.Remove(tmp)
	}
}
