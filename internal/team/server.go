package team

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Server is the team server. Its folder holds the latest bundle, token
// hashes and the received summaries; see docs/CONTROL_PLANE.md.
type Server struct {
	Dir string
	Now func() time.Time

	mu       sync.Mutex
	loaded   bool
	reports  []Stored
	machines map[string]*MachineStat
	lastSeq  map[string]int64 // machine + stream -> last sequence number
}

// Stored is one summary as the server keeps it. Machine comes from the
// token, never from the report.
type Stored struct {
	Machine  string    `json:"machine"`
	Received time.Time `json:"received"`
	Stream   string    `json:"stream,omitempty"`
	Bundle   int64     `json:"bundle_version,omitempty"`
	Summary
}

// MachineStat is the per-machine view on the dashboard.
type MachineStat struct {
	Name     string
	Streams  int   // enrollments seen (more than one: the machine re-enrolled)
	Missing  int64 // sequence numbers never received (suppressed reports)
	LastSeen time.Time
	Bundle   int64
	Events   int
	Denies   int
}

type serverFiles struct {
	Machines map[string]string `json:"machines"` // name -> sha256(token)
	Admin    string            `json:"admin"`    // sha256(dashboard token)
}

func (s *Server) path(n string) string { return filepath.Join(s.Dir, n) }

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func newToken(prefix string) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

func (s *Server) files() (serverFiles, error) {
	f := serverFiles{Machines: map[string]string{}}
	b, err := os.ReadFile(s.path("server.json"))
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, err
	}
	if f.Machines == nil {
		f.Machines = map[string]string{}
	}
	return f, nil
}

// Init creates the server folder and returns a new dashboard token.
func (s *Server) Init() (string, error) {
	f, err := s.files()
	if err != nil {
		return "", err
	}
	tok, err := newToken("pga_")
	if err != nil {
		return "", err
	}
	f.Admin = hashToken(tok)
	return tok, writeJSON(s.path("server.json"), f)
}

var machineName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// AddMachine registers a machine and returns its token. Only the hash is
// stored. Adding a name again replaces its token.
func (s *Server) AddMachine(name string) (string, error) {
	if !machineName.MatchString(name) {
		return "", errors.New("machine name: 1-64 letters, digits, '.', '_' or '-'")
	}
	f, err := s.files()
	if err != nil {
		return "", err
	}
	tok, err := newToken("pgm_")
	if err != nil {
		return "", err
	}
	f.Machines[name] = hashToken(tok)
	return tok, writeJSON(s.path("server.json"), f)
}

// RemoveMachine revokes a machine's token.
func (s *Server) RemoveMachine(name string) error {
	f, err := s.files()
	if err != nil {
		return err
	}
	delete(f.Machines, name)
	return writeJSON(s.path("server.json"), f)
}

// Publish makes b the bundle the server hands out. The server cannot check
// the signature (clients do), but it refuses a malformed bundle or one that
// is not newer than the current one.
func (s *Server) Publish(b []byte) (Payload, error) {
	_, p, err := Parse(b)
	if err != nil {
		return p, err
	}
	if cur, err := os.ReadFile(s.path("bundle.json")); err == nil {
		if _, cp, err := Parse(cur); err == nil && p.Version <= cp.Version {
			return p, fmt.Errorf("bundle version %d is not newer than the published version %d", p.Version, cp.Version)
		}
	}
	return p, writeFile(s.path("bundle.json"), b)
}

// machine returns the machine the bearer token belongs to.
func (s *Server) machine(r *http.Request, f serverFiles) (string, bool) {
	const pfx = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(pfx) || h[:len(pfx)] != pfx {
		return "", false
	}
	got := hashToken(h[len(pfx):])
	name, found := "", false
	for n, want := range f.Machines {
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			name, found = n, true
		}
	}
	return name, found
}

func (s *Server) admin(r *http.Request, f serverFiles) bool {
	_, pw, ok := r.BasicAuth()
	return ok && f.Admin != "" && subtle.ConstantTimeCompare([]byte(hashToken(pw)), []byte(f.Admin)) == 1
}

// Handler serves the API and the dashboard.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/bundle", s.handleBundle)
	mux.HandleFunc("POST /v1/report", s.handleReport)
	mux.HandleFunc("GET /{$}", s.handleDashboard)
	return mux
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	f, err := s.files()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	name, ok := s.machine(r, f)
	if !ok {
		http.Error(w, "unknown machine token", http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	if s.load() == nil {
		s.track(Stored{Machine: name, Received: s.now().UTC()})
	}
	s.mu.Unlock()
	b, err := os.ReadFile(s.path("bundle.json"))
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "no bundle published", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

// Report limits: the server keeps only short, known fields.
const (
	maxReportBody   = 1 << 20
	maxReportEvents = 1000
	maxField        = 128
)

var decisions = map[string]bool{"deny": true, "ask": true, "none": true, "": true}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	f, err := s.files()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	name, ok := s.machine(r, f)
	if !ok {
		http.Error(w, "unknown machine token", http.StatusUnauthorized)
		return
	}
	var rep Report
	if err := json.NewDecoder(io.LimitReader(r.Body, maxReportBody)).Decode(&rep); err != nil {
		http.Error(w, "bad report", http.StatusBadRequest)
		return
	}
	if len(rep.Events) > maxReportEvents || len(rep.Stream) > maxField {
		http.Error(w, "too many events", http.StatusRequestEntityTooLarge)
		return
	}
	for _, e := range rep.Events {
		if e.Seq <= 0 || !decisions[e.Decision] || !decisions[e.Would] ||
			len(e.Rule) > maxField || len(e.Tool) > maxField || len(e.Agent) > maxField {
			http.Error(w, "bad event", http.StatusBadRequest)
			return
		}
	}
	if err := s.add(name, rep); err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// load reads reports.jsonl once.
func (s *Server) load() error {
	if s.loaded {
		return nil
	}
	s.machines = map[string]*MachineStat{}
	s.lastSeq = map[string]int64{}
	fh, err := os.Open(s.path("reports.jsonl"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		defer fh.Close()
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var st Stored
			if json.Unmarshal(sc.Bytes(), &st) == nil {
				s.track(st)
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	s.loaded = true
	return nil
}

// track adds a stored summary to the in-memory view. It returns false for a
// sequence number already seen (a retried upload).
func (s *Server) track(st Stored) bool {
	m := s.machines[st.Machine]
	if m == nil {
		m = &MachineStat{Name: st.Machine}
		s.machines[st.Machine] = m
	}
	if st.Received.After(m.LastSeen) {
		m.LastSeen = st.Received
	}
	if st.Bundle > 0 {
		m.Bundle = st.Bundle
	}
	if st.Seq <= 0 {
		return false // a contact with no summary: last seen only
	}
	key := st.Machine + "\x00" + st.Stream
	last, known := s.lastSeq[key]
	if !known {
		m.Streams++
	}
	if st.Seq <= last {
		return false
	}
	m.Missing += st.Seq - last - 1
	s.lastSeq[key] = st.Seq
	m.Events++
	if st.Decision == "deny" {
		m.Denies++
	}
	s.reports = append(s.reports, st)
	return true
}

func (s *Server) add(name string, rep Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	now := s.now().UTC()
	sort.Slice(rep.Events, func(i, j int) bool { return rep.Events[i].Seq < rep.Events[j].Seq })
	var lines []byte
	for _, e := range rep.Events {
		st := Stored{Machine: name, Received: now, Stream: rep.Stream, Bundle: rep.BundleVersion, Summary: e}
		if !s.track(st) {
			continue
		}
		b, err := json.Marshal(st)
		if err != nil {
			return err
		}
		lines = append(append(lines, b...), '\n')
	}
	if len(rep.Events) == 0 {
		s.track(Stored{Machine: name, Received: now, Bundle: rep.BundleVersion}) // last seen only
	}
	if len(lines) == 0 {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	fh, err := os.OpenFile(s.path("reports.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(lines); err != nil {
		fh.Close()
		return err
	}
	return fh.Close()
}

// Count is one row of a "by rule" table.
type Count struct {
	Key                  string
	Deny, Ask, WouldDeny int
	WouldAsk, Total      int
}

// View is the dashboard data.
type View struct {
	Generated     time.Time
	BundleVersion int64
	BundleExpires time.Time
	Rules         []Count
	Machines      []MachineStat
	Recent        []Stored
}

// Snapshot builds the dashboard data.
func (s *Server) Snapshot() (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := View{Generated: s.now().UTC()}
	if err := s.load(); err != nil {
		return v, err
	}
	if b, err := os.ReadFile(s.path("bundle.json")); err == nil {
		if _, p, err := Parse(b); err == nil {
			v.BundleVersion, v.BundleExpires = p.Version, p.Expires
		}
	}
	f, _ := s.files()
	rules := map[string]*Count{}
	for _, r := range s.reports {
		c := rules[r.Rule]
		if c == nil {
			c = &Count{Key: r.Rule}
			rules[r.Rule] = c
		}
		c.Total++
		switch {
		case r.Decision == "deny":
			c.Deny++
		case r.Decision == "ask":
			c.Ask++
		case r.Would == "deny":
			c.WouldDeny++
		case r.Would == "ask":
			c.WouldAsk++
		}
	}
	for _, c := range rules {
		v.Rules = append(v.Rules, *c)
	}
	sort.Slice(v.Rules, func(i, j int) bool {
		if v.Rules[i].Total != v.Rules[j].Total {
			return v.Rules[i].Total > v.Rules[j].Total
		}
		return v.Rules[i].Key < v.Rules[j].Key
	})
	for n := range f.Machines {
		if s.machines[n] == nil {
			v.Machines = append(v.Machines, MachineStat{Name: n})
		}
	}
	for _, m := range s.machines {
		v.Machines = append(v.Machines, *m)
	}
	sort.Slice(v.Machines, func(i, j int) bool { return v.Machines[i].Name < v.Machines[j].Name })
	for i := len(s.reports) - 1; i >= 0 && len(v.Recent) < 50; i-- {
		if s.reports[i].Decision == "deny" {
			v.Recent = append(v.Recent, s.reports[i])
		}
	}
	return v, nil
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	f, err := s.files()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	if !s.admin(r, f) {
		w.Header().Set("WWW-Authenticate", `Basic realm="provguard"`)
		http.Error(w, "dashboard token required (any user name, token as password)", http.StatusUnauthorized)
		return
	}
	v, err := s.Snapshot()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_ = dashboard.Execute(w, v)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// The template escapes every value: machine reports are untrusted input.
var dashboard = template.Must(template.New("d").Funcs(template.FuncMap{"t": fmtTime}).Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>provguard team</title>
<style>body{font:14px system-ui,sans-serif;margin:2em;color:#222}table{border-collapse:collapse;margin-bottom:2em}
td,th{border-bottom:1px solid #ddd;padding:4px 10px;text-align:left}th{background:#f4f4f4}.warn{color:#b00}</style></head>
<body><h1>provguard team</h1>
<p>Policy bundle: {{if .BundleVersion}}version {{.BundleVersion}}, expires {{t .BundleExpires}}{{else}}none published{{end}}. Page made {{t .Generated}}.</p>
<h2>Decisions by rule</h2>
<table><tr><th>Rule</th><th>Blocked</th><th>Asked</th><th>Would block (audit)</th><th>Would ask (audit)</th><th>Total</th></tr>
{{range .Rules}}<tr><td>{{.Key}}</td><td>{{.Deny}}</td><td>{{.Ask}}</td><td>{{.WouldDeny}}</td><td>{{.WouldAsk}}</td><td>{{.Total}}</td></tr>
{{else}}<tr><td colspan="6">No reports yet.</td></tr>{{end}}</table>
<h2>Machines</h2>
<table><tr><th>Machine</th><th>Last seen</th><th>Bundle</th><th>Events</th><th>Blocked</th><th>Missing reports</th><th>Enrollments</th></tr>
{{range .Machines}}<tr><td>{{.Name}}</td><td>{{t .LastSeen}}</td><td>{{if .Bundle}}{{.Bundle}}{{else}}-{{end}}</td><td>{{.Events}}</td><td>{{.Denies}}</td><td{{if .Missing}} class="warn"{{end}}>{{.Missing}}</td><td{{if gt .Streams 1}} class="warn"{{end}}>{{.Streams}}</td></tr>
{{else}}<tr><td colspan="7">No machines.</td></tr>{{end}}</table>
<h2>Recent blocks</h2>
<table><tr><th>Time</th><th>Machine</th><th>Rule</th><th>Tool</th><th>Agent</th></tr>
{{range .Recent}}<tr><td>{{t .Time}}</td><td>{{.Machine}}</td><td>{{.Rule}}</td><td>{{.Tool}}</td><td>{{.Agent}}</td></tr>
{{else}}<tr><td colspan="5">None.</td></tr>{{end}}</table>
</body></html>
`))
