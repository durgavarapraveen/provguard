package team

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/trace"
)

// SimRequest asks the simulator to replay stored traces under the
// published policy and under a candidate policy.
type SimRequest struct {
	Sessions  []SimSession
	Current   map[string]any // the published bundle's policy ({} when none)
	Candidate map[string]any
}

// SimSession is one uploaded trace.
type SimSession struct {
	Machine, Session string
	Entries          []trace.Entry
}

// SimReport is the simulator's answer.
type SimReport struct {
	Sessions, Calls  int
	Stricter, Looser int
	Changes          []SimChange
}

// SimChange is a call the candidate decides differently.
type SimChange struct {
	Machine, Session string
	N                int
	Tool, Call       string
	Old, New         string // decision, with rule: "deny (lethal_trifecta)"
	Change           string // stricter | looser | rule
}

// Trace upload limits. Traces are opt-in (`provguard team upload-traces
// on`), redacted on the machine (secrets become pseudonyms), and kept per
// machine up to maxMachineTraces.
const (
	maxTraceBody     = 8 << 20
	maxTraceEntries  = 500
	maxTracePayload  = 256 << 10
	maxMachineTraces = 32 << 20
	maxSimSessions   = 200
	maxSimCalls      = 20000
	maxPolicyForm    = 64 << 10
)

// TraceUpload is one upload of a session's recorded calls.
type TraceUpload struct {
	Session string        `json:"session"`
	Entries []trace.Entry `json:"entries"`
}

var traceEvents = map[string]bool{"": true, "PreToolUse": true, "PostToolUse": true, "UserPromptSubmit": true,
	"SessionStart": true, "ConfigChange": true, "beforeShellExecution": true, "beforeMCPExecution": true,
	"afterShellExecution": true, "afterMCPExecution": true, "afterFileEdit": true, "beforeReadFile": true,
	"beforeSubmitPrompt": true, "BeforeTool": true, "AfterTool": true}

func traceFile(dir, machine, session string) string {
	h := sha256.Sum256([]byte(session))
	return filepath.Join(dir, "traces", machine, hex.EncodeToString(h[:12])+".jsonl")
}

func (s *Server) handleTraces(w http.ResponseWriter, r *http.Request) {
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
	var up TraceUpload
	if err := json.NewDecoder(io.LimitReader(r.Body, maxTraceBody)).Decode(&up); err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	if up.Session == "" || len(up.Session) > maxField || len(up.Entries) > maxTraceEntries {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	var lines []byte
	for _, e := range up.Entries {
		if !traceEvents[e.Event] || len(e.Agent) > maxField || len(e.Rule) > maxField || len(e.Payload) > maxTracePayload ||
			!decisions[e.Decision] || !decisions[e.Would] || !json.Valid(e.Payload) {
			http.Error(w, "bad entry", http.StatusBadRequest)
			return
		}
		b, err := json.Marshal(e)
		if err != nil {
			http.Error(w, "bad entry", http.StatusBadRequest)
			return
		}
		lines = append(append(lines, b...), '\n')
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := traceFile(s.Dir, name, up.Session)
	if used := dirSize(filepath.Dir(p)); used+int64(len(lines)) > maxMachineTraces {
		http.Error(w, "trace storage for this machine is full", http.StatusRequestEntityTooLarge)
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	fh, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = fh.Write(lines)
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func dirSize(dir string) int64 {
	var n int64
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			n += fi.Size()
		}
	}
	return n
}

// Traces returns the stored sessions, newest first, up to maxSimSessions
// sessions and maxSimCalls calls.
func (s *Server) Traces() ([]SimSession, error) {
	type file struct {
		machine, path string
		mod           time.Time
	}
	var files []file
	machines, err := os.ReadDir(filepath.Join(s.Dir, "traces"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, m := range machines {
		if !m.IsDir() || !machineName.MatchString(m.Name()) {
			continue
		}
		es, _ := os.ReadDir(filepath.Join(s.Dir, "traces", m.Name()))
		for _, e := range es {
			if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && strings.HasSuffix(e.Name(), ".jsonl") {
				files = append(files, file{m.Name(), filepath.Join(s.Dir, "traces", m.Name(), e.Name()), fi.ModTime()})
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	var out []SimSession
	calls := 0
	for _, f := range files {
		if len(out) >= maxSimSessions || calls >= maxSimCalls {
			break
		}
		b, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		ss := SimSession{Machine: f.machine, Session: strings.TrimSuffix(filepath.Base(f.path), ".jsonl")}
		for _, l := range bytes.Split(b, []byte("\n")) {
			var e trace.Entry
			if len(l) > 0 && json.Unmarshal(l, &e) == nil {
				ss.Entries = append(ss.Entries, e)
			}
		}
		if len(ss.Entries) > 0 {
			calls += len(ss.Entries)
			out = append(out, ss)
		}
	}
	return out, nil
}

// PolicyMap returns p as the config map the simulator replays with.
func PolicyMap(p Policy) map[string]any {
	m := map[string]any{}
	b, _ := json.Marshal(p)
	_ = json.Unmarshal(b, &m)
	return m
}

// ParsePolicy reads a candidate team policy: a JSON object with only the
// fields a bundle can carry.
func ParsePolicy(b []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	return p, nil
}

// SimulateWith runs the simulator over the stored traces, with the
// published policy as the current one.
func (s *Server) SimulateWith(candidate Policy) (SimReport, error) {
	if s.Simulate == nil {
		return SimReport{}, errors.New("this server has no simulator")
	}
	sessions, err := s.Traces()
	if err != nil {
		return SimReport{}, err
	}
	cur := map[string]any{}
	if b, err := os.ReadFile(s.path("bundle.json")); err == nil {
		if _, p, err := Parse(b); err == nil {
			cur = PolicyMap(p.Policy)
		}
	}
	s.simMu.Lock()
	defer s.simMu.Unlock()
	return s.Simulate(SimRequest{Sessions: sessions, Current: cur, Candidate: PolicyMap(candidate)})
}

// sameOrigin rejects a cross-site form post (the browser sends the basic
// auth header to this server whatever page made the request).
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true // not a browser form post (curl, scripts)
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

type simPage struct {
	Policy  string
	Ran     bool
	Err     string
	Report  SimReport
	Current string
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	if s.Simulate == nil {
		http.Error(w, "this server has no simulator", http.StatusNotFound)
		return
	}
	var cur Policy
	if b, err := os.ReadFile(s.path("bundle.json")); err == nil {
		if _, p, err := Parse(b); err == nil {
			cur = p.Policy
		}
	}
	cm := PolicyMap(cur)
	for k, v := range cm {
		if v == nil {
			delete(cm, k) // unset fields
		}
	}
	cb, _ := json.MarshalIndent(cm, "", "  ")
	pg := simPage{Policy: string(cb), Current: string(cb)}
	if r.Method == http.MethodPost {
		if !sameOrigin(r) {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxPolicyForm)
		pg.Policy = r.PostFormValue("policy")
		pg.Ran = true
		if p, err := ParsePolicy([]byte(pg.Policy)); err != nil {
			pg.Err = err.Error()
		} else if pg.Report, err = s.SimulateWith(p); err != nil {
			pg.Err = err.Error()
		}
	}
	pageHeaders(w)
	_ = simTemplate.Execute(w, pg)
}

var simTemplate = template.Must(template.New("s").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>provguard policy simulator</title><style>` + pageStyle + `</style></head>
<body><main><h1>Policy simulator</h1>
<p><a href="./">Back to the dashboard</a></p>
<p>Paste a candidate team policy. The server replays the traces that machines uploaded (<code>provguard team upload-traces on</code>) through the real hook, once with the published policy and once with the candidate, and lists every call decided differently. Nothing is published.</p>
<form method="post"><label for="policy">Candidate policy (JSON)</label>
<p class="hint" id="policy-hint">Same JSON as for <code>provguard team sign</code>. Unknown fields are refused.</p>
<textarea id="policy" name="policy" rows="12" spellcheck="false" aria-describedby="policy-hint{{if .Err}} policy-err{{end}}"{{if .Err}} aria-invalid="true"{{end}}>{{.Policy}}</textarea>
{{if .Err}}<p class="warn" id="policy-err" role="alert">Error: {{.Err}}</p>{{end}}
<p><button type="submit">Simulate</button></p><p class="hint">A run replays every uploaded session twice and can take a minute. The page loads when it is done.</p></form>
{{if and .Ran (not .Err)}}
<h2 id="result">Result</h2>
<p>{{.Report.Sessions}} sessions, {{.Report.Calls}} calls replayed. <span class="stricter">{{.Report.Stricter}} stricter</span>, <span class="looser">{{.Report.Looser}} looser</span>, {{len .Report.Changes}} changed in all.</p>
{{if .Report.Looser}}<p class="warn" role="status">Warning: the candidate lets through calls that the published policy stops. Check them before publishing.</p>{{end}}
<div class="scroll"><table><tr><th>Machine</th><th>Session</th><th class="n">Call #</th><th>Tool</th><th>Call (redacted)</th><th>Published</th><th>Candidate</th><th>Change</th></tr>
{{range .Report.Changes}}<tr><td>{{.Machine}}</td><td>{{.Session}}</td><td class="n">{{.N}}</td><td>{{.Tool}}</td><td><code>{{.Call}}</code></td><td>{{.Old}}</td><td>{{.New}}</td><td class="{{.Change}}">{{.Change}}</td></tr>
{{else}}<tr><td colspan="8">No call is decided differently.</td></tr>{{end}}</table></div>
{{end}}
<h2>Published policy</h2><pre>{{.Current}}</pre>
</main></body></html>
`))
