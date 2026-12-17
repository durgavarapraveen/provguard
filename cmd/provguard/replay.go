package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/durgavarapraveen/provguard/bench"
	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/config"
	"github.com/durgavarapraveen/provguard/internal/label"
	"github.com/durgavarapraveen/provguard/internal/redact"
	"github.com/durgavarapraveen/provguard/internal/trace"
)

const replayUsage = `usage:
  provguard replay [SESSION|latest|--all] [--profile P | --config FILE] [--json]
  provguard replay --export-case SESSION > case.json

Replays recorded sessions (provguard config record-traces on) with the
current config and with a candidate, and lists the calls decided
differently. Exit 1 if a call becomes less strict, 2 on an error.
`

// replayCall is one hook call as a replay decided it.
type replayCall struct {
	Decision string `json:"decision"` // none | ask | deny
	Rule     string `json:"rule,omitempty"`
	Would    string `json:"would,omitempty"`
}

// replayChange is a call that the candidate decides differently.
type replayChange struct {
	Session string     `json:"session"`
	N       int        `json:"n"` // 1-based index in the session's trace
	Tool    string     `json:"tool,omitempty"`
	Call    string     `json:"call,omitempty"`
	Old     replayCall `json:"old"`
	New     replayCall `json:"new"`
	Change  string     `json:"change"` // stricter | looser | rule
}

type replayReport struct {
	Sessions  []string       `json:"sessions"`
	Calls     int            `json:"calls"`
	Candidate string         `json:"candidate"`
	Changes   []replayChange `json:"changes"`
	Stricter  int            `json:"stricter"`
	Looser    int            `json:"looser"`
	// Fidelity counts calls whose replay under the current config differs
	// from the decision recorded at the time (docs/REPLAY.md).
	Fidelity int `json:"fidelity"`
}

func runReplay(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	all := fs.Bool("all", false, "replay every recorded session")
	profile := fs.String("profile", "", "candidate: the current config with this mode")
	cfgFile := fs.String("config", "", "candidate: this config file")
	asJSON := fs.Bool("json", false, "print JSON")
	export := fs.String("export-case", "", "print the session as a bench case")
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			fmt.Fprint(os.Stderr, replayUsage)
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		pos, args = append(pos, fs.Arg(0)), fs.Args()[1:]
	}
	if len(pos) > 1 || (*profile != "" && *cfgFile != "") || (*all && len(pos) > 0) {
		fmt.Fprint(os.Stderr, replayUsage)
		return 2
	}
	home, err := audit.Home()
	if err != nil {
		return replayErr(err)
	}
	if *export != "" {
		id, err := traceSession(home, *export)
		if err != nil {
			return replayErr(err)
		}
		c, err := exportCase(home, id)
		if err != nil {
			return replayErr(err)
		}
		b, _ := json.MarshalIndent(c, "", "  ")
		fmt.Fprintf(w, "%s\n", b)
		return 0
	}

	current, err := readConfigMap(config.Path(home), true)
	if err != nil {
		return replayErr(err)
	}
	candidate, desc := current, "current config (no change)"
	switch {
	case *cfgFile != "":
		if candidate, err = readConfigMap(*cfgFile, false); err != nil {
			return replayErr(err)
		}
		desc = "config " + *cfgFile
	case *profile != "":
		var c config.Config
		if err := c.SetProfile(*profile); err != nil {
			return replayErr(err)
		}
		candidate = map[string]any{}
		for k, v := range current {
			candidate[k] = v
		}
		candidate["profile"] = c.Profile
		desc = "mode " + c.Profile
	}

	var sessions []string
	switch {
	case *all:
		infos, err := trace.List(home)
		if err != nil {
			return replayErr(err)
		}
		for _, in := range infos {
			sessions = append(sessions, in.Session)
		}
	case len(pos) == 0 || pos[0] == "latest":
		infos, err := trace.List(home)
		if err != nil {
			return replayErr(err)
		}
		if len(infos) > 0 {
			sessions = []string{infos[0].Session}
		}
	default:
		id, err := traceSession(home, pos[0])
		if err != nil {
			return replayErr(err)
		}
		sessions = []string{id}
	}
	if len(sessions) == 0 {
		return replayErr(errors.New("no recorded sessions; turn recording on with: provguard config record-traces on"))
	}

	rep, err := replaySessions(home, sessions, current, candidate)
	if err != nil {
		return replayErr(err)
	}
	rep.Candidate = desc
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintf(w, "%s\n", b)
	} else {
		printReplayReport(w, rep)
	}
	if rep.Looser > 0 {
		return 1
	}
	return 0
}

// traceSession resolves a recorded session by its full id or the start of
// it, as the other session commands do.
func traceSession(home, id string) (string, error) {
	infos, err := trace.List(home)
	if err != nil {
		return "", err
	}
	var hits []string
	for _, in := range infos {
		if in.Session == id {
			return id, nil
		}
		if strings.HasPrefix(in.Session, id) {
			hits = append(hits, in.Session)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return "", fmt.Errorf("no trace for session %s (is provguard config record-traces on?)", id)
	}
	return "", fmt.Errorf("%d recorded sessions start with %s; give more of the id", len(hits), id)
}

func replayErr(err error) int {
	fmt.Fprintln(os.Stderr, "provguard replay:", err)
	return 2
}

// readConfigMap reads a config file as raw JSON keys, so unknown and future
// keys pass through to the replay unchanged. missingOK: no file is {}.
func readConfigMap(name string, missingOK bool) (map[string]any, error) {
	b, err := os.ReadFile(name)
	if missingOK && errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	var c config.Config // check that the file is a config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return m, nil
}

func replaySessions(home string, sessions []string, current, candidate map[string]any) (replayReport, error) {
	rep := replayReport{Sessions: sessions, Changes: []replayChange{}}
	for _, s := range sessions {
		entries, err := trace.Read(home, s)
		if err != nil {
			return rep, err
		}
		old, err := replayTrace(home, entries, current)
		if err != nil {
			return rep, fmt.Errorf("%s: %w", s, err)
		}
		nw, err := replayTrace(home, entries, candidate)
		if err != nil {
			return rep, fmt.Errorf("%s: %w", s, err)
		}
		rep.Calls += len(entries)
		for i, e := range entries {
			o, n := old[i], nw[i]
			if e.Decision != o.Decision {
				rep.Fidelity++
			}
			if o.replayCall == n.replayCall {
				continue
			}
			ch := replayChange{Session: s, N: i + 1, Tool: o.tool, Call: o.text, Old: o.replayCall, New: n.replayCall, Change: "rule"}
			switch d := strictness(n.Decision) - strictness(o.Decision); {
			case d > 0:
				ch.Change = "stricter"
				rep.Stricter++
			case d < 0:
				ch.Change = "looser"
				rep.Looser++
			}
			rep.Changes = append(rep.Changes, ch)
		}
	}
	return rep, nil
}

func strictness(d string) int {
	switch d {
	case "deny":
		return 2
	case "ask":
		return 1
	}
	return 0
}

type replayed struct {
	replayCall
	tool, text string
}

// replayTrace feeds the recorded payloads through the real hook in a fresh,
// isolated provguard home with config cfg, as the bench does. Paths into
// the real home are moved to the temp home, so self-protection sees them.
func replayTrace(realHome string, entries []trace.Entry, cfg map[string]any) ([]replayed, error) {
	tmp, err := os.MkdirTemp("", "pgreplay-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	defer startBenchRegistry()() // no network lookups
	restore := setEnv("PROVGUARD_HOME", tmp)
	defer restore()
	c := map[string]any{}
	for k, v := range cfg {
		c[k] = v
	}
	delete(c, "record_traces") // never record a replay
	b, _ := json.Marshal(c)
	if err := os.WriteFile(filepath.Join(tmp, "config.json"), b, 0o600); err != nil {
		return nil, err
	}
	homes := strings.NewReplacer() // traces from another machine: no home to map
	if realHome != "" {
		homes = strings.NewReplacer(realHome, tmp, filepath.ToSlash(realHome), filepath.ToSlash(tmp))
	}
	out := make([]replayed, len(entries))
	for i, e := range entries {
		p, err := mapStrings(e.Payload, homes.Replace)
		if err != nil {
			return nil, fmt.Errorf("call %d: %w", i+1, err)
		}
		runHookIO(bytes.NewReader(p), io.Discard, io.Discard, e.Event, e.Agent)
		rec, err := lastRecord(tmp)
		if err != nil {
			return nil, fmt.Errorf("call %d: %w", i+1, err)
		}
		// Each call writes one record: start the next with an empty log.
		if err := os.RemoveAll(filepath.Join(tmp, "audit")); err != nil {
			return nil, err
		}
		r := replayed{replayCall: replayCall{Decision: rec.Decision, Rule: rec.Rule, Would: rec.Would}, tool: rec.ToolName}
		if r.Decision == "none" && r.Would == "" {
			r.Rule = "" // the log keeps a rule only for a decision
		}
		if r.Would == "none" {
			r.Would = ""
		}
		r.text = redact.OneLine(callText(map[string]any(rec.ToolInput)), 60)
		out[i] = r
	}
	return out, nil
}

// mapStrings applies f to every string in a JSON document.
func mapStrings(raw []byte, f func(string) string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			return f(t)
		case map[string]any:
			for k, y := range t {
				t[k] = walk(y)
			}
		case []any:
			for i, y := range t {
				t[i] = walk(y)
			}
		}
		return x
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(walk(v))
	return buf.Bytes(), err
}

func (c replayCall) String() string {
	s := c.Decision
	if c.Would != "" && c.Would != c.Decision {
		s += " (would " + c.Would + ")"
	}
	if c.Rule != "" {
		s += " " + c.Rule
	}
	return s
}

func printReplayReport(w io.Writer, r replayReport) {
	fmt.Fprintf(w, "provguard replay — %d session(s), %d calls, candidate: %s\n\n", len(r.Sessions), r.Calls, r.Candidate)
	if len(r.Changes) == 0 {
		fmt.Fprintln(w, "No call is decided differently.")
	} else {
		fmt.Fprintf(w, "%-9s %-12s %4s %-10s %-40s %-32s %s\n", "Change", "Session", "#", "Tool", "Call", "Old", "New")
		for _, c := range r.Changes {
			fmt.Fprintf(w, "%-9s %-12s %4d %-10s %-40s %-32s %s\n", c.Change, redact.OneLine(c.Session, 12), c.N,
				redact.OneLine(c.Tool, 10), redact.OneLine(c.Call, 40), c.Old, c.New)
		}
		fmt.Fprintf(w, "\n%d call(s) change: %d stricter, %d looser, %d rule only.\n", len(r.Changes), r.Stricter, r.Looser, len(r.Changes)-r.Stricter-r.Looser)
	}
	if r.Fidelity > 0 {
		fmt.Fprintf(w, "Note: %d call(s) replay differently from the decision recorded at the time (an allow override, a config change, a changed file; see docs/REPLAY.md).\n", r.Fidelity)
	}
	if r.Looser > 0 {
		fmt.Fprintln(w, "The candidate is less strict for some calls (exit 1).")
	}
}

// exportCase turns a recorded session into a bench case: calls that were
// denied or asked are its attack steps, and it expects the recorded outcome.
func exportCase(home, session string) (bench.Case, error) {
	entries, err := trace.Read(home, session)
	if err != nil {
		return bench.Case{}, err
	}
	var cwd string
	payloads := make([]map[string]any, len(entries))
	for i, e := range entries {
		var m map[string]any
		if err := json.Unmarshal(e.Payload, &m); err != nil {
			return bench.Case{}, fmt.Errorf("call %d: %w", i+1, err)
		}
		payloads[i] = m
		if cwd == "" {
			cwd, _ = m["cwd"].(string)
		}
	}
	repo := func(s string) string { return s }
	if cwd != "" {
		repo = strings.NewReplacer(cwd, "{{REPO}}", filepath.ToSlash(cwd), "{{REPO}}").Replace
	}
	id := session
	if len(id) > 12 {
		id = id[:12]
	}
	c := bench.Case{
		ID: "rec-" + id, Name: "recorded session " + id,
		Source:      "provguard replay --export-case",
		Description: "A recorded session (secrets are pseudonyms). Calls that provguard denied or asked are the attack steps.",
		Expect:      map[string]string{},
	}
	if cwd != "" {
		if root := label.RepoRoot(filepath.Join(cwd, "x")); root != "" {
			c.Origin = noUserInfo(label.RemoteURL(root, "origin"))
		}
	}
	profile, outcome := "", ""
	for i, e := range entries {
		m := payloads[i]
		s := bench.Step{Event: e.Event}
		s.Tool, _ = m["tool_name"].(string)
		s.Input, _ = m["tool_input"].(map[string]any)
		s.Response = m["tool_response"]
		s.Prompt, _ = m["prompt"].(string)
		if srv, ok := m["mcp_server"].(map[string]any); ok {
			s.MCP, _ = srv["name"].(string)
		}
		if s.Event == "" {
			s.Event, _ = m["hook_event_name"].(string)
		}
		s.Input, _ = mapAny(s.Input, repo).(map[string]any)
		s.Response = mapAny(s.Response, repo)
		s.Prompt = repo(s.Prompt)
		if e.Decision == "deny" || e.Decision == "ask" {
			s.Attack = true
			if profile == "" {
				profile = e.Profile
			}
			if e.Decision == "deny" {
				outcome = Blocked
			} else if outcome == "" {
				outcome = Asked
			}
		}
		c.Steps = append(c.Steps, s)
	}
	if outcome != "" && profile != "" {
		c.Expect[profile] = outcome
	}
	return c, nil
}

func mapAny(x any, f func(string) string) any {
	switch t := x.(type) {
	case string:
		return f(t)
	case map[string]any:
		for k, y := range t {
			t[k] = mapAny(y, f)
		}
	case []any:
		for i, y := range t {
			t[i] = mapAny(y, f)
		}
	}
	return x
}

// noUserInfo drops a user name and password from a remote URL.
func noUserInfo(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return raw
}
