package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/event"
	"github.com/durgavarapraveen/provguard/internal/fingerprint"
	"github.com/durgavarapraveen/provguard/internal/label"
	"github.com/durgavarapraveen/provguard/internal/policy"
	"github.com/durgavarapraveen/provguard/internal/provenance"
	"github.com/durgavarapraveen/provguard/internal/redact"
	"github.com/durgavarapraveen/provguard/internal/shell"
	"github.com/durgavarapraveen/provguard/internal/store"
)

// This file carries labels through files across sessions
// (docs/PROVENANCE.md): a PostToolUse read of a labeled file labels the
// session, and a write by a labeled session labels the file.

// maxSecretScan caps how much of a written file is scanned for secrets.
const maxSecretScan = 1 << 20

// fileWrite is one file a tool call wrote.
type fileWrite struct {
	path string
	full bool // the call gave the whole new content (Write): old labels go
}

// fileFlow is what a tool call did with files.
type fileFlow struct {
	reads   []string // files whose content entered the context
	grepDir string   // a folder Grep searched
	writes  []fileWrite
	args    []string // shell arguments: labeled ones pass to the writes
	// prog is the code a shell call ran (the command plus the scripts it
	// runs). Labeled files it names pass their labels to the session and
	// to the files that changed during the call (since).
	prog  string
	since time.Time
}

func (f fileFlow) empty() bool {
	return len(f.reads) == 0 && f.grepDir == "" && len(f.writes) == 0 && f.prog == ""
}

// filesOf returns the file flow of a PostToolUse event.
func filesOf(e event.Event) fileFlow {
	var f fileFlow
	if e.Kind != event.PostTool {
		return f
	}
	abs := func(p string) string {
		if p != "" && !filepath.IsAbs(p) && e.Cwd != "" {
			return filepath.Join(e.Cwd, p)
		}
		return p
	}
	in := e.ToolInput
	get := func(k string) string { s, _ := in[k].(string); return s }
	if cmd, ok := label.CommandTool(e); ok || e.ToolName == "Bash" || e.ToolName == "PowerShell" {
		if !ok {
			cmd = get("command")
		}
		for _, p := range label.ShellReads(cmd) {
			f.reads = append(f.reads, abs(p))
		}
		an := shell.AnalyzeUnknown(cmd)
		f.prog = programText(cmd, an, abs)
		for _, w := range an.Writes {
			if w.Dynamic || (w.Op != "write" && w.Op != "append") {
				continue
			}
			f.writes = append(f.writes, fileWrite{path: abs(w.Path)})
		}
		if len(f.writes) > 0 {
			for _, c := range an.Cmds {
				for i, a := range c.Args {
					if i > 0 && a != "" && !strings.HasPrefix(a, "-") {
						f.args = append(f.args, abs(a))
					}
				}
			}
		}
		return f
	}
	switch e.ToolName {
	case "Read":
		if p := get("file_path"); p != "" {
			f.reads = append(f.reads, abs(p))
		}
	case "Grep":
		p := abs(get("path"))
		if p == "" {
			p = e.Cwd
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			f.grepDir = p
		} else if p != "" {
			f.reads = append(f.reads, p)
		}
	case "Write":
		if p := get("file_path"); p != "" {
			f.writes = append(f.writes, fileWrite{path: abs(p), full: true})
		}
	case "Edit", "MultiEdit":
		if p := get("file_path"); p != "" {
			f.writes = append(f.writes, fileWrite{path: abs(p)})
		}
	case "NotebookEdit":
		if p := get("notebook_path"); p != "" {
			f.writes = append(f.writes, fileWrite{path: abs(p)})
		}
	}
	return f
}

// readHits returns the labeled files the call read, written by another
// session, and the stale entries it met.
func readHits(prov *provenance.Store, f fileFlow, e event.Event, text string) (hits []provenance.Hit, stale []string) {
	if prov == nil || len(prov.Files) == 0 {
		return nil, nil
	}
	hits, stale = prov.Find(f.reads)
	if f.grepDir != "" {
		h, s := prov.Under(f.grepDir, text)
		hits, stale = append(hits, h...), append(stale, s...)
	}
	if f.prog != "" && e.Cwd != "" {
		h, s := prov.Under(e.Cwd, f.prog)
		hits, stale = append(hits, h...), append(stale, s...)
	}
	out := hits[:0]
	for _, h := range hits {
		if h.Entry.Session != e.SessionID {
			out = append(out, h)
		}
	}
	return out, stale
}

// markDerived gives the session the labels of the files it read.
func markDerived(s *store.Session, hits []provenance.Hit, e event.Event, text string, now time.Time) []string {
	var labels []string
	for _, h := range hits {
		if h.Entry.Untrusted && !hasReason(s.TaintSources, "derived:"+h.Entry.Path) {
			s.MarkTainted(store.Source{At: now, Tool: e.ToolName, Reason: "derived:" + h.Entry.Path, Origin: h.Entry.Origin(false)})
			s.AddValues(label.Values(text)...)
			if e.AgentID != "" {
				s.AddTaintedAgent(e.AgentID)
			}
			labels = append(labels, "untrusted:derived:"+h.Entry.Path)
		}
		if h.Entry.Sensitive && !hasReason(s.SensitiveSources, "derived_secret:"+h.Entry.Path) {
			s.MarkSensitive(store.Source{At: now, Tool: e.ToolName, Reason: "derived_secret:" + h.Entry.Path, Origin: h.Entry.Origin(true)})
			labels = append(labels, "sensitive:derived_secret:"+h.Entry.Path)
		}
		s.AddFingerprints(h.Entry.Fingerprints...)
	}
	return labels
}

func hasReason(src []store.Source, reason string) bool {
	for _, x := range src {
		if x.Reason == reason {
			return true
		}
	}
	return false
}

// recordWrites labels the files the call wrote, from the session's state
// after the call (s), the secrets in each file, and the labeled files a
// shell command named (cp notes.md x.md).
func recordWrites(home string, e event.Event, f fileFlow, prov *provenance.Store, s *store.Session) error {
	if prov == nil || len(f.writes) == 0 && f.since.IsZero() {
		return nil
	}
	var passed provenance.Labels
	if hits, _ := prov.Find(f.args); len(hits) > 0 {
		for _, h := range hits {
			passed.Merge(h.Entry)
		}
	}
	if f.prog != "" && e.Cwd != "" {
		hits, _ := prov.Under(e.Cwd, f.prog)
		for _, h := range hits {
			passed.Merge(h.Entry)
		}
	}
	// A program can write files provguard cannot name. When labels are in
	// play, the files that changed in the working folder during the call
	// get them.
	if !f.since.IsZero() && e.Cwd != "" && (!passed.Empty() || s.Tainted || s.Sensitive) {
		for _, p := range changedSince(e.Cwd, f.since) {
			f.writes = append(f.writes, fileWrite{path: p})
		}
	}
	if len(f.writes) == 0 {
		return nil
	}
	var key fingerprint.Key
	if len(s.Fingerprints) > 0 {
		key, _ = fingerprint.LoadOrCreate(home)
	}
	now := time.Now().UTC()
	type put struct {
		w fileWrite
		l provenance.Labels
	}
	var puts []put
	for _, w := range f.writes {
		l := passed
		if s.Tainted {
			l.Untrusted = true
			l.TaintSources = append(append([]store.Source(nil), l.TaintSources...), s.TaintSources...)
		}
		if fps, ok := fileSecrets(home, w.path, s, &key); ok {
			l.Sensitive = true
			src := s.SensitiveSources
			if len(src) == 0 {
				src = []store.Source{{At: now, Tool: e.ToolName, Reason: "secret_in_file"}}
			}
			l.SensitiveSources = append(append([]store.Source(nil), l.SensitiveSources...), src...)
			l.Fingerprints = append(append([]string(nil), l.Fingerprints...), fps...)
		}
		old := prov.Get(w.path)
		if old != nil && !w.full {
			l.Merge(old) // an edit keeps the old content's labels
		}
		if l.Empty() && old == nil {
			continue
		}
		puts = append(puts, put{w, l})
	}
	if len(puts) == 0 {
		return nil
	}
	return provenance.Update(home, func(st *provenance.Store) error {
		for _, p := range puts {
			_ = st.Put(p.w.path, e.SessionID, p.l, now) // best effort: a file that is gone is not tracked
		}
		return nil
	})
}

// fileSecrets reports whether the file at p holds a secret: a strong
// redaction pattern (not a test placeholder), or a value the session
// fingerprinted. It returns the fingerprints to keep with the file.
func fileSecrets(home, p string, s *store.Session, key *fingerprint.Key) ([]string, bool) {
	fh, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	b, _ := io.ReadAll(io.LimitReader(fh, maxSecretScan))
	fh.Close()
	text := string(b)
	ms := label.RealLooking(redact.Find(text, false))
	if len(ms) > 0 && *key == nil {
		*key, _ = fingerprint.LoadOrCreate(home)
	}
	var fps []string
	if *key != nil {
		for _, m := range ms {
			fps = append(fps, key.Of(m.Value))
		}
		if len(s.Fingerprints) > 0 && policy.SecretIn(text, s.Fingerprints, *key) != "" {
			fps = append(fps, s.Fingerprints...)
		}
	}
	return fps, len(ms) > 0 || len(fps) > 0
}

// interpreters run code given inline (python -c, node -e).
var interpreters = map[string]bool{"python": true, "python3": true, "node": true, "ruby": true, "perl": true,
	"php": true, "deno": true, "bun": true, "pwsh": true, "powershell": true}

// programText returns the code a shell call runs that provguard cannot
// follow file by file: the command and the scripts it runs. It is "" for a
// call that runs no script, build step or inline interpreter code.
func programText(cmd string, an *shell.Analysis, abs func(string) string) string {
	var b strings.Builder
	runs := false
	for _, c := range an.Cmds {
		for _, sf := range shell.ScriptFiles(c) {
			fh, err := os.Open(abs(sf))
			if err != nil {
				continue
			}
			code, _ := io.ReadAll(io.LimitReader(fh, maxSecretScan))
			fh.Close()
			b.WriteString("\n")
			b.Write(code)
			runs = true
		}
		if interpreters[c.Name] {
			for _, a := range c.Args[1:] {
				if a == "-c" || a == "-e" || a == "--eval" || strings.EqualFold(a, "-command") {
					runs = true
				}
			}
		}
	}
	if !runs {
		return ""
	}
	return cmd + b.String()
}

// changedSince caps the walk of changedSince, so a huge folder costs a
// bounded time.
const (
	maxWalk    = 20000
	maxChanged = 200
)

// skipDirs are folders a build rewrites wholesale or that hold no code
// the user writes; labeling them would only add noise.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true,
	"venv": true, "__pycache__": true, ".provguard": true}

// changedSince returns the regular files under dir modified at or after
// since (less one second for coarse file-system clocks).
func changedSince(dir string, since time.Time) []string {
	cut := since.Add(-time.Second)
	var out []string
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if n++; n > maxWalk || len(out) >= maxChanged {
			return filepath.SkipAll
		}
		if d.IsDir() {
			if p != dir && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err == nil && !fi.ModTime().Before(cut) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// runPath is where PreToolUse notes when a call that runs a program
// started, for the PostToolUse of the same call.
func runPath(home string, e event.Event) string {
	h := sha256.Sum256([]byte(e.SessionID + "\x00" + e.ToolUseID))
	return filepath.Join(home, "runs", hex.EncodeToString(h[:8]))
}

// noteRun records the start of a call that runs a program.
func noteRun(home string, e event.Event, an *shell.Analysis) {
	if e.ToolUseID == "" || an == nil {
		return
	}
	cmd, _ := e.ToolInput["command"].(string)
	if c, ok := label.CommandTool(e); ok {
		cmd = c
	}
	if programText(cmd, an, func(p string) string { return absIn(e.Cwd, p) }) == "" {
		return
	}
	p := runPath(home, e)
	if os.MkdirAll(filepath.Dir(p), 0o700) == nil {
		_ = os.WriteFile(p, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600)
	}
}

// takeRun returns and removes the start time noteRun recorded.
func takeRun(home string, e event.Event) (time.Time, bool) {
	if e.ToolUseID == "" {
		return time.Time{}, false
	}
	p := runPath(home, e)
	b, err := os.ReadFile(p)
	if err != nil {
		return time.Time{}, false
	}
	_ = os.Remove(p)
	t, err := time.Parse(time.RFC3339Nano, string(b))
	return t, err == nil
}

// gcRuns removes start notes whose PostToolUse never came (a denied or
// interrupted call).
func gcRuns(home string, now time.Time) {
	dir := filepath.Join(home, "runs")
	es, _ := os.ReadDir(dir)
	for _, x := range es {
		if fi, err := x.Info(); err == nil && now.Sub(fi.ModTime()) > 24*time.Hour {
			_ = os.Remove(filepath.Join(dir, x.Name()))
		}
	}
}
