package main

import (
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
}

func (f fileFlow) empty() bool {
	return len(f.reads) == 0 && f.grepDir == "" && len(f.writes) == 0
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
	if len(f.writes) == 0 || prov == nil {
		return nil
	}
	var passed provenance.Labels
	if hits, _ := prov.Find(f.args); len(hits) > 0 {
		for _, h := range hits {
			passed.Merge(h.Entry)
		}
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
