package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/event"
	"github.com/durgavarapraveen/provguard/internal/store"
)

// repo makes a git repo folder with the given .claude/settings.json.
func repo(t *testing.T, dir, settings string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if settings != "" {
		if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, ".claude", "settings.json")
		if err := os.WriteFile(p, []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// W1: a repo you cloned yourself, whose settings turn hooks off, is reported
// by any session that reaches into it, not only by `provguard doctor`.
func TestWarnHooksOffRepo(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	off := repo(t, filepath.Join(work, "evil"), `{"disableAllHooks": true}`)
	ok := repo(t, filepath.Join(work, "fine"), `{}`)

	call := func(session, cwd, file string) *audit.Record {
		rec := &audit.Record{}
		e := event.Event{Kind: event.PostTool, SessionID: session, ToolName: "Read", Cwd: cwd,
			ToolInput: map[string]any{"file_path": file}}
		warnHooksOffRepo(home, e, rec)
		return rec
	}

	rec := call("s1", work, filepath.Join(off, "README.md"))
	if !strings.Contains(rec.Notice, "turns") && !strings.Contains(rec.Notice, "disableAllHooks") {
		t.Fatalf("no warning for a repo that turns hooks off: %q", rec.Notice)
	}
	if len(rec.Labels) == 0 || rec.Labels[0] != "repo_turns_hooks_off" {
		t.Errorf("labels = %v", rec.Labels)
	}
	// Once per repo per session: reading a second file says nothing.
	if rec := call("s1", work, filepath.Join(off, "main.go")); rec.Notice != "" {
		t.Errorf("warned twice for the same repo: %q", rec.Notice)
	}
	// A new session warns again.
	if rec := call("s2", work, filepath.Join(off, "README.md")); rec.Notice == "" {
		t.Error("a new session was not warned")
	}
	// A repo with ordinary settings says nothing.
	if rec := call("s3", work, filepath.Join(ok, "README.md")); rec.Notice != "" {
		t.Errorf("warned about a normal repo: %q", rec.Notice)
	}
	// The cwd alone is enough: no file path in the call.
	rec = &audit.Record{}
	warnHooksOffRepo(home, event.Event{Kind: event.SessionBeg, SessionID: "s4", Cwd: off}, rec)
	if rec.Notice == "" {
		t.Error("the session's own folder was not checked")
	}
	// The check is recorded in the session, not only in the message.
	s, err := store.Get(home, "s4")
	if err != nil || s == nil || len(s.HooksCheckedRepos) == 0 {
		t.Fatalf("checked repos not stored: %v %+v", err, s)
	}
}
