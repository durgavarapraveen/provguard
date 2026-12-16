package provenance

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/durgavarapraveen/provguard/internal/store"
)

func writeFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPutFindDrop(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	notes := filepath.Join(work, "notes.md")
	writeFile(t, notes, "from the web")
	src := store.Source{At: time.Now(), Tool: "WebFetch", Reason: "web_fetch"}
	err := Update(home, func(s *Store) error {
		return s.Put(notes, "A", Labels{Untrusted: true, TaintSources: []store.Source{src}}, time.Now())
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := Load(home)
	if err != nil {
		t.Fatal(err)
	}
	hits, stale := s.Find([]string{notes, filepath.Join(work, "other.md")})
	if len(hits) != 1 || len(stale) != 0 || !hits[0].Entry.Untrusted || hits[0].Entry.Session != "A" {
		t.Fatalf("hits=%+v stale=%v", hits, stale)
	}
	if o := hits[0].Entry.Origin(false); o.Session != "A" || len(o.Sources) != 1 || o.Sources[0].Reason != "web_fetch" {
		t.Errorf("origin = %+v", o)
	}
	// A path spelled another way names the same file.
	if hits, _ := s.Find([]string{filepath.Join(work, ".", "notes.md")}); len(hits) != 1 {
		t.Errorf("relative spelling: %d hits", len(hits))
	}
	// The user changes the file: the entry is stale and goes.
	writeFile(t, notes, "rewritten by the user")
	hits, stale = s.Find([]string{notes})
	if len(hits) != 0 || len(stale) != 1 {
		t.Fatalf("after change: hits=%d stale=%v", len(hits), stale)
	}
	if err := Drop(home, stale); err != nil {
		t.Fatal(err)
	}
	if s, _ := Load(home); len(s.Files) != 0 {
		t.Errorf("stale entry kept: %v", s.Files)
	}
}

func TestPrivatePerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	home, work := t.TempDir(), t.TempDir()
	p := filepath.Join(work, "x")
	writeFile(t, p, "x")
	if err := Update(home, func(s *Store) error { return s.Put(p, "A", Labels{Untrusted: true}, time.Now()) }); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(home, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestBound(t *testing.T) {
	now := time.Now()
	s := &Store{Files: map[string]*Entry{}}
	for i := 0; i < MaxFiles+10; i++ {
		s.Files[fmt.Sprint("k", i)] = &Entry{At: now.Add(time.Duration(i) * time.Second)}
	}
	s.Files["old"] = &Entry{At: now.Add(-MaxAge - time.Hour)}
	s.bound(now.Add(time.Hour))
	if len(s.Files) != MaxFiles {
		t.Fatalf("%d entries, want %d", len(s.Files), MaxFiles)
	}
	if s.Files["old"] != nil || s.Files["k0"] != nil || s.Files[fmt.Sprint("k", MaxFiles+9)] == nil {
		t.Error("dropped the wrong entries: the oldest go first")
	}
}

func TestUnderNamesOnlyPrintedFiles(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	a, b := filepath.Join(work, "a.md"), filepath.Join(work, "b.md")
	writeFile(t, a, "a")
	writeFile(t, b, "b")
	if err := Update(home, func(s *Store) error {
		s.Put(a, "A", Labels{Untrusted: true}, time.Now())
		return s.Put(b, "A", Labels{Sensitive: true}, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	s, _ := Load(home)
	hits, _ := s.Under(work, "Found 1 file\n"+filepath.ToSlash(a))
	if len(hits) != 1 || !hits[0].Entry.Untrusted {
		t.Errorf("hits = %+v", hits)
	}
	if hits, _ := s.Under(work, "No matches found"); len(hits) != 0 {
		t.Errorf("no file printed, hits = %+v", hits)
	}
}

func TestTrimCutsChains(t *testing.T) {
	deep := store.Source{Reason: "derived:x", Origin: &store.Origin{Session: "B", Sources: []store.Source{
		{Reason: "derived:y", Origin: &store.Origin{Session: "A", Sources: []store.Source{
			{Reason: "derived:z", Origin: &store.Origin{Session: "Z"}}}}}}}}
	var many []store.Source
	for i := 0; i < 10; i++ {
		many = append(many, deep)
	}
	got := trim(many)
	if len(got) != MaxSources {
		t.Fatalf("%d sources", len(got))
	}
	o := got[0].Origin.Sources[0]
	if o.Origin != nil {
		t.Errorf("chain not cut at depth %d: %+v", maxDepth, o.Origin)
	}
	if deep.Origin.Sources[0].Origin == nil {
		t.Error("trim changed its input")
	}
}

func TestPutEmptyRemoves(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	p := filepath.Join(work, "x")
	writeFile(t, p, "x")
	Update(home, func(s *Store) error { return s.Put(p, "A", Labels{Untrusted: true}, time.Now()) })
	Update(home, func(s *Store) error { return s.Put(p, "B", Labels{}, time.Now()) })
	if s, _ := Load(home); len(s.Files) != 0 {
		t.Errorf("entry kept: %v", s.Files)
	}
}
