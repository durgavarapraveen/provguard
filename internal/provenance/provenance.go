// Package provenance keeps labels on files, so they follow data across
// sessions: a file written by an untrusted session stays untrusted-derived
// for any later session that reads it, and a file that holds a secret stays
// sensitive. See docs/PROVENANCE.md.
package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/realpath"
	"github.com/durgavarapraveen/provguard/internal/store"
)

const (
	// FileName is the store, directly under provguard's home.
	FileName = "provenance.json"

	MaxFiles        = 2000
	MaxAge          = 30 * 24 * time.Hour
	MaxSources      = 3   // label sources kept per file
	MaxFingerprints = 100 // secret fingerprints kept per file
	MaxHash         = 32 << 20
	maxDepth        = 2 // origin levels kept in a source chain
)

// Entry is one labeled file.
type Entry struct {
	Path             string         `json:"path"` // canonical, original case
	Hash             string         `json:"sha256"`
	Untrusted        bool           `json:"untrusted,omitempty"`
	Sensitive        bool           `json:"sensitive,omitempty"`
	Session          string         `json:"session"`
	At               time.Time      `json:"at"`
	TaintSources     []store.Source `json:"taint_sources,omitempty"`
	SensitiveSources []store.Source `json:"sensitive_sources,omitempty"`
	Fingerprints     []string       `json:"fingerprints,omitempty"`
}

// Origin returns the chain record for a source derived from e.
func (e *Entry) Origin(sensitive bool) *store.Origin {
	srcs := e.TaintSources
	if sensitive {
		srcs = e.SensitiveSources
	}
	return &store.Origin{Session: e.Session, At: e.At, Sources: srcs}
}

// Store is the saved state: canonical key -> entry.
type Store struct {
	Files map[string]*Entry `json:"files"`
}

func file(home string) string { return filepath.Join(home, FileName) }

// Key returns the canonical form of p: absolute, links and junctions
// resolved (when p exists), slashes, lower case on Windows. The second
// value is the resolved path in its original case.
func Key(p string) (key, real string) {
	if p == "" {
		return "", ""
	}
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	if r, err := realpath.Final(p); err == nil {
		p = r
	}
	p = filepath.Clean(p)
	k := filepath.ToSlash(p)
	if runtime.GOOS == "windows" {
		k = strings.ToLower(k)
	}
	return k, p
}

// Hash returns the hex SHA-256 of the file at p. Files over MaxHash are
// not hashed.
func Hash(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if fi.Size() > MaxHash {
		return "", fmt.Errorf("file over %d bytes", MaxHash)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Load reads the store without the lock (read-only use). A missing store is
// empty.
func Load(home string) (*Store, error) {
	b, err := os.ReadFile(file(home))
	if errors.Is(err, os.ErrNotExist) {
		return &Store{Files: map[string]*Entry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var s Store
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("corrupt provenance store: %w", err)
	}
	if s.Files == nil {
		s.Files = map[string]*Entry{}
	}
	return &s, nil
}

// Update loads the store, runs fn, bounds the result and saves it, all
// under the lock.
func Update(home string, fn func(*Store) error) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	unlock, err := store.Lock(file(home) + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	s, err := Load(home)
	if err != nil {
		// A corrupt store is replaced: losing old labels is better than
		// failing every later write.
		s = &Store{Files: map[string]*Entry{}}
	}
	if err := fn(s); err != nil {
		return err
	}
	s.bound(time.Now())
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return store.WriteAtomic(file(home), b)
}

// bound drops entries older than MaxAge, then the oldest past MaxFiles.
func (s *Store) bound(now time.Time) {
	for k, e := range s.Files {
		if now.Sub(e.At) > MaxAge {
			delete(s.Files, k)
		}
	}
	if len(s.Files) <= MaxFiles {
		return
	}
	keys := make([]string, 0, len(s.Files))
	for k := range s.Files {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return s.Files[keys[i]].At.Before(s.Files[keys[j]].At) })
	for _, k := range keys[:len(keys)-MaxFiles] {
		delete(s.Files, k)
	}
}

// Hit is a labeled file whose content still matches its entry.
type Hit struct {
	Key   string
	Entry *Entry
}

// Find returns the entries for paths whose files still hold the content
// that was labeled. Stale keys are entries whose file changed or is gone:
// pass them to Drop.
func (s *Store) Find(paths []string) (hits []Hit, stale []string) {
	if len(s.Files) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, p := range paths {
		k, _ := Key(p)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if h, ok := s.check(k); ok {
			hits = append(hits, h)
		} else if s.Files[k] != nil {
			stale = append(stale, k)
		}
	}
	return hits, stale
}

// Under returns the labeled files in folder dir whose path (or name) the
// text mentions: the files a Grep on dir printed.
func (s *Store) Under(dir, text string) (hits []Hit, stale []string) {
	if len(s.Files) == 0 || text == "" {
		return nil, nil
	}
	dk, _ := Key(dir)
	if dk == "" {
		return nil, nil
	}
	norm := filepath.ToSlash(text)
	if runtime.GOOS == "windows" {
		norm = strings.ToLower(norm)
	}
	for k := range s.Files {
		if !strings.HasPrefix(k, strings.TrimSuffix(dk, "/")+"/") {
			continue
		}
		rel := strings.TrimPrefix(k, strings.TrimSuffix(dk, "/")+"/")
		if !strings.Contains(norm, rel) {
			continue
		}
		if h, ok := s.check(k); ok {
			hits = append(hits, h)
		} else {
			stale = append(stale, k)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Key < hits[j].Key })
	return hits, stale
}

func (s *Store) check(k string) (Hit, bool) {
	e := s.Files[k]
	if e == nil {
		return Hit{}, false
	}
	h, err := Hash(e.Path)
	if err != nil || h != e.Hash {
		return Hit{}, false
	}
	return Hit{Key: k, Entry: e}, true
}

// Drop removes stale entries, if they are still stale under the lock.
func Drop(home string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	return Update(home, func(s *Store) error {
		for _, k := range keys {
			if _, ok := s.check(k); !ok {
				delete(s.Files, k)
			}
		}
		return nil
	})
}

// Labels is what a write gives a file.
type Labels struct {
	Untrusted        bool
	Sensitive        bool
	TaintSources     []store.Source
	SensitiveSources []store.Source
	Fingerprints     []string
}

// Empty reports whether l carries no label.
func (l Labels) Empty() bool { return !l.Untrusted && !l.Sensitive }

// Merge adds the labels of an existing entry to l.
func (l *Labels) Merge(e *Entry) {
	if e.Untrusted {
		l.Untrusted = true
		l.TaintSources = append(l.TaintSources, e.TaintSources...)
	}
	if e.Sensitive {
		l.Sensitive = true
		l.SensitiveSources = append(l.SensitiveSources, e.SensitiveSources...)
	}
	l.Fingerprints = append(l.Fingerprints, e.Fingerprints...)
}

// Put records that session wrote the file at p with labels l. It hashes
// the file now, so call it after the write (PostToolUse). Empty labels
// remove the entry.
func (s *Store) Put(p, session string, l Labels, now time.Time) error {
	k, real := Key(p)
	if k == "" {
		return errors.New("empty path")
	}
	if l.Empty() {
		delete(s.Files, k)
		return nil
	}
	h, err := Hash(real)
	if err != nil {
		delete(s.Files, k)
		return err
	}
	s.Files[k] = &Entry{
		Path: real, Hash: h, Untrusted: l.Untrusted, Sensitive: l.Sensitive,
		Session: session, At: now.UTC(),
		TaintSources:     trim(l.TaintSources),
		SensitiveSources: trim(l.SensitiveSources),
		Fingerprints:     lastUnique(l.Fingerprints, MaxFingerprints),
	}
	return nil
}

// Remove deletes the entry for p, if any.
func (s *Store) Remove(p string) {
	k, _ := Key(p)
	delete(s.Files, k)
}

// Get returns the entry for p, whatever its hash.
func (s *Store) Get(p string) *Entry {
	k, _ := Key(p)
	return s.Files[k]
}

// trim keeps the last MaxSources sources and cuts their origin chains to
// maxDepth levels, so the store stays small.
func trim(src []store.Source) []store.Source {
	if len(src) > MaxSources {
		src = src[len(src)-MaxSources:]
	}
	out := make([]store.Source, len(src))
	for i, x := range src {
		out[i] = cut(x, maxDepth)
	}
	return out
}

func cut(x store.Source, depth int) store.Source {
	if x.Origin == nil {
		return x
	}
	if depth <= 1 {
		x.Origin = nil
		return x
	}
	o := *x.Origin
	o.Sources = make([]store.Source, len(x.Origin.Sources))
	for i, y := range x.Origin.Sources {
		o.Sources[i] = cut(y, depth-1)
	}
	x.Origin = &o
	return x
}

func lastUnique(xs []string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for i := len(xs) - 1; i >= 0 && len(out) < max; i-- {
		if xs[i] != "" && !seen[xs[i]] {
			seen[xs[i]] = true
			out = append(out, xs[i])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
