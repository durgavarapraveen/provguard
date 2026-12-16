// Package trace keeps replayable hook payloads, one file per session, when
// the user turns recording on (provguard config record-traces on).
//
// Every string in a payload is redacted before it is written: secrets become
// pseudonyms seeded by their HMAC (redact.Pseudonymize), so a replay still
// sees the same secret read and sent out, but never the secret itself.
package trace

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/durgavarapraveen/provguard/internal/fingerprint"
	"github.com/durgavarapraveen/provguard/internal/redact"
)

// Limits.
const (
	MaxString    = 64 << 10 // bytes per string in a payload
	MaxFile      = 8 << 20  // bytes per session file; later calls are not kept
	MaxTotal     = 64 << 20 // bytes for all files; GC deletes the oldest
	MaxAge       = 14 * 24 * time.Hour
	truncatedTag = "…[truncated]"
)

// Entry is one recorded hook call.
type Entry struct {
	Time     time.Time       `json:"ts"`
	Agent    string          `json:"agent"`
	Event    string          `json:"event"` // the hook's event argument
	Payload  json.RawMessage `json:"payload"`
	Decision string          `json:"decision"` // none | deny | ask
	Rule     string          `json:"rule,omitempty"`
	Would    string          `json:"would,omitempty"`
	Profile  string          `json:"profile,omitempty"`
}

// Session ids come from the agent: the same safe names as the session store.
var safeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Dir is the traces folder under home.
func Dir(home string) string { return filepath.Join(home, "traces") }

func file(home, id string) string { return filepath.Join(Dir(home), id+".jsonl") }

// Redact returns raw (a JSON payload) with every string redacted and cut at
// MaxString. Secrets become pseudonyms keyed by key.
func Redact(raw []byte, key fingerprint.Key) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	seed := func(s string) []byte { return []byte(key.Of(s)) }
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			return cut(redact.Pseudonymize(t, seed))
		case map[string]any:
			for k, y := range t {
				t[k] = walk(y)
			}
			return t
		case []any:
			for i, y := range t {
				t[i] = walk(y)
			}
			return t
		}
		return x
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(walk(v)); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func cut(s string) string {
	if len(s) <= MaxString {
		return s
	}
	n := MaxString
	for n > 0 && s[n]&0xC0 == 0x80 { // not inside a UTF-8 character
		n--
	}
	return s[:n] + truncatedTag
}

// Append adds e to the session's file. The payload must be redacted
// already (Redact). A full file is left as it is.
func Append(home, session string, e Entry) error {
	if !safeID.MatchString(session) {
		return fmt.Errorf("unsafe session id %q", session)
	}
	if err := os.MkdirAll(Dir(home), 0o700); err != nil {
		return err
	}
	name := file(home, session)
	if fi, err := os.Stat(name); err == nil && fi.Size() >= MaxFile {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// One write per line, so parallel hook processes do not interleave.
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Read returns the recorded calls of one session, in order.
func Read(home, session string) ([]Entry, error) {
	if !safeID.MatchString(session) {
		return nil, fmt.Errorf("unsafe session id %q", session)
	}
	f, err := os.Open(file(home, session))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no trace for session %s (is provguard config record-traces on?)", session)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), MaxFile+MaxString)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

// Info describes one session file.
type Info struct {
	Session string
	Size    int64
	ModTime time.Time
}

// List returns the recorded sessions, newest first.
func List(home string) ([]Info, error) {
	ents, err := os.ReadDir(Dir(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, d := range ents {
		id, ok := strings.CutSuffix(d.Name(), ".jsonl")
		if !ok || d.IsDir() || !safeID.MatchString(id) {
			continue
		}
		fi, err := d.Info()
		if err != nil {
			continue
		}
		out = append(out, Info{Session: id, Size: fi.Size(), ModTime: fi.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime.After(out[j].ModTime) })
	return out, nil
}

// GC deletes files older than MaxAge, then the oldest files until all of
// them fit in MaxTotal. It returns the number of files removed.
func GC(home string, now time.Time) int {
	infos, _ := List(home)
	n := 0
	var total int64
	for _, in := range infos { // newest first
		if now.Sub(in.ModTime) > MaxAge || total+in.Size > MaxTotal {
			if os.Remove(file(home, in.Session)) == nil {
				n++
			}
			continue
		}
		total += in.Size
	}
	return n
}
