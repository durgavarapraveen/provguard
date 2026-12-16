package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactCutsLongStrings(t *testing.T) {
	long := strings.Repeat("a b ", MaxString)
	out, err := Redact([]byte(`{"x":"`+long+`","n":12345678901234567890}`), []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > MaxString+200 || !strings.Contains(string(out), truncatedTag) {
		t.Fatalf("not cut: %d bytes", len(out))
	}
	if !strings.Contains(string(out), "12345678901234567890") {
		t.Fatal("number changed")
	}
}

func TestAppendCapsAndGC(t *testing.T) {
	home := t.TempDir()
	if err := Append(home, "../x", Entry{}); err == nil {
		t.Fatal("unsafe id accepted")
	}
	e := Entry{Event: "PreToolUse", Payload: []byte(`{}`), Decision: "none"}
	if err := Append(home, "s1", e); err != nil {
		t.Fatal(err)
	}
	name := file(home, "s1")
	os.Truncate(name, MaxFile) // full
	if err := Append(home, "s1", e); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(name); fi.Size() != MaxFile {
		t.Fatalf("full file grew to %d", fi.Size())
	}
	os.WriteFile(file(home, "old"), []byte("{}\n"), 0o600)
	past := time.Now().Add(-MaxAge - time.Hour)
	os.Chtimes(file(home, "old"), past, past)
	if n := GC(home, time.Now()); n != 1 {
		t.Fatalf("GC removed %d, want 1", n)
	}
	if _, err := os.Stat(filepath.Join(Dir(home), "s1.jsonl")); err != nil {
		t.Fatal("new file removed")
	}
}
