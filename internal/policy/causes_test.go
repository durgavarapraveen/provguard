package policy

import (
	"testing"

	"github.com/durgavarapraveen/provguard/internal/store"
)

func TestCauses(t *testing.T) {
	s := &store.Session{}
	for _, r := range []string{"web_fetch", "mcp:x", "derived:/w/a.md", "derived:/w/b.md"} {
		s.MarkTainted(store.Source{Tool: "T", Reason: r})
	}
	s.MarkSensitive(store.Source{Tool: "Read", Reason: "file:.env"})
	cases := []struct {
		rule string
		want []string
	}{
		{"lethal_trifecta", []string{"mcp:x", "derived:/w/a.md", "derived:/w/b.md", "file:.env"}},
		{"untrusted_destination+hidden_text", []string{"mcp:x", "derived:/w/a.md", "derived:/w/b.md"}},
		{"tainted_persistence", []string{"mcp:x", "derived:/w/a.md", "derived:/w/b.md"}},
		{"secret_in_sink", []string{"file:.env"}},
		{"self_protect", nil},
		{"remote_shell", nil},
	}
	for _, c := range cases {
		got := Causes(c.rule, s)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.rule, got, c.want)
			continue
		}
		for i := range got {
			if got[i].Reason != c.want[i] {
				t.Errorf("%s: %v, want %v", c.rule, got, c.want)
				break
			}
		}
	}
	if SourceText(store.Source{Reason: "derived:/w/notes.md"}) != "a file written from untrusted content (notes.md)" {
		t.Error(SourceText(store.Source{Reason: "derived:/w/notes.md"}))
	}
}
