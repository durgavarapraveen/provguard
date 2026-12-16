package protect

import (
	"os"
	"path/filepath"
	"testing"
)

// The file provenance store gets the protection of the session files: an
// agent that edits or deletes it launders untrusted files.
func TestProvenanceStoreProtected(t *testing.T) {
	u, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	home := filepath.Join(u, ".provguard")
	store := filepath.Join(home, "provenance.json")
	blocked := []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": store}},
		{"Write", map[string]any{"file_path": store, "content": "{}"}},
		{"Edit", map[string]any{"file_path": store, "old_string": "a", "new_string": "b"}},
		{"Write", map[string]any{"file_path": store + ".lock", "content": ""}},
		{"Bash", map[string]any{"command": "rm ~/.provguard/provenance.json"}},
		{"Bash", map[string]any{"command": "echo {} > ~/.provguard/provenance.json"}},
		{"Bash", map[string]any{"command": "mv ~/.provguard/provenance.json /tmp/x"}},
		{"PowerShell", map[string]any{"command": `Remove-Item $env:USERPROFILE\.provguard\provenance.json`}},
		{"mcp__filesystem__read_file", map[string]any{"path": store}},
	}
	for _, c := range blocked {
		if v := Check(pre(c.tool, c.input), home, nil); !v.Deny {
			t.Errorf("%s %v: allowed, want blocked", c.tool, c.input)
		}
	}
	if v := Check(pre("Read", map[string]any{"file_path": "/work/app/provenance.json"}), home, nil); v.Deny {
		t.Errorf("a project's own provenance.json: blocked (%s)", v.Reason)
	}
}
