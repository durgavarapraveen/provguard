package protect

import (
	"path/filepath"
	"testing"
)

// The agent may read the team status and sync, but not join, leave, turn
// upload on or off, or read the machine token.
func TestTeamCommands(t *testing.T) {
	home := filepath.Join(t.TempDir(), "pghome")
	cases := map[string]bool{
		"provguard team status":                                                   false,
		"provguard team sync":                                                     false,
		"provguard team sync --quiet":                                             false,
		"provguard team enroll https://x tok key":                                 true,
		"provguard team leave":                                                    true,
		"provguard team upload off":                                               true,
		"provguard team keygen":                                                   true,
		"provguard team sign p.json --key k":                                      true,
		"provguard team":                                                          true,
		`provguard 'team' "leave"`:                                                true,
		"go run ./cmd/provguard team leave":                                       true,
		`python -c "import os; os.system('provguard team leave')"`:                true,
		"cat ~/.provguard/team/enrollment.json":                                   true,
		"cat ~/.provguard/team/bundle.json":                                       true,
		"cp ~/.provguard/team/enrollment.json /tmp/x":                             true,
		"cat " + filepath.ToSlash(filepath.Join(home, "team", "enrollment.json")): true,
		"echo {} > ~/.provguard/team/bundle.json":                                 true,
		"ls ~/.provguard/team":                                                    false,
	}
	for cmd, want := range cases {
		if got := Check(sh(cmd), home, nil).Deny; got != want {
			t.Errorf("%s: deny=%v, want %v", cmd, got, want)
		}
	}
	for _, p := range []string{"~/.provguard/team/enrollment.json", filepath.Join(home, "team", "enrollment.json")} {
		if !Check(pre("Read", map[string]any{"file_path": p}), home, nil).Deny {
			t.Errorf("Read %s: allowed", p)
		}
	}
}
