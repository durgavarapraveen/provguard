package main

import (
	"strings"
	"testing"
	"time"

	"github.com/durgavarapraveen/provguard/internal/config"
	"github.com/durgavarapraveen/provguard/internal/store"
)

// A crash in the check must not be a way through: balanced denies once the
// session holds both untrusted content and secrets.
func TestFailClosedReason(t *testing.T) {
	home := t.TempDir()
	mark := func(id string, tainted, sensitive bool) {
		t.Helper()
		err := store.Update(home, id, func(s *store.Session) error {
			now := time.Now().UTC()
			if tainted {
				s.MarkTainted(store.Source{At: now, Tool: "WebFetch", Reason: "web_fetch"})
			}
			if sensitive {
				s.MarkSensitive(store.Source{At: now, Tool: "Read", Reason: "file:.env"})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	mark("red", true, true)
	mark("tainted", true, false)
	mark("sensitive", false, true)
	mark("clean", false, false)

	cfg := func(profile string) config.Config { return config.Config{Profile: profile} }
	cases := []struct {
		name    string
		cfg     config.Config
		session string
		want    bool
	}{
		{"strict denies anything", cfg("strict"), "clean", true},
		{"strict with no session", cfg("strict"), "", true},
		{"audit never denies", cfg("audit"), "red", false},
		{"default profile is audit", config.Config{}, "red", false},
		{"balanced denies a red session", cfg("balanced"), "red", true},
		{"balanced allows tainted only", cfg("balanced"), "tainted", false},
		{"balanced allows sensitive only", cfg("balanced"), "sensitive", false},
		{"balanced allows a clean session", cfg("balanced"), "clean", false},
		{"balanced with no session", cfg("balanced"), "", false},
		{"balanced with an unknown session", cfg("balanced"), "never-seen", false},
		{"balanced with an unsafe id", cfg("balanced"), "../../etc/passwd", false},
		{"a misspelled profile is balanced", cfg("balancd"), "red", true},
		// on_failure: closed asks for strict's behaviour in any profile (W5).
		{"closed denies a clean balanced session", config.Config{Profile: "balanced", OnFailure: "closed"}, "clean", true},
		{"closed denies with no session", config.Config{Profile: "balanced", OnFailure: "closed"}, "", true},
		{"closed denies in audit too", config.Config{Profile: "audit", OnFailure: "closed"}, "clean", true},
		{"closed is case-insensitive", config.Config{Profile: "balanced", OnFailure: "Closed"}, "clean", true},
		{"an unknown on_failure keeps the profile", config.Config{Profile: "balanced", OnFailure: "maybe"}, "clean", false},
		{"on_failure open cannot weaken balanced", config.Config{Profile: "balanced", OnFailure: "open"}, "red", true},
		{"on_failure open cannot weaken strict", config.Config{Profile: "strict", OnFailure: "open"}, "clean", true},
	}
	for _, c := range cases {
		why := failClosedReason(c.cfg, home, c.session)
		if (why != "") != c.want {
			t.Errorf("%s: reason %q, want deny=%v", c.name, why, c.want)
		}
		if why != "" && strings.HasSuffix(why, ".") {
			t.Errorf("%s: reason must not end in a period, the caller adds one: %q", c.name, why)
		}
	}
}
