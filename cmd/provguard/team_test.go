package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/durgavarapraveen/provguard/internal/team"
)

// A team bundle in force turns a local audit config into enforcement: the
// hook denies what the team policy denies, without any network call.
func TestHookAppliesTeamPolicy(t *testing.T) {
	s := newSession(t, `{"profile":"audit","self_protect":false}`)
	cmd := bashPre("kubectl apply -f prod.yaml")
	if d, _, _ := hookCall(t, s.home, cmd); d != "" {
		t.Fatalf("before enrolling: decision %q", d)
	}
	pub, priv, _ := team.GenerateKey()
	team.SaveEnrollment(s.home, team.Enrollment{Server: "https://pg.example", PublicKey: team.EncodeKey(pub), Token: "t", Stream: "s"})
	b, err := team.Sign(priv, "acme", 1, []byte(`{"profile":"balanced","rules":[{"name":"no-prod","command":"kubectl apply","action":"deny"}]}`), time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := team.Accept(s.home, b, pub, time.Now()); err != nil {
		t.Fatal(err)
	}
	if d, r, _ := hookCall(t, s.home, cmd); d != "deny" || !strings.Contains(r, "no-prod") {
		t.Fatalf("team rule: decision %q reason %q", d, r)
	}
	// Team policy forces self-protection on, although local config turned it off.
	if d, _, _ := hookCall(t, s.home, bashPre("provguard team leave")); d != "deny" {
		t.Fatalf("team leave: decision %q", d)
	}
}

// SessionStart starts a background sync only when enrolled, and at most
// once per interval; it never waits for it.
func TestSessionStartSync(t *testing.T) {
	s := newSession(t, `{}`)
	calls := 0
	orig := startTeamSync
	defer func() { startTeamSync = orig }()
	startTeamSync = func(home string, now time.Time) { calls++; orig(home, now) }
	start := func() {
		b, _ := json.Marshal(map[string]any{"session_id": "sync", "hook_event_name": "SessionStart", "cwd": s.home})
		runHook(bytes.NewReader(b), io.Discard, "SessionStart")
	}
	start()
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	// Not enrolled: no marker written, nothing started.
	if _, err := os.Stat(team.SyncMarker(s.home)); err == nil {
		t.Fatal("sync marker written without enrollment")
	}
}

func TestTeamEnrollRefusesPlainHTTP(t *testing.T) {
	newSession(t, `{}`)
	pub, _, _ := team.GenerateKey()
	var out, errOut bytes.Buffer
	if c := runTeam([]string{"enroll", "http://pg.example.com", "tok", team.EncodeKey(pub)}, &out, &errOut); c == 0 || !strings.Contains(errOut.String(), "https") {
		t.Fatalf("code %d: %s", c, errOut.String())
	}
}

// doctor warns when the team bundle in force has expired (sync stopped
// working), and says nothing when not enrolled.
func TestDoctorTeamFindings(t *testing.T) {
	home := t.TempDir()
	if f := teamFindings(home, time.Now()); len(f) != 0 {
		t.Fatalf("not enrolled: %v", f)
	}
	pub, priv, _ := team.GenerateKey()
	team.SaveEnrollment(home, team.Enrollment{Server: "https://pg.example", PublicKey: team.EncodeKey(pub), Token: "t", Stream: "s"})
	now := time.Now()
	b, _ := team.Sign(priv, "acme", 1, []byte(`{"profile":"balanced"}`), now, time.Hour)
	if _, _, err := team.Accept(home, b, pub, now); err != nil {
		t.Fatal(err)
	}
	if f := teamFindings(home, now); len(f) != 0 {
		t.Fatalf("fresh bundle: %v", f)
	}
	f := teamFindings(home, now.Add(2*time.Hour))
	if len(f) != 1 || f[0].Severity != "MEDIUM" || !strings.Contains(f[0].Message, "expired") {
		t.Fatalf("expired bundle: %v", f)
	}
}
