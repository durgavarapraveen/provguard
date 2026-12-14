package policy

import (
	"strings"
	"testing"

	"github.com/durgavarapraveen/provguard/internal/redact"
	"github.com/durgavarapraveen/provguard/internal/shell"
	"github.com/durgavarapraveen/provguard/internal/store"
)

// fingerprintsOf builds a session that read text as a secret file, the way
// the hook does: every value redact.Find reports is fingerprinted.
func fingerprintsOf(text string) *store.Session {
	s := &store.Session{Sensitive: true,
		SensitiveSources: []store.Source{{Tool: "Read", Reason: "file:.npmrc"}}}
	for _, m := range redact.Find(text, true) {
		s.AddFingerprints(key.Of(m.Value))
		s.AddChunks(key.Chunks(m.Value)...)
	}
	return s
}

func pushOf(s *store.Session, diff string) Result {
	a := shell.Analyze("git push origin main", shell.Bash)
	return Evaluate(Input{Tool: "Bash", Sinks: a.Sinks, Text: "git push origin main",
		Session: s, Key: key, Config: bal(), Cwd: "/work/proj",
		RemoteTrusted: func(string) bool { return true },
		OutgoingDiff:  func() string { return diff }})
}

// A public registry URL is not a secret: reading an .npmrc that only sets
// the registry must not block a push of code that names that registry (#44).
func TestPublicRegistryURLIsNotASecret(t *testing.T) {
	const code = "+++ b/internal/registry/registry.go\n" +
		"+const npmBase = \"https://registry.npmjs.org/\"\n" +
		"+const pypiBase = \"https://pypi.org/pypi/\"\n" +
		"+const cratesBase = \"https://crates.io/api/v1/crates/\"\n" +
		"+const yarnBase = \"https://registry.yarnpkg.com/\"\n"
	for _, npmrc := range []string{
		"registry=https://registry.npmjs.org/\n",
		"registry=https://registry.npmjs.org/\nalways-auth=false\n",
		"@scope:registry=https://npm.pkg.github.com/\n",
		"registry=<value hidden>\n",
	} {
		s := fingerprintsOf(npmrc)
		if r := pushOf(s, code); r.Decision != None {
			t.Errorf(".npmrc %q blocked a push of the public registry URL: %s / %s",
				npmrc, r.Rule, r.Reason)
		}
	}
}

// fakeNPMToken is a random-looking npm token that was never issued. It is
// joined from pieces so secret scanners (GitGuardian) do not report the
// test file; provguard must still treat it as a real secret.
var fakeNPMToken = "npm_" + "7Fk2mQ1xZv9p" + "LsTd4Rb8" + "NcWe3Yg6Hj5A"

// The real credential in an .npmrc still blocks the push that carries it.
func TestNpmrcAuthTokenStillBlocksPush(t *testing.T) {
	token := fakeNPMToken
	s := fingerprintsOf("registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=" + token + "\n")
	if r := pushOf(s, "+++ b/.npmrc\n+//registry.npmjs.org/:_authToken="+token+"\n"); r.Rule != "secret_in_push" {
		t.Fatalf("pushing the .npmrc token was not blocked: %+v", r)
	}
	// A URL password is a secret too, and the public part of the URL is not.
	s = fingerprintsOf("registry=https://ci:hunter2SeventyEight@npm.example.com/\n")
	if r := pushOf(s, "+++ b/a\n+https://npm.example.com/\n"); r.Decision != None {
		t.Errorf("the host of a URL with a password counted as the secret: %+v", r)
	}
	if r := pushOf(s, "+++ b/a\n+token: hunter2SeventyEight\n"); r.Rule != "secret_in_push" {
		t.Errorf("the password from the URL was not blocked: %+v", r)
	}
}

// A published content hash (npm "integrity") is not a secret, so reading a
// registry response does not block the push of a lock file that repeats it.
func TestContentHashIsNotASecret(t *testing.T) {
	const sri = "sha512-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdEfGhIjKlMnOpQrStUvWxYz=="
	if ms := redact.Find(`{"dist":{"integrity":"`+sri+`"}}`, true); len(ms) > 0 {
		t.Fatalf("integrity hash reported as a secret: %v", ms)
	}
	s := fingerprintsOf(`{"dist":{"integrity":"` + sri + `","shasum":"` + strings.Repeat("ab12", 10) + `"}}`)
	if r := pushOf(s, "+++ b/package-lock.json\n+      \"integrity\": \""+sri+"\"\n"); r.Decision != None {
		t.Errorf("lock file push blocked by a published hash: %s / %s", r.Rule, r.Reason)
	}
}

// With several secret reads the message must not name one of them as the
// match: provguard keeps fingerprints, not values, so it cannot know which.
func TestSecretSourceNotMisattributed(t *testing.T) {
	s := fingerprintsOf("//registry.npmjs.org/:_authToken="+fakeNPMToken+"\n")
	s.SensitiveSources = append(s.SensitiveSources,
		store.Source{Tool: "Read", Reason: "file:.env"},
		store.Source{Tool: "Bash", Reason: "shell_secret:aws"})
	r := pushOf(s, "+++ b/x\n+"+fakeNPMToken+"\n")
	if r.Rule != "secret_in_push" {
		t.Fatalf("token push not blocked: %+v", r)
	}
	if !strings.Contains(r.Reason, "2 other secrets") {
		t.Errorf("reason names one source as the match: %q", r.Reason)
	}
}
