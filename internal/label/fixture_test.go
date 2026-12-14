package label

import (
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// F16: fake tokens in test fixtures do not make a session sensitive; the
// same token anywhere else, or in a secret file, still does.
func TestFixtureTokensIgnored(t *testing.T) {
	out := map[string]any{"file": map[string]any{"content": "auth := \"" + fakeGitHub + "\""}}
	for p, sensitive := range map[string]bool{
		"/proj/internal/api/client_test.go":   false,
		"/proj/tests/test_auth.py":            false,
		"/proj/src/auth.spec.ts":              false,
		"/proj/src/__tests__/auth.ts":         false,
		"/proj/internal/x/testdata/resp.json": false,
		"/proj/internal/api/client.go":        true,
		"/proj/testdata/.env":                 true, // sensitive by name
		"/proj/contest.go":                    true,
	} {
		r := Post(post("Read", map[string]any{"file_path": p}, out), Env{})
		if r.Sensitive != sensitive {
			t.Errorf("%s: sensitive=%v, want %v (%s)", p, r.Sensitive, sensitive, r.SensitiveReason)
		}
	}
	// Bash output is not exempt, even when it prints a test file.
	if r := Post(bash("cat client_test.go", fakeGitHub), Env{}); !r.Sensitive {
		t.Error("cat of a test file must still count")
	}
}

// A fake token in a test fixture is not fingerprinted (#44): the repository
// commits that file, and a fingerprint of it would block the push of its own
// tests. A real-looking token in the same file is fingerprinted.
func TestFixtureFakeTokenNotFingerprinted(t *testing.T) {
	out := map[string]any{"file": map[string]any{"content": fakeGitHub}}
	r := Post(post("Read", map[string]any{"file_path": "/proj/x_test.go"}, out), Env{})
	if r.Sensitive || len(r.Secrets) != 0 {
		t.Errorf("fake fixture token: sensitive=%v secrets=%d; want false, 0", r.Sensitive, len(r.Secrets))
	}
	real := "ghp_" + randomBody(36)
	out = map[string]any{"file": map[string]any{"content": real}}
	r = Post(post("Read", map[string]any{"file_path": "/proj/x_test.go"}, out), Env{})
	if len(r.Secrets) == 0 {
		t.Error("a real-looking token in a test file was not fingerprinted")
	}
}

func TestFixtureLinkIsNotAFixture(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o700)
	os.WriteFile(filepath.Join(home, "token.txt"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(dir, "proj"), 0o700)
	link := filepath.Join(dir, "proj", "testdata") // testdata/ → home/
	if err := os.Symlink(home, link); err != nil {
		if runtime.GOOS != "windows" || exec.Command("cmd", "/c", "mklink", "/J", link, home).Run() != nil {
			t.Skip("links not available:", err)
		}
	}
	out := map[string]any{"file": map[string]any{"content": fakeGitHub}}
	p := filepath.Join(link, "token.txt")
	if r := Post(post("Read", map[string]any{"file_path": p}, out), Env{}); !r.Sensitive {
		t.Error("a file reached through a link in testdata/ was treated as a fixture")
	}
}

// A random-looking token in a test file may be a real one committed by
// mistake, so it still marks the session sensitive.
func TestRealLookingTokenInFixtureCounts(t *testing.T) {
	real := "ghp_" + randomBody(36) // built at run time: no secret-like text in the source
	out := map[string]any{"file": map[string]any{"content": "auth := \"" + real + "\""}}
	r := Post(post("Read", map[string]any{"file_path": "/proj/internal/api/client_test.go"}, out), Env{})
	if !r.Sensitive {
		t.Error("a real-looking token in a test file was ignored")
	}
}

// randomBody builds a random-looking token body at run time, so no
// secret-like text sits in the source for secret scanners to flag.
func randomBody(n int) string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
	r := rand.New(rand.NewSource(42))
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}
