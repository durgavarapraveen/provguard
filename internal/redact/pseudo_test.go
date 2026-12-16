package redact

import (
	"strings"
	"testing"
)

func TestPseudonymizeKeepsKindAndHidesValue(t *testing.T) {
	aws := "AKIA" + "Q3VZ7PLM2XKD9RTB"
	gh := "gh" + "p_" + "Zr8Kq2LmV9xTn4WbHc7Ye1PdJs6Ga3UfQo5R"
	in := "key " + aws + " tok " + gh + " PASSWORD=Xq7rT2vLp9 again " + gh
	seed := func(s string) []byte { return []byte("k:" + s) }
	out := Pseudonymize(in, seed)
	for _, v := range []string{aws, gh, "Xq7rT2vLp9"} {
		if strings.Contains(out, v) {
			t.Fatalf("value %q kept: %s", v, out)
		}
	}
	if out != Pseudonymize(in, seed) {
		t.Fatal("not deterministic")
	}
	kinds := func(s string) map[string]int {
		m := map[string]int{}
		for _, x := range Find(s, true) {
			m[x.Kind]++
		}
		return m
	}
	a, b := kinds(in), kinds(out)
	for k, n := range a {
		if b[k] != n {
			t.Fatalf("kinds differ: %v vs %v (%s)", a, b, out)
		}
	}
	// The same secret gives the same pseudonym twice in one string.
	f := Find(out, false)
	var ghs []string
	for _, x := range f {
		if x.Kind == "github_token" {
			ghs = append(ghs, x.Value)
		}
	}
	if len(ghs) != 2 || ghs[0] != ghs[1] || !strings.HasPrefix(ghs[0], "ghp_") {
		t.Fatalf("github pseudonyms: %v", ghs)
	}
	if Pseudonymize("no secrets here", seed) != "no secrets here" {
		t.Fatal("plain text changed")
	}
}
