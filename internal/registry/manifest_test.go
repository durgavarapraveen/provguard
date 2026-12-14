package registry

import (
	"strings"
	"testing"
)

func TestManifestTool(t *testing.T) {
	for file, want := range map[string]string{
		"/p/package.json": "npm", `C:\p\requirements-dev.txt`: "pip", "requirements.in": "pip",
		"pyproject.toml": "pip", "Cargo.toml": "cargo", "go.mod": "go", "Gemfile": "gem",
		"package-lock.json": "", "Cargo.lock": "", "go.sum": "", "Gemfile.lock": "", "notes.txt": "",
	} {
		if got, ok := ManifestTool(file); got != want || ok != (want != "") {
			t.Errorf("ManifestTool(%q) = %q, %v", file, got, ok)
		}
	}
}

func TestAddedDeps(t *testing.T) {
	cases := []struct {
		file, old, new string
		want           string
	}{
		{"package.json",
			`{"name":"app","scripts":{"build":"tsc"},"dependencies":{"react":"^18"}}`,
			`{"name":"app","scripts":{"build":"tsc","lint":"eslint"},"dependencies":{"react":"^18","made-up":"^1"},
			  "devDependencies":{"vitest":"1","local":"file:../x","gh":"user/repo","ws":"workspace:*","al":"npm:real-pkg@2"}}`,
			"made-up real-pkg vitest"}, // keys in sorted order within a section
		{"package.json", "", `{"dependencies":{"@scope/x":"1.0.0"}}`, "@scope/x"},
		{"package.json", "", `{not json`, ""},
		{"requirements.txt", "requests==2.31\n",
			"requests==2.31\nFlask[async]>=3 ; python_version>'3.8'  # web\n-r base.txt\n-e .\n./local\npkg @ https://x.test/p.whl\ngit+https://x.test/r\nnumpy\n",
			"flask numpy"},
		{"pyproject.toml", "[project]\ndependencies = [\"requests\"]\n",
			"[project]\nname = \"app\"\ndependencies = [\n  \"requests[socks]>=2\",\n  \"httpx\",\n]\n[project.optional-dependencies]\ndev = [\"pytest>=8\"]\n" +
				"[tool.poetry.dependencies]\npython = \"^3.11\"\nrich = \"^13\"\nmine = { path = \"../mine\" }\n[tool.ruff]\nline-length = 100\n",
			"httpx pytest rich"},
		{"Cargo.toml", "[dependencies]\nserde = \"1\"\n",
			"[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\ntokio = { version = \"1\", features = [\"full\"] }\nlocal = { path = \"../l\" }\nrenamed = { package = \"real-crate\", version = \"1\" }\n" +
				"[dev-dependencies]\nproptest = \"1\"\n[target.'cfg(unix)'.dependencies]\nnix = \"0.29\"\n[dependencies.made-up]\nversion = \"1\"\n[dependencies.gitdep]\ngit = \"https://x.test/r\"\n",
			"tokio real-crate proptest nix made-up"},
		{"go.mod", "module app\n\nrequire golang.org/x/text v0.1.0\n",
			"module app\n\nrequire golang.org/x/text v0.1.0\nrequire (\n\tgithub.com/made/up v1.0.0\n\tgolang.org/x/sync v0.8.0 // indirect\n)\nreplace x => ../x\n",
			"github.com/made/up golang.org/x/sync"},
		{"Gemfile", "gem 'rails'\n",
			"source 'https://rubygems.org'\ngem 'rails'\ngem \"made-up\", \"~> 1\"\ngem 'mine', path: '../mine'\ngem 'edge', github: 'u/r'\n",
			"made-up"},
	}
	for _, c := range cases {
		got := strings.Join(AddedDeps(c.file, c.old, c.new), " ")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.file, got, c.want)
		}
	}
}
