package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/durgavarapraveen/provguard/internal/shell"
)

// maxScript caps how much of a script file is read.
const maxScript = 1 << 20

// ScriptSinks: a command that runs a file as code (bash x.sh, python x.py,
// make, npm install / npm run) gets the sinks of that file's commands, so
// writing a script or build step and then running it is checked like
// running its commands directly. Only data-moving sinks are kept (egress,
// persistence, remote code); file writes and deletes inside a build are
// normal work. The second result is the code, for the secret scan.
func ScriptSinks(an *shell.Analysis, cwd string) ([]shell.Sink, string) {
	sinks, code, _ := ScriptRun(an, cwd)
	return sinks, code
}

// maxScriptDepth bounds how deep ScriptRun follows scripts that run
// scripts (npm test -> pretest -> node scripts/check.js).
const maxScriptDepth = 3

// ScriptRun is ScriptSinks that also returns the script files it read, so
// the caller can tell whether the code came from an untrusted source. Code
// that runs another script file (a package.json script, a Makefile recipe,
// a shell script) is followed up to maxScriptDepth levels.
func ScriptRun(an *shell.Analysis, cwd string) (sinks []shell.Sink, code string, files []string) {
	var parts []string
	seen := map[string]bool{}
	var walk func(an *shell.Analysis, depth int)
	walk = func(an *shell.Analysis, depth int) {
		if an == nil || depth > maxScriptDepth {
			return
		}
		for _, c := range an.Cmds {
			for _, f := range shell.ScriptFiles(c) {
				abs := f
				if !filepath.IsAbs(abs) && cwd != "" {
					abs = filepath.Join(cwd, abs)
				}
				b := readScript(f, cwd)
				if b == nil {
					continue
				}
				src := scriptCode(c, f, b)
				key := abs + "\x00" + src
				if src == "" || seen[key] {
					break
				}
				seen[key] = true
				files = append(files, abs)
				parts = append(parts, src)
				for _, s := range sourceSinks(c, f, src) {
					if s.Class == shell.Egress || s.Class == shell.Persist || s.Class == shell.ExecRemote {
						sinks = append(sinks, s)
					}
				}
				if shellCode(c, f) {
					walk(shell.Analyze(src, shell.Bash), depth+1)
				}
				break // make: the first Makefile found is the one make reads
			}
		}
	}
	walk(an, 1)
	return sinks, strings.Join(parts, "\n"), files
}

// shellCode reports whether the code c runs from f is shell code, whose
// commands may run further script files.
func shellCode(c shell.Cmd, f string) bool {
	base := strings.ToLower(filepath.Base(f))
	ext := strings.ToLower(filepath.Ext(f))
	return base == "package.json" || c.Name == "make" || c.Name == "gmake" ||
		c.Name == "sh" || c.Name == "bash" || c.Name == "zsh" || c.Name == "dash" || ext == ".sh"
}

func readScript(f, cwd string) []byte {
	if !filepath.IsAbs(f) && cwd != "" {
		f = filepath.Join(cwd, f)
	}
	fi, err := os.Lstat(f)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxScript {
		return nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil
	}
	return b
}

// scriptCode returns the shell or interpreter code the command runs from f.
func scriptCode(c shell.Cmd, f string, b []byte) string {
	switch base := strings.ToLower(filepath.Base(f)); {
	case base == "package.json":
		return packageScripts(c, b)
	case base == "makefile" || base == "gnumakefile" || c.Name == "make" || c.Name == "gmake":
		var lines []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "\t") { // recipe lines
				lines = append(lines, strings.TrimLeft(strings.TrimSpace(l), "@-+"))
			}
		}
		return strings.Join(lines, "\n")
	}
	return string(b)
}

// packageScripts returns the package.json scripts that the npm, pnpm, yarn
// or bun command runs: the install hooks for an install, or the named
// script with its pre and post scripts.
func packageScripts(c shell.Cmd, b []byte) string {
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(b, &pkg) != nil || len(pkg.Scripts) == 0 {
		return ""
	}
	var pos []string
	for _, x := range c.Args[1:] {
		if !strings.HasPrefix(x, "-") {
			pos = append(pos, x)
		}
	}
	var names []string
	switch {
	case len(pos) == 0 && c.Name == "yarn",
		len(pos) > 0 && (pos[0] == "install" || pos[0] == "i" || pos[0] == "ci" || pos[0] == "add"):
		names = []string{"preinstall", "install", "postinstall", "prepare"}
	case len(pos) > 1 && (pos[0] == "run" || pos[0] == "run-script"):
		names = []string{"pre" + pos[1], pos[1], "post" + pos[1]}
	case len(pos) > 0 && (pos[0] == "test" || pos[0] == "start" || pos[0] == "stop" || pos[0] == "restart"):
		names = []string{"pre" + pos[0], pos[0], "post" + pos[0]}
	case len(pos) > 0 && c.Name != "npm": // yarn build, pnpm build
		names = []string{"pre" + pos[0], pos[0], "post" + pos[0]}
	}
	var out []string
	for _, n := range names {
		if s := pkg.Scripts[n]; s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, "\n")
}

// sourceSinks analyzes script code by the language the command runs it in.
func sourceSinks(c shell.Cmd, f, src string) []shell.Sink {
	ext := strings.ToLower(filepath.Ext(f))
	base := strings.ToLower(filepath.Base(f))
	switch {
	case base == "package.json" || c.Name == "make" || c.Name == "gmake":
		return shell.Analyze(src, shell.Bash).Sinks // npm and make run sh
	case c.Name == "pwsh" || c.Name == "powershell" || ext == ".ps1":
		return shell.Analyze(src, shell.PowerShell).Sinks
	case c.Name == "python" || c.Name == "python3" || c.Name == "python2" || c.Name == "py" ||
		c.Name == "node" || c.Name == "nodejs" || c.Name == "deno" || c.Name == "bun" ||
		c.Name == "ruby" || c.Name == "perl" || c.Name == "php" || c.Name == "lua":
		return shell.CodeSinks(c.Name, src)
	}
	return shell.Analyze(src, shell.Bash).Sinks
}
