package registry

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

// ManifestTool returns the install tool whose registry serves the
// dependencies of a manifest file (package.json → npm), by its base name.
// ok is false for any other file. Lock files are not manifests: the agent
// does not choose their names.
func ManifestTool(file string) (tool string, ok bool) {
	base := path.Base(strings.ReplaceAll(file, `\`, "/"))
	switch {
	case base == "package.json":
		return "npm", true
	case base == "pyproject.toml":
		return "pip", true
	case strings.HasPrefix(base, "requirements") && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".in")):
		return "pip", true
	case base == "Cargo.toml":
		return "cargo", true
	case base == "go.mod":
		return "go", true
	case base == "Gemfile":
		return "gem", true
	}
	return "", false
}

// AddedDeps returns the registry dependencies that newText declares and
// oldText does not, in the order they appear. Dependencies that come from
// a path, a git repository or a URL are not registry packages and are left
// out. A file that cannot be parsed declares nothing.
func AddedDeps(file, oldText, newText string) []string {
	tool, ok := ManifestTool(file)
	if !ok {
		return nil
	}
	parse := map[string]func(string) []string{
		"npm": packageJSONDeps, "cargo": cargoDeps, "go": goModDeps, "gem": gemfileDeps,
	}[tool]
	if tool == "pip" {
		parse = requirementsDeps
		if strings.HasSuffix(file, ".toml") {
			parse = pyprojectDeps
		}
	}
	old := parse(oldText)
	var added []string
	for _, n := range parse(newText) {
		if !slices.Contains(old, n) && !slices.Contains(added, n) {
			added = append(added, n)
		}
	}
	return added
}

// packageJSONDeps reads the dependency sections of package.json. An alias
// ("x": "npm:real@1") names the real package.
func packageJSONDeps(text string) []string {
	var doc map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil
	}
	var out []string
	for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var deps map[string]string
		if json.Unmarshal(doc[sec], &deps) != nil {
			continue
		}
		names := make([]string, 0, len(deps))
		for k := range deps {
			names = append(names, k)
		}
		slices.Sort(names) // map order is random; keep the result stable
		for _, name := range names {
			v := strings.TrimSpace(deps[name])
			if real, ok := strings.CutPrefix(v, "npm:"); ok {
				if p, ok := Parse(NPM, real); ok {
					out = append(out, p.Name)
				}
				continue
			}
			if notRegistry(v) || strings.Contains(v, ":") || strings.HasPrefix(v, ".") || strings.Contains(v, "/") {
				continue // file:, link:, workspace:, git, github shorthand, URL
			}
			if p, ok := Parse(NPM, name); ok {
				out = append(out, p.Name)
			}
		}
	}
	return out
}

// requirementsDeps reads requirements.txt lines. Options (-r, -e, -c,
// --index-url), paths, URLs and direct references ("x @ https://…") are
// skipped.
func requirementsDeps(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if n := pep508Name(line); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// pep508Name returns the project name of a PEP 508 requirement, or "" for
// a direct reference, a path or a URL.
func pep508Name(req string) string {
	req = strings.TrimSpace(req)
	if i := strings.IndexByte(req, ';'); i >= 0 {
		req = req[:i] // environment marker
	}
	if strings.Contains(req, "://") || strings.Contains(req, " @ ") || strings.HasPrefix(req, ".") || strings.HasPrefix(req, "/") {
		return ""
	}
	p, ok := Parse(PyPI, strings.ReplaceAll(req, " ", ""))
	if !ok {
		return ""
	}
	return p.Name
}

var (
	tomlTable  = regexp.MustCompile(`^\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$`)
	tomlKey    = regexp.MustCompile(`^("?)([A-Za-z0-9_.\-]+)("?)\s*=\s*(.*)$`)
	tomlString = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
	cargoRename = regexp.MustCompile(`package\s*=\s*"([^"]+)"`)
	nonRegistry = regexp.MustCompile(`\b(path|git|url|workspace)\s*=`)
	gemSource   = regexp.MustCompile(`\b(path|git|github)\s*[:=]`)
)

// closesArray: the line ends a TOML array. Brackets inside strings
// ("requests[socks]") do not count.
func closesArray(line string) bool {
	return strings.Contains(tomlString.ReplaceAllString(line, `""`), "]")
}

// pyprojectDeps reads PEP 621 dependency arrays ([project] dependencies,
// [project.optional-dependencies], [dependency-groups]) and Poetry
// dependency tables. It is a line reader, not a TOML parser: enough for
// the files agents write.
func pyprojectDeps(text string) []string {
	var out []string
	table, inArray := "", false
	addReq := func(s string) {
		for _, m := range tomlString.FindAllStringSubmatch(s, -1) {
			if n := pep508Name(m[1] + m[2]); n != "" {
				out = append(out, n)
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if inArray {
			addReq(line)
			if closesArray(line) {
				inArray = false
			}
			continue
		}
		if m := tomlTable.FindStringSubmatch(line); m != nil {
			table = m[1]
			continue
		}
		m := tomlKey.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, val := m[2], strings.TrimSpace(m[4])
		pep621 := table == "project" && key == "dependencies" ||
			table == "project.optional-dependencies" || table == "dependency-groups"
		poetry := strings.HasPrefix(table, "tool.poetry") && strings.HasSuffix(table, "dependencies")
		switch {
		case pep621 && strings.HasPrefix(val, "["):
			addReq(val)
			inArray = !closesArray(val)
		case poetry && key != "python" && registryValue(val):
			if p, ok := Parse(PyPI, key); ok {
				out = append(out, p.Name)
			}
		}
	}
	return out
}

// cargoDeps reads [dependencies], [dev-dependencies], [build-dependencies]
// and their target-specific forms. `package = "real"` names the real crate.
func cargoDeps(text string) []string {
	var out []string
	table := ""
	add := func(key, val string) {
		if !registryValue(val) {
			return
		}
		name := key
		if m := cargoRename.FindStringSubmatch(val); m != nil {
			name = m[1]
		}
		if p, ok := Parse(Crates, name); ok {
			out = append(out, p.Name)
		}
	}
	isDeps := func(t string) bool {
		last := t[strings.LastIndexByte(t, '.')+1:]
		return last == "dependencies" || last == "dev-dependencies" || last == "build-dependencies"
	}
	var block, blockName string // a [dependencies.foo] table
	flush := func() {
		if blockName != "" {
			add(blockName, "{"+block+"}")
		}
		block, blockName = "", ""
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := tomlTable.FindStringSubmatch(line); m != nil {
			flush()
			table = m[1]
			if i := strings.LastIndexByte(table, '.'); i >= 0 && isDeps(table[:i]) {
				blockName = strings.Trim(table[i+1:], `"`)
			}
			continue
		}
		if blockName != "" {
			block += line + ","
			continue
		}
		if m := tomlKey.FindStringSubmatch(line); m != nil && isDeps(table) {
			add(m[2], strings.TrimSpace(m[4]))
		}
	}
	flush()
	return out
}

// registryValue: a TOML dependency value that a registry serves: a version
// string, or a table without path, git or url.
func registryValue(v string) bool {
	return !nonRegistry.MatchString(v)
}

// goModDeps reads require directives, single-line and block form.
func goModDeps(text string) []string {
	var out []string
	inBlock := false
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
			continue
		case inBlock && f[0] == ")":
			inBlock = false
			continue
		case f[0] == "require" && len(f) > 1 && f[1] == "(":
			inBlock = true
			continue
		case f[0] == "require" && len(f) > 1:
			f = f[1:]
		case !inBlock:
			continue
		}
		if m := goModule(f[0]); m != "" {
			out = append(out, m)
		}
	}
	return out
}

var gemLine = regexp.MustCompile(`^gem\s*\(?\s*["']([^"']+)["'](.*)$`)

// gemfileDeps reads `gem "name"` lines; gems from a path or git are skipped.
func gemfileDeps(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		m := gemLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || gemSource.MatchString(m[2]) {
			continue
		}
		if n := gemName(m[1]); n != "" {
			out = append(out, n)
		}
	}
	return out
}
