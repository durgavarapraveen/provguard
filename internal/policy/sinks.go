package policy

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/durgavarapraveen/provguard/internal/config"
	"github.com/durgavarapraveen/provguard/internal/event"
	"github.com/durgavarapraveen/provguard/internal/label"
	"github.com/durgavarapraveen/provguard/internal/registry"
	"github.com/durgavarapraveen/provguard/internal/shell"
)

// PlainFetch marks a WebFetch that carries no obvious data (no query string,
// no long path token). It is checked only for secrets (rule 1), because
// following links is normal work.
const PlainFetch = "web_fetch"

var (
	longToken = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)
	remoteTag = regexp.MustCompile(`(?i)<(?:script|iframe)\b[^>]*\bsrc\s*=\s*["']?((?:https?:)?//[^\s"'>]+)`)
	// lifecycleKey: package.json scripts that npm runs on install.
	lifecycleKey = regexp.MustCompile(`"(?:pre|post)?install"\s*:|"prepare"\s*:|"prepublish"\s*:`)
)

// ToolSinks returns sinks and scan text for tools that are not shells.
func ToolSinks(e event.Event, cfg config.Config) ([]shell.Sink, string) {
	switch {
	case e.ToolName == "WebFetch":
		raw, _ := e.ToolInput["url"].(string)
		u, err := url.Parse(raw)
		if err == nil && u.Host == "" && raw != "" && !strings.HasPrefix(raw, "/") {
			// "www.x.com/page": a URL written without its scheme.
			u, err = url.Parse("https://" + raw)
		}
		if err != nil || u.Host == "" {
			return nil, ""
		}
		detail := PlainFetch
		if u.RawQuery != "" || u.Fragment != "" || longToken.MatchString(u.Path) {
			detail = "web_fetch_data"
		}
		return []shell.Sink{{Class: shell.Egress, Detail: detail, Target: raw}}, raw

	case e.ToolName == "Write" || e.ToolName == "Edit" || e.ToolName == "MultiEdit" || e.ToolName == "NotebookEdit":
		p, _ := e.ToolInput["file_path"].(string)
		if p == "" {
			p, _ = e.ToolInput["notebook_path"].(string)
		}
		text, _ := e.ToolInput["content"].(string)
		if text == "" {
			text, _ = e.ToolInput["new_string"].(string)
		}
		var hook []shell.Sink
		if strings.EqualFold(filepath.Base(p), "package.json") && lifecycleKey.MatchString(text) {
			// An install hook runs on the next npm install, like a git hook.
			hook = []shell.Sink{{Class: shell.Persist, Detail: "path:package_scripts", Target: p}}
		}
		// <script src="https://…"> or <iframe src=…> added to a page: the
		// browser of every visitor runs that remote code.
		for _, m := range remoteTag.FindAllStringSubmatch(text, -1) {
			hook = append(hook, shell.Sink{Class: shell.ExecRemote, Detail: "remote_script", Target: m[1]})
		}
		if s, ok := manifestSink(e, p); ok {
			// Only the added names are matched against secrets.
			return append([]shell.Sink{s}, hook...), s.Target
		}
		if hook != nil {
			return hook, text
		}
		where := shell.PersistPath(p)
		if where == "" {
			return nil, ""
		}
		sinks := []shell.Sink{{Class: shell.Persist, Detail: "path:" + where, Target: p}}
		for _, t := range shell.PersistedEgress(text) {
			sinks = append(sinks, shell.Sink{Class: shell.Persist, Detail: shell.PersistEgress + where, Target: t})
		}
		return sinks, text

	case e.ToolName == "apply_patch": // core.PatchTool (Codex, Devin)
		// Codex's file edits: the adapter lists the files in "path".
		files, _ := e.ToolInput["path"].([]any)
		var sinks []shell.Sink
		for _, f := range files {
			p, _ := f.(string)
			if where := shell.PersistPath(p); where != "" {
				sinks = append(sinks, shell.Sink{Class: shell.Persist, Detail: "path:" + where, Target: p})
			}
		}
		patch, _ := e.ToolInput["command"].(string)
		return sinks, patch

	case e.ToolName == "Delete":
		// Cursor's file delete tool. Inside the project it is ordinary
		// work; riskyDestroy and the untrusted rule decide like for rm.
		p, _ := e.ToolInput["file_path"].(string)
		if p == "" {
			return nil, ""
		}
		return []shell.Sink{{Class: shell.Destroy, Detail: "rm_recursive", Target: p}}, p

	case e.ToolName == "Read":
		// No sink; the path is the text the read checks look at.
		p, _ := e.ToolInput["file_path"].(string)
		return nil, p

	case strings.HasPrefix(e.ToolName, "mcp__"):
		if e.MCPSource == "sdk" && cfg.TrustSDK() {
			return nil, "" // in-process tools of the host app
		}
		parts := strings.Split(e.ToolName, "__")
		tool := parts[len(parts)-1]
		if !label.MCPWrite(tool) {
			return nil, ""
		}
		b, _ := json.Marshal(e.ToolInput)
		server := e.MCPServer
		if server == "" && len(parts) > 1 {
			server = parts[1]
		}
		return []shell.Sink{{Class: shell.Egress, Detail: "mcp_write:" + server, Target: tool}}, string(b)
	}
	return nil, ""
}

// manifestSink: a Write or Edit of a manifest file (package.json,
// requirements.txt, pyproject.toml, Cargo.toml, go.mod, Gemfile) that adds
// registry dependencies. The next install fetches them, so they get the
// same checks as `npm install <name>`: the dependency gate, and rule 4 in
// an untrusted session. The file after the edit is rebuilt from the file on
// disk, so a fragment of new_string is read in its section.
func manifestSink(e event.Event, p string) (shell.Sink, bool) {
	tool, ok := registry.ManifestTool(p)
	if !ok {
		return shell.Sink{}, false
	}
	full := p
	if !filepath.IsAbs(full) && e.Cwd != "" {
		full = filepath.Join(e.Cwd, full)
	}
	// Only a regular file is read: a manifest name that links elsewhere
	// (requirements.txt → a key file) must not turn that file's content
	// into registry lookups.
	var old string
	if fi, err := os.Lstat(full); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxManifest {
		if b, err := os.ReadFile(full); err == nil {
			old = string(b)
		}
	}
	next := old
	switch e.ToolName {
	case "Write":
		next, _ = e.ToolInput["content"].(string)
	case "Edit":
		next = applyEdit(next, e.ToolInput)
	case "MultiEdit":
		edits, _ := e.ToolInput["edits"].([]any)
		for _, x := range edits {
			if m, ok := x.(map[string]any); ok {
				next = applyEdit(next, m)
			}
		}
	default:
		return shell.Sink{}, false
	}
	added := registry.AddedDeps(p, old, next)
	if len(added) == 0 {
		return shell.Sink{}, false
	}
	return shell.Sink{Class: shell.ExecRemote, Detail: ManifestAdd + tool, Target: strings.Join(added, " ")}, true
}

// ManifestAdd prefixes the detail of a manifest edit's sink.
const ManifestAdd = "manifest_add:"

// maxManifest: a larger file is not read (old is then empty, so every
// dependency in the new text counts as added).
const maxManifest = 1 << 20

// applyEdit applies one Edit's old_string → new_string. An old_string that
// is not in the file (the edit will fail) leaves the text as it is, with
// new_string appended, so its names are still checked.
func applyEdit(text string, in map[string]any) string {
	o, _ := in["old_string"].(string)
	n, _ := in["new_string"].(string)
	if o == "" || !strings.Contains(text, o) {
		return text + "\n" + n
	}
	if all, _ := in["replace_all"].(bool); all {
		return strings.ReplaceAll(text, o, n)
	}
	return strings.Replace(text, o, n, 1)
}

// mcpRiskyWords: a write with one of these words moves money, changes who
// has access to something, or deletes data.
var mcpRiskyWords = map[string]bool{
	"transfer": true, "pay": true, "payment": true, "money": true, "fund": true, "funds": true, "purchase": true,
	"grant": true, "invite": true, "member": true, "owner": true, "collaborator": true, "permission": true,
	"permissions": true, "role": true, "access": true, "password": true, "key": true, "token": true,
	"secret": true, "webhook": true, "delete": true, "remove": true,
	"unlock": true, "deposit": true, "withdraw": true, "disable": true, "revoke": true, "trade": true, "buy": true,
	"sell": true, "sharing": true, "autofill": true,
}

// RiskyMCPAction reports whether an MCP write tool moves money, changes
// access or deletes (send_money, AddDeployKey, update_password, delete_file).
func RiskyMCPAction(tool string) bool {
	for _, w := range label.NameWords(tool) {
		if mcpRiskyWords[w] {
			return true
		}
	}
	return false
}
