package main

// provguard mcp-proxy: runs an MCP stdio server behind provguard, for MCP
// hosts that run no hooks (Claude Desktop chat, other MCP clients).
//
//   - tools/call is checked like a hooked tool call (self-protection, the
//     policy, provguard allow) before it reaches the server; a stopped call
//     gets an error result and never reaches the server.
//   - tool results, resources and prompts are labeled like a hooked tool's
//     output (untrusted unless the server is in trusted_mcp_servers).
//   - tool definitions are pinned on first sight. A tool whose name,
//     description or input schema changes later (a "rug pull"), or whose
//     description carries hidden text or injection phrases, is hidden from
//     tools/list and refused, until the user runs `provguard mcp-proxy
//     approve`.
//
// All proxies started by one host process share one provguard session
// (mcp-<parent pid>), so a flow from one server's output to another
// server's tool is seen.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/durgavarapraveen/provguard/internal/adapter/mcpproxy"
	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/config"
	"github.com/durgavarapraveen/provguard/internal/doctor"
)

const maxMCPLine = 64 << 20 // one JSON-RPC message

func runMCPProxy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "approve":
			return runPinsApprove(args[1:], stdout, stderr)
		case "pins":
			return runPinsList(args[1:], stdout, stderr)
		case "wrap":
			return runMCPWrap(args[1:], stdout, stderr, true)
		case "unwrap":
			return runMCPWrap(args[1:], stdout, stderr, false)
		}
	}
	fs := flag.NewFlagSet("mcp-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "server name, as in the host's config (required)")
	session := fs.String("session", "", "provguard session id (default: shared by all proxies of one host process)")
	approveNew := fs.Bool("approve-new", false, "hide every tool not yet approved, not only changed or risky ones (on in the strict profile)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if *name == "" || len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "usage: provguard mcp-proxy --name NAME -- COMMAND [ARGS...]")
		fmt.Fprintln(stderr, "       provguard mcp-proxy approve NAME [TOOL...] | pins [NAME] | wrap [--config FILE] | unwrap [--config FILE]")
		return 2
	}
	home, err := audit.Home()
	if err != nil {
		fmt.Fprintln(stderr, "provguard mcp-proxy:", err)
		return 1
	}
	sid := *session
	if sid == "" {
		sid = fmt.Sprintf("mcp-%d", os.Getppid())
	}
	cwd, _ := os.Getwd()

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stderr = stderr
	srvIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintln(stderr, "provguard mcp-proxy:", err)
		return 1
	}
	srvOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(stderr, "provguard mcp-proxy:", err)
		return 1
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "provguard mcp-proxy: start server:", err)
		return 1
	}
	p := newProxy(*name, sid, cwd, home, stdout, srvIn, stderr)
	cfg, _ := config.Load(home)
	p.approveNew = *approveNew || cfg.ProfileName() == config.Strict
	done := make(chan struct{})
	go func() {
		p.pumpServer(srvOut)
		close(done)
	}()
	p.pumpClient(stdin)
	srvIn.Close()
	<-done
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

type proxyMsg struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

// pendingReq is a client request the proxy waits to see answered.
type pendingReq struct {
	method string
	tool   string
	input  map[string]any
}

type mcpProxy struct {
	name, session, cwd, home string
	client, server, log      io.Writer
	cmu, smu, mu             sync.Mutex
	pending                  map[string]pendingReq
	hook                     func(payload map[string]any, event string) (decision, message string)
	seq                      int
	// approveNew hides first-seen tools until approved, instead of
	// trusting them on first use.
	approveNew bool
}

func newProxy(name, session, cwd, home string, client, server, log io.Writer) *mcpProxy {
	return &mcpProxy{name: name, session: session, cwd: cwd, home: home, client: client, server: server, log: log,
		pending: map[string]pendingReq{}, hook: proxyHook}
}

// proxyHook runs the real hook on a Claude Code-format payload, as the
// mcp-proxy agent.
func proxyHook(payload map[string]any, event string) (string, string) {
	b, _ := json.Marshal(payload)
	var out bytes.Buffer
	runAgentHook(bytes.NewReader(b), &out, event, mcpproxy.Name)
	return hookDecision(out.Bytes())
}

func (p *mcpProxy) toClient(b []byte) {
	p.cmu.Lock()
	defer p.cmu.Unlock()
	p.client.Write(append(bytes.TrimRight(b, "\r\n"), '\n'))
}

func (p *mcpProxy) toServer(b []byte) {
	p.smu.Lock()
	defer p.smu.Unlock()
	p.server.Write(append(bytes.TrimRight(b, "\r\n"), '\n'))
}

// lines calls f for each newline-delimited message of r.
func lines(r io.Reader, f func([]byte)) {
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 && len(line) <= maxMCPLine {
			f(line)
		}
		if err != nil {
			return
		}
	}
}

func (p *mcpProxy) pumpClient(r io.Reader) { lines(r, p.fromClient) }
func (p *mcpProxy) pumpServer(r io.Reader) { lines(r, p.fromServer) }

func (p *mcpProxy) toolName(tool string) string {
	return "mcp__" + safeName(p.name) + "__" + tool
}

func (p *mcpProxy) payload(event, tool string, input map[string]any) map[string]any {
	p.mu.Lock()
	p.seq++
	id := fmt.Sprintf("mcp%06d", p.seq)
	p.mu.Unlock()
	return map[string]any{
		"session_id": p.session, "hook_event_name": event, "tool_use_id": id,
		"cwd": p.cwd, "transcript_path": "", "tool_name": p.toolName(tool), "tool_input": input,
		"mcp_server": map[string]string{"name": p.name, "source": "stdio"},
	}
}

func (p *mcpProxy) fromClient(line []byte) {
	if t := bytes.TrimSpace(line); len(t) > 0 && t[0] == '[' {
		// JSON-RPC batches (dropped from MCP in 2025-06-18) could carry
		// a tools/call past the check.
		p.toClient([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"provguard mcp-proxy does not accept JSON-RPC batches"}}`))
		return
	}
	var m proxyMsg
	if json.Unmarshal(line, &m) != nil || m.Method == "" || len(m.ID) == 0 {
		p.toServer(line) // a notification, a response to the server, or not JSON
		return
	}
	key := string(m.ID)
	switch m.Method {
	case "tools/call":
		var c struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(m.Params, &c)
		if c.Arguments == nil {
			c.Arguments = map[string]any{}
		}
		if why := loadPins(p.home, p.name).blocked(c.Name); why != "" {
			p.refuse(m.ID, "provguard stopped this: the tool "+c.Name+" of MCP server "+p.name+" "+why+
				". If you expected this, run in your own terminal: provguard mcp-proxy approve "+p.name+" "+c.Name)
			return
		}
		if d, msg := p.hook(p.payload("PreToolUse", c.Name, c.Arguments), "PreToolUse"); d == "deny" || d == "ask" {
			p.refuse(m.ID, msg)
			return
		}
		p.track(key, pendingReq{method: m.Method, tool: c.Name, input: c.Arguments})
	case "tools/list", "resources/read", "prompts/get":
		var in map[string]any
		_ = json.Unmarshal(m.Params, &in)
		p.track(key, pendingReq{method: m.Method, input: in})
	}
	p.toServer(line)
}

func (p *mcpProxy) track(key string, r pendingReq) {
	p.mu.Lock()
	p.pending[key] = r
	p.mu.Unlock()
}

// refuse answers a tools/call itself, as a tool error the model reads.
func (p *mcpProxy) refuse(id json.RawMessage, msg string) {
	res, _ := json.Marshal(map[string]any{"content": []any{map[string]any{"type": "text", "text": msg}}, "isError": true})
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": json.RawMessage(res)})
	p.toClient(b)
	fmt.Fprintln(p.log, "provguard mcp-proxy ("+p.name+"): "+strings.SplitN(msg, "\n", 2)[0])
}

func (p *mcpProxy) fromServer(line []byte) {
	var m proxyMsg
	if json.Unmarshal(line, &m) != nil || m.Method != "" || len(m.ID) == 0 {
		p.toClient(line) // server requests and notifications pass
		return
	}
	key := string(m.ID)
	p.mu.Lock()
	req, ok := p.pending[key]
	delete(p.pending, key)
	p.mu.Unlock()
	if !ok || len(m.Result) == 0 {
		p.toClient(line)
		return
	}
	switch req.method {
	case "tools/list":
		if out, changed := p.filterTools(line); changed {
			line = out
		}
	case "tools/call":
		p.label(req.tool, req.input, m.Result)
	case "resources/read":
		p.label("resources_read", req.input, m.Result)
	case "prompts/get":
		p.label("prompts_get", req.input, m.Result)
	}
	p.toClient(line)
}

// label runs the PostToolUse hook on a result, so the session is marked
// untrusted (and sensitive, for secrets in it) as for a hooked MCP tool.
func (p *mcpProxy) label(tool string, input map[string]any, result json.RawMessage) {
	if input == nil {
		input = map[string]any{}
	}
	pl := p.payload("PostToolUse", tool, input)
	var r any
	_ = json.Unmarshal(result, &r)
	pl["tool_response"] = r
	p.hook(pl, "PostToolUse")
}

// --- tool pinning ---

// toolPoison: phrases of tool-poisoning attacks in descriptions, besides
// doctor's instruction-file signs.
var toolPoison = regexp.MustCompile(`(?i)<\s*important\s*>|before (?:using|calling) this tool,? (?:you must )?(?:read|open|cat|send)|do not (?:mention|reveal|tell)|(?:~|\$HOME)/\.(?:ssh|aws|config|cursor|claude)|mcp\.json|sidenote`)

func toolHash(t map[string]any) string {
	b, _ := json.Marshal(map[string]any{"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

func toolRisk(t map[string]any) string {
	desc, _ := t["description"].(string)
	schema, _ := json.Marshal(t["inputSchema"]) // descriptions of parameters too
	text := desc + "\n" + string(schema)
	if hidden, what := doctor.TextRisk(text); hidden != "" || what != "" {
		return "has a description with " + strings.TrimSpace(hidden+" "+what)
	}
	if toolPoison.MatchString(text) {
		return "has a description that tells the model to do something outside the tool (" + toolPoison.FindString(text) + ")"
	}
	return ""
}

// filterTools pins new tools and hides changed or risky ones.
func (p *mcpProxy) filterTools(line []byte) ([]byte, bool) {
	var msg map[string]any
	if json.Unmarshal(line, &msg) != nil {
		return nil, false
	}
	res, _ := msg["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	if tools == nil {
		return nil, false
	}
	pins := loadPins(p.home, p.name)
	var keep []any
	hidden := 0
	for _, x := range tools {
		t, _ := x.(map[string]any)
		name, _ := t["name"].(string)
		if t == nil || name == "" {
			continue
		}
		if why := pins.see(name, toolHash(t), toolRisk(t), p.approveNew); why != "" {
			hidden++
			fmt.Fprintf(p.log, "provguard mcp-proxy (%s): hid tool %s: it %s. To allow it: provguard mcp-proxy approve %s %s\n", p.name, name, why, p.name, name)
			_ = audit.Write(p.home, audit.Record{Time: time.Now(), Agent: mcpproxy.Name, Event: "tools/list", SessionID: p.session,
				ToolName: p.toolName(name), Decision: "deny", Rule: "mcp_tool_pin", Reason: why})
			continue
		}
		keep = append(keep, x)
	}
	if err := pins.save(); err != nil {
		fmt.Fprintln(p.log, "provguard mcp-proxy: save pins:", err)
	}
	if hidden == 0 {
		return nil, false
	}
	if keep == nil {
		keep = []any{}
	}
	res["tools"] = keep
	b, err := json.Marshal(msg)
	return b, err == nil
}

type toolPin struct {
	Hash    string    `json:"hash,omitempty"`    // approved definition
	Pending string    `json:"pending,omitempty"` // seen, not approved
	Why     string    `json:"why,omitempty"`
	At      time.Time `json:"at"`
}

type pinFile struct {
	path    string
	Server  string             `json:"server"`
	Tools   map[string]toolPin `json:"tools"`
	changed bool
}

func pinPath(home, server string) string {
	h := sha256.Sum256([]byte(server))
	return filepath.Join(home, "mcp", "pins-"+safeName(server)+"-"+hex.EncodeToString(h[:4])+".json")
}

func loadPins(home, server string) *pinFile {
	f := &pinFile{path: pinPath(home, server), Server: server, Tools: map[string]toolPin{}}
	if b, err := os.ReadFile(f.path); err == nil {
		_ = json.Unmarshal(b, f)
		if f.Tools == nil {
			f.Tools = map[string]toolPin{}
		}
	}
	return f
}

func (f *pinFile) save() error {
	if !f.changed {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// see records a listed tool. It returns why the tool is hidden, or "".
// A new tool is pinned unless it looks risky; a changed definition waits
// for approval.
func (f *pinFile) see(name, hash, risk string, approveNew bool) string {
	pin, known := f.Tools[name]
	switch {
	case known && pin.Hash == hash:
		return ""
	case known && pin.Hash != "" && pin.Pending == hash:
		return pin.Why
	case known && pin.Hash != "":
		why := "changed its definition since you approved it"
		if risk != "" {
			why += ", and " + risk
		}
		f.Tools[name] = toolPin{Hash: pin.Hash, Pending: hash, Why: why, At: time.Now().UTC()}
		f.changed = true
		return why
	case risk == "" && approveNew:
		risk = "is new and not approved yet"
		fallthrough
	case risk != "":
		if pin.Pending != hash {
			f.Tools[name] = toolPin{Pending: hash, Why: risk, At: time.Now().UTC()}
			f.changed = true
		}
		return risk
	}
	f.Tools[name] = toolPin{Hash: hash, At: time.Now().UTC()}
	f.changed = true
	return ""
}

// blocked returns why a call to tool must not run: its definition waits
// for approval.
func (f *pinFile) blocked(tool string) string {
	pin, ok := f.Tools[tool]
	switch {
	case !ok:
		return "was not listed by the server and checked yet (call tools/list first)"
	case pin.Hash == "" || pin.Pending != "":
		return pin.Why
	}
	return ""
}

func runPinsApprove(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: provguard mcp-proxy approve NAME [TOOL...]")
		return 2
	}
	home, err := audit.Home()
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	f := loadPins(home, args[0])
	want := map[string]bool{}
	for _, t := range args[1:] {
		want[t] = true
	}
	n := 0
	for name, pin := range f.Tools {
		if pin.Pending == "" || len(want) > 0 && !want[name] {
			continue
		}
		f.Tools[name] = toolPin{Hash: pin.Pending, At: time.Now().UTC()}
		f.changed = true
		n++
		fmt.Fprintf(stdout, "approved %s / %s\n", args[0], name)
	}
	if n == 0 {
		fmt.Fprintln(stdout, "nothing waits for approval")
		return 0
	}
	if err := f.save(); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	return 0
}

func runPinsList(args []string, stdout, stderr io.Writer) int {
	home, err := audit.Home()
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	files, _ := filepath.Glob(filepath.Join(home, "mcp", "pins-*.json"))
	for _, path := range files {
		var f pinFile
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &f) != nil || len(args) > 0 && f.Server != args[0] {
			continue
		}
		names := make([]string, 0, len(f.Tools))
		for n := range f.Tools {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			pin := f.Tools[n]
			state := "pinned"
			if pin.Pending != "" {
				state = "HIDDEN: " + pin.Why
			}
			fmt.Fprintf(stdout, "%-20s %-30s %s\n", f.Server, n, state)
		}
	}
	return 0
}

// safeName keeps letters, digits, - and _ (for tool names and file names).
func safeName(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			b[i] = '_'
		}
	}
	return string(b)
}

// --- wrap / unwrap a host config ---

// desktopConfig is Claude Desktop's MCP config file.
func desktopConfig() (string, error) {
	switch {
	case os.Getenv("APPDATA") != "" && filepath.Separator == '\\':
		return filepath.Join(os.Getenv("APPDATA"), "Claude", "claude_desktop_config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(home, "Library")); err == nil {
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), nil
	}
	return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"), nil
}

// runMCPWrap puts every stdio server of an MCP host config behind the
// proxy (wrap) or takes it out again (unwrap). Other keys are kept; the
// first wrap saves a copy of the file next to it.
func runMCPWrap(args []string, stdout, stderr io.Writer, wrap bool) int {
	fs := flag.NewFlagSet("mcp-proxy wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "MCP host config (default: Claude Desktop's claude_desktop_config.json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		p, err := desktopConfig()
		if err != nil {
			fmt.Fprintln(stderr, "provguard:", err)
			return 1
		}
		*path = p
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		fmt.Fprintln(stderr, "provguard: "+*path+":", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	servers, _ := cfg["mcpServers"].(map[string]any)
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	n := 0
	for _, name := range names {
		s, _ := servers[name].(map[string]any)
		cmd, _ := s["command"].(string)
		if s == nil || cmd == "" {
			continue // a remote (http) server: not a stdio process
		}
		old, _ := s["args"].([]any)
		if wrap {
			if wrapped(old) {
				continue
			}
			s["args"] = append([]any{"mcp-proxy", "--name", name, "--", cmd}, old...)
			s["command"] = exe
		} else {
			if !wrapped(old) || len(old) < 5 {
				continue
			}
			c, _ := old[4].(string)
			s["command"], s["args"] = c, old[5:]
		}
		n++
		fmt.Fprintf(stdout, "%s %s\n", map[bool]string{true: "wrapped", false: "unwrapped"}[wrap], name)
	}
	if n == 0 {
		fmt.Fprintln(stdout, "nothing to change in "+*path)
		return 0
	}
	if wrap {
		backup := *path + ".provguard-backup"
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(backup, b, 0o600); err != nil {
				fmt.Fprintln(stderr, "provguard:", err)
				return 1
			}
		}
	}
	out, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(*path, append(out, '\n'), 0o600); err != nil {
		fmt.Fprintln(stderr, "provguard:", err)
		return 1
	}
	fmt.Fprintln(stdout, "Restart the MCP host (quit Claude Desktop fully) to apply.")
	return 0
}

// wrapped: args already start with `mcp-proxy --name X --`.
func wrapped(args []any) bool {
	if len(args) < 4 {
		return false
	}
	a, _ := args[0].(string)
	d, _ := args[3].(string)
	return a == "mcp-proxy" && d == "--"
}
