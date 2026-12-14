package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/durgavarapraveen/provguard/internal/audit"
	"github.com/durgavarapraveen/provguard/internal/registry"
)

// runMCP serves the package check as an MCP tool over stdio, so an agent
// can check a name before it adds or installs it:
//
//	claude mcp add provguard -- provguard mcp
//
// The protocol is JSON-RPC 2.0, one message per line. Only what a tool
// server needs is implemented: initialize, ping, tools/list, tools/call.
func runMCP(stdin io.Reader, stdout io.Writer) int {
	home, err := audit.Home()
	if err != nil {
		home = "" // no cache
	}
	c := &registry.Client{Dir: home, HTTP: &http.Client{Timeout: 5 * time.Second}}
	return serveMCP(c, stdin, stdout)
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcpProtocols are the protocol versions this server speaks, newest first.
var mcpProtocols = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const checkPackageTool = "check_package"

var mcpTools = []map[string]any{{
	"name": checkPackageTool,
	"description": "Check package names on their public registry before you add or install them. " +
		"Reports names the registry does not know (they may be made up: anyone can register them with malicious code), " +
		"packages first published under 30 days ago, lookalikes of popular packages, and install scripts. " +
		"Call it for every package you plan to add to a manifest or install.",
	"inputSchema": map[string]any{
		"type": "object",
		"properties": map[string]any{
			"ecosystem": map[string]any{"type": "string", "enum": []string{"npm", "pypi", "cargo", "go", "gem"}},
			"packages":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 50},
		},
		"required": []string{"ecosystem", "packages"},
	},
	"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": true},
}}

var mcpEcos = map[string]registry.Eco{"npm": registry.NPM, "pypi": registry.PyPI, "cargo": registry.Crates, "go": registry.Go, "gem": registry.Gems}

func serveMCP(c *registry.Client, stdin io.Reader, stdout io.Writer) int {
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	enc := json.NewEncoder(stdout)
	reply := func(id json.RawMessage, result any, e *rpcError) {
		m := map[string]any{"jsonrpc": "2.0", "id": id}
		if e != nil {
			m["error"] = e
		} else {
			m["result"] = result
		}
		_ = enc.Encode(m)
	}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var m rpcMsg
		if err := json.Unmarshal(line, &m); err != nil {
			reply(json.RawMessage("null"), nil, &rpcError{-32700, "parse error"})
			continue
		}
		if len(m.ID) == 0 {
			continue // a notification (notifications/initialized): no reply
		}
		switch m.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(m.Params, &p)
			ver := mcpProtocols[0]
			for _, v := range mcpProtocols {
				if v == p.ProtocolVersion {
					ver = v
				}
			}
			reply(m.ID, map[string]any{
				"protocolVersion": ver,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "provguard", "version": version},
			}, nil)
		case "ping":
			reply(m.ID, map[string]any{}, nil)
		case "tools/list":
			reply(m.ID, map[string]any{"tools": mcpTools}, nil)
		case "tools/call":
			res, e := callMCPTool(c, m.Params)
			reply(m.ID, res, e)
		default:
			reply(m.ID, nil, &rpcError{-32601, "method not found: " + m.Method})
		}
	}
	if sc.Err() != nil {
		return 1 // a message over 4 MiB, or a read error
	}
	return 0
}

// callMCPTool runs check_package. A bad argument is a tool error the model
// can read and fix (isError), not a protocol error.
func callMCPTool(c *registry.Client, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string `json:"name"`
		Arguments struct {
			Ecosystem string   `json:"ecosystem"`
			Packages  []string `json:"packages"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{-32602, "invalid params"}
	}
	if p.Name != checkPackageTool {
		return nil, &rpcError{-32602, "unknown tool: " + p.Name}
	}
	toolErr := func(msg string) (any, *rpcError) {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": msg}}, "isError": true}, nil
	}
	eco, ok := mcpEcos[p.Arguments.Ecosystem]
	if !ok {
		return toolErr("ecosystem must be one of npm, pypi, cargo, go, gem")
	}
	if n := len(p.Arguments.Packages); n == 0 || n > 50 {
		return toolErr("packages must list 1 to 50 names")
	}
	var out bytes.Buffer
	code := checkPackages(c, eco, p.Arguments.Packages, &out, &out)
	verdict := map[int]string{
		0: "Verdict: all names are known, established packages.",
		1: "Verdict: DO NOT install the names marked NOT FOUND (they may be made up). Ask the user before installing names marked NEW or LOOKALIKE.",
		3: "Verdict: the registry did not answer for some names; check them again or ask the user.",
	}[code]
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": fmt.Sprintf("%s\n%s", out.String(), verdict)}}}, nil
}
