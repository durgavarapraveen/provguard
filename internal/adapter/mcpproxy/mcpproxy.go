// Package mcpproxy is the adapter for `provguard mcp-proxy`. The proxy
// builds Claude Code-format payloads for the MCP calls it sees, so it
// reuses that parser and reply format. It cannot ask the user (an MCP host
// shows no prompt for it), so an ask becomes a deny with a
// `provguard allow` token.
package mcpproxy

import (
	"github.com/durgavarapraveen/provguard/internal/adapter/claudecode"
	"github.com/durgavarapraveen/provguard/internal/event"
)

// Name is the adapter name the proxy passes as --agent.
const Name = "mcp-proxy"

// Adapter wraps the Claude Code adapter.
type Adapter struct{ claudecode.Adapter }

func (Adapter) Name() string { return Name }

// Detect: never; the proxy names this adapter.
func (Adapter) Detect([]byte) bool { return false }

// CanAsk: no. The host shows no prompt for the proxy.
func (Adapter) CanAsk() bool { return false }

// Feedback: none. Notices go to the proxy's stderr instead.
func (Adapter) Feedback(event.Event, string, string) []byte { return nil }

// Parse reads the Claude Code-format payload the proxy builds, and names
// the proxy as the agent, so logs and replay tell its calls apart.
func (a Adapter) Parse(raw []byte, eventArg string) (event.Event, error) {
	e, err := a.Adapter.Parse(raw, eventArg)
	e.Agent = Name
	return e, err
}
