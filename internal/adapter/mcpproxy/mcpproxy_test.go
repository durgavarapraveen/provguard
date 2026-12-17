package mcpproxy

import "testing"

func TestParseNamesProxy(t *testing.T) {
	e, err := Adapter{}.Parse([]byte(`{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"mcp__pg__x","tool_input":{}}`), "PreToolUse")
	if err != nil || e.Agent != Name {
		t.Fatalf("agent %q, err %v", e.Agent, err)
	}
}
