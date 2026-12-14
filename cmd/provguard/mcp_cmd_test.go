package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/durgavarapraveen/provguard/internal/registry"
)

func TestServeMCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/crates/serde" {
			w.Write([]byte(`{"crate":{"created_at":"2014-12-05T20:20:39Z","downloads":42}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	c := &registry.Client{HTTP: srv.Client(), Now: func() time.Time { return now }, Base: map[registry.Eco]string{registry.Crates: srv.URL}}

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_package","arguments":{"ecosystem":"cargo","packages":["serde"]}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_package","arguments":{"ecosystem":"cargo","packages":["made-up-crate"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"check_package","arguments":{"ecosystem":"maven","packages":["x"]}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"other","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`,
		`not json`,
	}, "\n")
	var out bytes.Buffer
	if code := serveMCP(c, strings.NewReader(in), &out); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var replies []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad reply %q: %v", l, err)
		}
		replies = append(replies, m)
	}
	if len(replies) != 8 { // the notification gets no reply
		t.Fatalf("%d replies:\n%s", len(replies), out.String())
	}
	text := func(i int) string {
		r, _ := replies[i]["result"].(map[string]any)
		c, _ := r["content"].([]any)
		if len(c) == 0 {
			return ""
		}
		return c[0].(map[string]any)["text"].(string)
	}
	isErr := func(i int) bool { r, _ := replies[i]["result"].(map[string]any); b, _ := r["isError"].(bool); return b }
	rpcErr := func(i int) bool { _, ok := replies[i]["error"]; return ok }

	if v := replies[0]["result"].(map[string]any)["protocolVersion"]; v != "2025-06-18" {
		t.Errorf("protocol: %v", v)
	}
	if !strings.Contains(out.String(), `"name":"check_package"`) {
		t.Error("tools/list has no check_package")
	}
	if s := text(2); !strings.Contains(s, "first published 2014-12-05") || !strings.Contains(s, "all names are known") {
		t.Errorf("serde: %s", s)
	}
	if s := text(3); !strings.Contains(s, "NOT FOUND") || !strings.Contains(s, "DO NOT install") {
		t.Errorf("made-up: %s", s)
	}
	if !isErr(4) || rpcErr(4) {
		t.Errorf("bad ecosystem: want a tool error: %v", replies[4])
	}
	if !rpcErr(5) || !rpcErr(6) || !rpcErr(7) {
		t.Errorf("unknown tool, method, bad json: want rpc errors")
	}
}
