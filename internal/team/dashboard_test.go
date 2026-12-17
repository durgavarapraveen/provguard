package team

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The dashboard draws a daily chart, filters by window, refreshes itself,
// and serves the same data as JSON; all behind the dashboard token.
func TestDashboardLive(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	s := &Server{Dir: t.TempDir(), Now: func() time.Time { return now }}
	admin, _ := s.Init()
	tok, _ := s.AddMachine("m1")
	_ = tok
	for i, d := range []struct {
		ago            time.Duration
		decision, rule string
	}{{2 * time.Hour, "deny", "lethal_trifecta"}, {26 * time.Hour, "ask", "untrusted_destination"}, {20 * 24 * time.Hour, "deny", "secret_in_sink"}} {
		if err := s.add("m1", Report{Stream: "s", Events: []Summary{{Seq: int64(i + 1), Time: now.Add(-d.ago), Rule: d.rule, Decision: d.decision, Tool: "Bash"}}}); err != nil {
			t.Fatal(err)
		}
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	get := func(path, pw string) (int, string) {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		if pw != "" {
			req.SetBasicAuth("x", pw)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	if c, _ := get("/", ""); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	if c, _ := get("/v1/view", "wrong"); c != 401 {
		t.Fatalf("JSON with wrong token: %d", c)
	}
	c, page := get("/", admin)
	if c != 200 {
		t.Fatalf("page: %d", c)
	}
	for _, want := range []string{`http-equiv="refresh" content="30"`, `<rect class="deny"`, "2026-12-17", "2026-12-16", "lethal_trifecta", "untrusted_destination"} {
		if !strings.Contains(page, want) {
			t.Errorf("7-day page misses %q", want)
		}
	}
	if strings.Contains(page, "secret_in_sink") {
		t.Error("7-day window shows a 20-day-old report")
	}
	_, page = get("/?days=0&refresh=0", admin)
	if !strings.Contains(page, "secret_in_sink") || strings.Contains(page, `http-equiv="refresh"`) {
		t.Error("all-time page without refresh is wrong")
	}
	_, body := get("/v1/view?days=1", admin)
	var v struct {
		Days  int `json:"days"`
		Rules []Count
		Daily []struct{ Day string }
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err, body)
	}
	if v.Days != 1 || len(v.Rules) != 1 || v.Rules[0].Key != "lethal_trifecta" || len(v.Daily) != 1 {
		t.Errorf("JSON view: %s", body)
	}
}
