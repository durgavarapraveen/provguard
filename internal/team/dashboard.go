package team

import (
	"encoding/json"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"time"
)

// The dashboard is read-only HTML with no script (CSP default-src 'none').
// It refreshes itself with a meta tag, and its charts are SVG drawn on the
// server, so it needs no JavaScript.

// DayCount is one day of the daily chart.
type DayCount struct {
	Day              string // YYYY-MM-DD, UTC
	Deny, Ask, Would int
	X, W             int // bar position and width, in SVG units
	DenyY, DenyH     int
	AskY, AskH       int
	WouldY, WouldH   int
	Label            bool // print the day under this bar
}

// daily counts r into its day.
func (v *View) daily(r Stored) {
	day := r.Time.UTC().Format("2006-01-02")
	n := len(v.Daily)
	if n == 0 || v.Daily[n-1].Day != day {
		i := sort.Search(n, func(i int) bool { return v.Daily[i].Day >= day })
		if i == n || v.Daily[i].Day != day {
			v.Daily = append(v.Daily, DayCount{})
			copy(v.Daily[i+1:], v.Daily[i:])
			v.Daily[i] = DayCount{Day: day}
		}
		n = i + 1
	}
	d := &v.Daily[n-1]
	switch {
	case r.Decision == "deny":
		d.Deny++
	case r.Decision == "ask":
		d.Ask++
	case r.Would == "deny" || r.Would == "ask":
		d.Would++
	}
}

// Chart size, in SVG units.
const (
	chartW, chartH = 720, 160
	ruleBarW       = 300
)

// layout fills in the bar geometry of the daily chart and the rule bars.
func (v *View) layout() {
	peak := 1
	for _, d := range v.Daily {
		peak = max(peak, d.Deny+d.Ask+d.Would)
	}
	n := len(v.Daily)
	if n == 0 {
		return
	}
	step := chartW / n
	w := max(step-4, 2)
	every := max(1, (44+step-1)/step) // a "MM-DD" label needs about 44 units
	for i := range v.Daily {
		d := &v.Daily[i]
		d.X, d.W, d.Label = i*step+2, w, i%every == 0 || i == n-1
		h := func(c int) int { return c * chartH / peak }
		y := chartH
		d.DenyH = h(d.Deny)
		y -= d.DenyH
		d.DenyY = y
		d.AskH = h(d.Ask)
		y -= d.AskH
		d.AskY = y
		d.WouldH = h(d.Would)
		y -= d.WouldH
		d.WouldY = y
	}
}

// RuleWidth is the width of a rule's bar, relative to the busiest rule.
func (v View) RuleWidth(total int) int {
	peak := 1
	for _, r := range v.Rules {
		peak = max(peak, r.Total)
	}
	return max(total*ruleBarW/peak, 1)
}

// windowDays reads ?days= (1, 7, 30 or 0 for all; default 7).
func windowDays(r *http.Request) int {
	switch r.URL.Query().Get("days") {
	case "1":
		return 1
	case "30":
		return 30
	case "0", "all":
		return 0
	}
	return 7
}

// refreshSecs reads ?refresh= (seconds, 0 to stop; default 30).
func refreshSecs(r *http.Request) int {
	if s := r.URL.Query().Get("refresh"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			return min(max(n, 5*min(n, 1)), 3600) // 0, or 5..3600
		}
	}
	return 30
}

// authorized checks the dashboard token and answers 401 when it is wrong.
func (s *Server) authorized(w http.ResponseWriter, r *http.Request) bool {
	f, err := s.files()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return false
	}
	if !s.admin(r, f) {
		w.Header().Set("WWW-Authenticate", `Basic realm="provguard"`)
		http.Error(w, "dashboard token required (any user name, token as password)", http.StatusUnauthorized)
		return false
	}
	return true
}

func pageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

type dashPage struct {
	View
	Refresh  int
	Windows  []window
	Simulate bool // the server can run the policy simulator
}

type window struct {
	Days  int
	Label string
	On    bool
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	days := windowDays(r)
	v, err := s.SnapshotWindow(days)
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	v.layout()
	p := dashPage{View: v, Refresh: refreshSecs(r), Simulate: s.Simulate != nil}
	for _, x := range []window{{1, "24 hours", false}, {7, "7 days", false}, {30, "30 days", false}, {0, "all", false}} {
		x.On = x.Days == days
		p.Windows = append(p.Windows, x)
	}
	pageHeaders(w)
	_ = dashboard.Execute(w, p)
}

// handleView serves the dashboard data as JSON, for scripts and other
// tools. Same token as the page.
func (s *Server) handleView(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	v, err := s.SnapshotWindow(windowDays(r))
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	type day struct {
		Day              string `json:"day"`
		Deny, Ask, Would int
	}
	out := struct {
		Generated     time.Time     `json:"generated"`
		Days          int           `json:"days"`
		BundleVersion int64         `json:"bundle_version"`
		BundleExpires time.Time     `json:"bundle_expires,omitzero"`
		Rules         []Count       `json:"rules"`
		Daily         []day         `json:"daily"`
		Machines      []MachineStat `json:"machines"`
		Recent        []Stored      `json:"recent_blocks"`
	}{Generated: v.Generated, Days: v.Days, BundleVersion: v.BundleVersion, BundleExpires: v.BundleExpires,
		Rules: v.Rules, Machines: v.Machines, Recent: v.Recent, Daily: []day{}}
	for _, d := range v.Daily {
		out.Daily = append(out.Daily, day{d.Day, d.Deny, d.Ask, d.Would})
	}
	_ = json.NewEncoder(w).Encode(out)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

const pageStyle = `body{font:14px system-ui,sans-serif;margin:2em;color:#222;max-width:1100px}table{border-collapse:collapse;margin-bottom:2em}
td,th{border-bottom:1px solid #ddd;padding:4px 10px;text-align:left;vertical-align:top}th{background:#f4f4f4}.warn{color:#b00}
nav a{margin-right:1em}nav a.on{font-weight:bold;color:#222;text-decoration:none}.muted{color:#777}
.deny{fill:#d73a49}.ask{fill:#e3a008}.would{fill:#9aa5b1}.key span{display:inline-block;width:10px;height:10px;margin:0 4px 0 12px}
.stricter{color:#9a6700}.looser{color:#b00;font-weight:bold}textarea{width:100%;font:13px ui-monospace,monospace}code{font:13px ui-monospace,monospace}`

// The template escapes every value: machine reports are untrusted input.
var dashboard = template.Must(template.New("d").Funcs(template.FuncMap{"t": fmtTime}).Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>provguard team</title>
{{if .Refresh}}<meta http-equiv="refresh" content="{{.Refresh}}">{{end}}
<style>` + pageStyle + `</style></head>
<body><h1>provguard team</h1>
<p>Policy bundle: {{if .BundleVersion}}version {{.BundleVersion}}, expires {{t .BundleExpires}}{{else}}none published{{end}}.
Page made {{t .Generated}}. {{if .Refresh}}Refreshes every {{.Refresh}} s (<a href="?days={{.Days}}&amp;refresh=0">stop</a>).{{else}}<a href="?days={{.Days}}">Refresh automatically</a>.{{end}}
{{if .Simulate}}<a href="simulate">Policy simulator</a>{{end}}</p>
<nav>Window: {{range .Windows}}<a href="?days={{.Days}}"{{if .On}} class="on"{{end}}>{{.Label}}</a>{{end}}</nav>
<h2>Decisions per day</h2>
{{if .Daily}}<svg width="740" height="190" viewBox="0 0 740 190" role="img" aria-label="decisions per day">
{{range .Daily}}<g><title>{{.Day}}: {{.Deny}} blocked, {{.Ask}} asked, {{.Would}} would (audit)</title>
<rect class="deny" x="{{.X}}" y="{{.DenyY}}" width="{{.W}}" height="{{.DenyH}}"/><rect class="ask" x="{{.X}}" y="{{.AskY}}" width="{{.W}}" height="{{.AskH}}"/><rect class="would" x="{{.X}}" y="{{.WouldY}}" width="{{.W}}" height="{{.WouldH}}"/>
{{if .Label}}<text x="{{.X}}" y="180" font-size="10" fill="#777">{{slice .Day 5}}</text>{{end}}</g>
{{end}}</svg>
<p class="key"><span style="background:#d73a49"></span>blocked<span style="background:#e3a008"></span>asked<span style="background:#9aa5b1"></span>would block or ask (audit mode)</p>
{{else}}<p class="muted">No reports in this window.</p>{{end}}
<h2>Decisions by rule</h2>
<table><tr><th>Rule</th><th>Blocked</th><th>Asked</th><th>Would block (audit)</th><th>Would ask (audit)</th><th>Total</th><th></th></tr>
{{range .Rules}}<tr><td>{{.Key}}</td><td>{{.Deny}}</td><td>{{.Ask}}</td><td>{{.WouldDeny}}</td><td>{{.WouldAsk}}</td><td>{{.Total}}</td>
<td><svg width="{{$.RuleWidth .Total}}" height="12"><rect class="deny" width="{{$.RuleWidth .Total}}" height="12"/></svg></td></tr>
{{else}}<tr><td colspan="7">No reports in this window.</td></tr>{{end}}</table>
<h2>Machines</h2>
<table><tr><th>Machine</th><th>Last seen</th><th>Bundle</th><th>Events</th><th>Blocked</th><th>Missing reports</th><th>Enrollments</th></tr>
{{range .Machines}}<tr><td>{{.Name}}</td><td>{{t .LastSeen}}</td><td>{{if .Bundle}}{{.Bundle}}{{else}}-{{end}}</td><td>{{.Events}}</td><td>{{.Denies}}</td><td{{if .Missing}} class="warn"{{end}}>{{.Missing}}</td><td{{if gt .Streams 1}} class="warn"{{end}}>{{.Streams}}</td></tr>
{{else}}<tr><td colspan="7">No machines.</td></tr>{{end}}</table>
<h2>Recent blocks</h2>
<table><tr><th>Time</th><th>Machine</th><th>Rule</th><th>Tool</th><th>Agent</th></tr>
{{range .Recent}}<tr><td>{{t .Time}}</td><td>{{.Machine}}</td><td>{{.Rule}}</td><td>{{.Tool}}</td><td>{{.Agent}}</td></tr>
{{else}}<tr><td colspan="5">None.</td></tr>{{end}}</table>
<p class="muted">Data as JSON: <code>GET /v1/view?days=N</code> with the same token.</p>
</body></html>
`))
