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

const pageStyle = `:root{--fg:#1f2328;--muted:#595959;--bg:#fff;--line:#d0d7de;--head:#f3f4f6;--link:#0b5cad;--deny:#c62a3a;--ask:#b26b00;--would:#6b7785;--warn:#c62a3a;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--fg:#e6edf3;--muted:#9da7b3;--bg:#0f1419;--line:#30363d;--head:#161b22;--link:#58a6ff;--deny:#ff7b72;--ask:#e3b341;--would:#8b98a5;--warn:#ff8a80}}
body{font:16px/1.5 system-ui,sans-serif;margin:0;color:var(--fg);background:var(--bg)}main{max-width:1100px;margin:0 auto;padding:1.5rem 1rem}
a{color:var(--link)}a:focus-visible,button:focus-visible,textarea:focus-visible{outline:3px solid var(--link);outline-offset:2px}
h1{font-size:1.6rem;margin:0 0 .5rem}h2{font-size:1.2rem;margin:2rem 0 .5rem}
.scroll{overflow-x:auto;margin-bottom:1rem}table{border-collapse:collapse;font-size:14px;font-variant-numeric:tabular-nums}
td,th{border-bottom:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}th{background:var(--head);font-weight:600}td.n,th.n{text-align:right}
.warn{color:var(--warn);font-weight:600}.muted{color:var(--muted)}
nav{display:flex;flex-wrap:wrap;gap:.25rem 1rem;align-items:center}nav a{padding:4px 2px}nav a[aria-current]{font-weight:700;color:var(--fg);text-decoration:none;border-bottom:3px solid var(--link)}
svg.chart{width:100%;max-width:740px;height:auto;display:block}svg .axis{fill:var(--muted);font-size:11px}svg rect{stroke:var(--bg);stroke-width:1}
.deny{fill:var(--deny)}.ask{fill:var(--ask)}.would{fill:var(--would)}
.key{display:flex;flex-wrap:wrap;gap:.25rem 1rem;font-size:14px}.key span::before{content:"";display:inline-block;width:12px;height:12px;margin-right:6px;vertical-align:-1px}
.key .deny::before{background:var(--deny)}.key .ask::before{background:var(--ask)}.key .would::before{background:var(--would)}
details{margin:.5rem 0 1rem}summary{cursor:pointer;color:var(--link)}
.stricter{color:var(--ask);font-weight:600}.looser{color:var(--warn);font-weight:700}
label{display:block;font-weight:600;margin:1rem 0 .25rem}textarea{width:100%;box-sizing:border-box;font:14px/1.4 ui-monospace,monospace;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:8px}
button{font:inherit;padding:8px 18px;min-height:40px;border-radius:6px;border:1px solid var(--link);background:var(--link);color:var(--bg);cursor:pointer}
code,pre{font:14px ui-monospace,monospace}pre{overflow-x:auto}.hint{font-size:14px;color:var(--muted);margin:.25rem 0}`

// The template escapes every value: machine reports are untrusted input.
var dashboard = template.Must(template.New("d").Funcs(template.FuncMap{"t": fmtTime}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>provguard team</title>
{{if .Refresh}}<meta http-equiv="refresh" content="{{.Refresh}}">{{end}}
<style>` + pageStyle + `</style></head>
<body><main><h1>provguard team</h1>
<p>Policy bundle: {{if .BundleVersion}}version {{.BundleVersion}}, expires {{t .BundleExpires}}{{else}}none published{{end}}.
Page made {{t .Generated}}. {{if .Refresh}}Refreshes every {{.Refresh}} s (<a href="?days={{.Days}}&amp;refresh=0">stop</a>).{{else}}<a href="?days={{.Days}}">Refresh automatically</a>.{{end}}
{{if .Simulate}}<a href="simulate">Policy simulator</a>{{end}}</p>
<nav aria-label="Time window"><span class="muted">Window:</span> {{range .Windows}}<a href="?days={{.Days}}"{{if .On}} aria-current="page"{{end}}>{{.Label}}</a>{{end}}</nav>
<h2>Decisions per day</h2>
{{if .Daily}}<svg class="chart" viewBox="0 0 740 190" role="img" aria-label="Stacked bar chart of decisions per day. The table below the chart has the same numbers.">
{{range .Daily}}<g><title>{{.Day}}: {{.Deny}} blocked, {{.Ask}} asked, {{.Would}} would (audit)</title>
<rect class="deny" x="{{.X}}" y="{{.DenyY}}" width="{{.W}}" height="{{.DenyH}}"/><rect class="ask" x="{{.X}}" y="{{.AskY}}" width="{{.W}}" height="{{.AskH}}"/><rect class="would" x="{{.X}}" y="{{.WouldY}}" width="{{.W}}" height="{{.WouldH}}"/>
{{if .Label}}<text class="axis" x="{{.X}}" y="182">{{slice .Day 5}}</text>{{end}}</g>
{{end}}</svg>
<p class="key"><span class="deny">blocked (bottom)</span><span class="ask">asked (middle)</span><span class="would">would block or ask, audit mode (top)</span></p>
<details><summary>Show the numbers per day</summary><div class="scroll"><table><tr><th>Day (UTC)</th><th class="n">Blocked</th><th class="n">Asked</th><th class="n">Would (audit)</th></tr>
{{range .Daily}}<tr><td>{{.Day}}</td><td class="n">{{.Deny}}</td><td class="n">{{.Ask}}</td><td class="n">{{.Would}}</td></tr>{{end}}</table></div></details>
{{else}}<p class="muted">No reports in this window.</p>{{end}}
<h2>Decisions by rule</h2>
<div class="scroll"><table><tr><th>Rule</th><th class="n">Blocked</th><th class="n">Asked</th><th class="n">Would block (audit)</th><th class="n">Would ask (audit)</th><th class="n">Total</th><th><span class="muted">Share</span></th></tr>
{{range .Rules}}<tr><td>{{.Key}}</td><td class="n">{{.Deny}}</td><td class="n">{{.Ask}}</td><td class="n">{{.WouldDeny}}</td><td class="n">{{.WouldAsk}}</td><td class="n">{{.Total}}</td>
<td><svg width="{{$.RuleWidth .Total}}" height="12" aria-hidden="true"><rect class="would" width="{{$.RuleWidth .Total}}" height="12"/></svg></td></tr>
{{else}}<tr><td colspan="7">No reports in this window.</td></tr>{{end}}</table></div>
<h2>Machines</h2>
<div class="scroll"><table><tr><th>Machine</th><th>Last seen</th><th>Bundle</th><th class="n">Events</th><th class="n">Blocked</th><th class="n">Missing reports</th><th class="n">Enrollments</th></tr>
{{range .Machines}}<tr><td>{{.Name}}</td><td>{{t .LastSeen}}</td><td>{{if .Bundle}}{{.Bundle}}{{else}}-{{end}}</td><td class="n">{{.Events}}</td><td class="n">{{.Denies}}</td><td class="n{{if .Missing}} warn{{end}}">{{.Missing}}{{if .Missing}} (gap){{end}}</td><td class="n{{if gt .Streams 1}} warn{{end}}">{{.Streams}}{{if gt .Streams 1}} (re-enrolled){{end}}</td></tr>
{{else}}<tr><td colspan="7">No machines.</td></tr>{{end}}</table></div>
<h2>Recent blocks</h2>
<div class="scroll"><table><tr><th>Time</th><th>Machine</th><th>Rule</th><th>Tool</th><th>Agent</th></tr>
{{range .Recent}}<tr><td>{{t .Time}}</td><td>{{.Machine}}</td><td>{{.Rule}}</td><td>{{.Tool}}</td><td>{{.Agent}}</td></tr>
{{else}}<tr><td colspan="5">None.</td></tr>{{end}}</table></div>
<p class="muted">Data as JSON: <code>GET /v1/view?days=N</code> with the same token.</p>
</main></body></html>
`))
