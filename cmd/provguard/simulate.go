package main

import (
	"fmt"
	"io"

	"github.com/durgavarapraveen/provguard/internal/team"
)

// simulateTraces is the team server's policy simulator: the replay engine
// (provguard replay) run over traces that machines uploaded. Each session is
// replayed in a fresh isolated home under the published policy and under
// the candidate. Files the calls name are read from this machine, so
// decisions that depend on repo contents may differ from the original
// (docs/REPLAY.md, fidelity).
func simulateTraces(req team.SimRequest) (team.SimReport, error) {
	rep := team.SimReport{Changes: []team.SimChange{}}
	for _, ss := range req.Sessions {
		old, err := replayTrace("", ss.Entries, req.Current)
		if err != nil {
			return rep, fmt.Errorf("%s/%s: %w", ss.Machine, ss.Session, err)
		}
		nw, err := replayTrace("", ss.Entries, req.Candidate)
		if err != nil {
			return rep, fmt.Errorf("%s/%s: %w", ss.Machine, ss.Session, err)
		}
		rep.Sessions++
		rep.Calls += len(ss.Entries)
		for i := range ss.Entries {
			o, n := old[i], nw[i]
			if o.replayCall == n.replayCall {
				continue
			}
			ch := team.SimChange{Machine: ss.Machine, Session: ss.Session, N: i + 1, Tool: o.tool, Call: o.text,
				Old: decisionText(o.replayCall), New: decisionText(n.replayCall), Change: "rule"}
			switch d := strictness(n.Decision) - strictness(o.Decision); {
			case d > 0:
				ch.Change = "stricter"
				rep.Stricter++
			case d < 0:
				ch.Change = "looser"
				rep.Looser++
			}
			rep.Changes = append(rep.Changes, ch)
		}
	}
	return rep, nil
}

func decisionText(c replayCall) string {
	d := c.Decision
	if d == "none" || d == "" {
		d = "allow"
		if c.Would != "" {
			d += ", would " + c.Would
		}
	}
	if c.Rule != "" {
		d += " (" + c.Rule + ")"
	}
	return d
}

func printSimReport(w io.Writer, r team.SimReport) {
	fmt.Fprintf(w, "%d sessions, %d calls replayed: %d stricter, %d looser, %d changed in all.\n",
		r.Sessions, r.Calls, r.Stricter, r.Looser, len(r.Changes))
	for _, c := range r.Changes {
		fmt.Fprintf(w, "  %-8s %s/%s #%d %s %s\n    %s -> %s\n", c.Change, c.Machine, c.Session, c.N, c.Tool, c.Call, c.Old, c.New)
	}
	if r.Looser > 0 {
		fmt.Fprintln(w, "The candidate lets through calls that the published policy stops.")
	}
}
