package team

import "github.com/durgavarapraveen/provguard/internal/trace"

// SimRequest asks the simulator to replay stored traces under the
// published policy and under a candidate policy.
type SimRequest struct {
	Sessions  []SimSession
	Current   map[string]any // the published bundle's policy ({} when none)
	Candidate map[string]any
}

// SimSession is one uploaded trace.
type SimSession struct {
	Machine, Session string
	Entries          []trace.Entry
}

// SimReport is the simulator's answer.
type SimReport struct {
	Sessions, Calls  int
	Stricter, Looser int
	Changes          []SimChange
}

// SimChange is a call the candidate decides differently.
type SimChange struct {
	Machine, Session string
	N                int
	Tool, Call       string
	Old, New         string // decision, with rule: "deny (lethal_trifecta)"
	Change           string // stricter | looser | rule
}
